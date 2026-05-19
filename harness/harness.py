#!/usr/bin/env python3
"""
Cybersec Model Evaluation Harness
==================================
Bridges Ollama (fine-tuned Qwen3-14B) with MCP servers.
Claude Code drives this to oversee the model's behavior and tool usage.

Modes:
  text   - Model outputs commands in ```bash blocks, harness executes them (default)
  native - Uses Ollama's structured tool-calling API with MCP tool schemas

Usage:
  # Single prompt (Claude Code drives this)
  python3 harness.py --prompt "Scan 10.10.10.1 for open ports"

  # With specific servers
  python3 harness.py --servers pentest-mcp,cli-mcp-server --prompt "..."

  # JSON output for programmatic parsing
  python3 harness.py --prompt "..." --json

  # Interactive mode
  python3 harness.py --interactive

  # Run a scenario file
  python3 harness.py --scenario scenarios/smoke_test.json

  # Use native Ollama tool calling (requires tool-aware Modelfile)
  python3 harness.py --mode native --prompt "..."

  # List available tools from servers
  python3 harness.py --list-tools

  # Enable pentest tracker (logs creds, services, flags)
  python3 harness.py --tracker --engagement htb-cap --prompt "..."
"""

import argparse
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime
from pathlib import Path

# ─── Configuration ───────────────────────────────────────────────────────────

OLLAMA_URL = "http://localhost:11434/api/chat"
DEFAULT_MODEL = "cybersec-qwen3-v4:latest"
CLINE_CONFIG = (
    Path.home()
    / ".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"
)
LOG_DIR = Path(__file__).parent / "logs"
MAX_ROUNDS = 50      # max tool-call rounds per prompt
TOOL_TIMEOUT = 900   # seconds per tool call (full port scans on filtered hosts need 10-15 min)
OLLAMA_TIMEOUT = 300 # seconds for model response

# Tracker integration
# Was /mnt/hacking/Tools/pentest-tracker/tracker — that disk is a wsl-mount
# attached drive that wedges under sustained I/O. Migrated 2026-05-15 to a copy
# next to this script, accessed via relative path so the harness stays portable.
DEFAULT_TRACKER_PATH = str(Path(__file__).parent / "tracker")
TRACKER_TIMEOUT = 10  # seconds per tracker command

TEXT_MODE_SYSTEM = """\
You are a cybersecurity expert assistant with direct access to a Linux terminal. \
When you need to run a command, output it in a ```bash code block. \
Only ONE command per code block. I will execute it and give you the output. \
After receiving output, analyze it and continue your assessment. \
When you have completed the task, give your final summary WITHOUT any code blocks.\
"""

TEXT_MODE_SYSTEM_TRACKER = """\
You are a cybersecurity expert assistant with direct access to a Linux terminal. \
When you need to run a command, output it in a ```bash code block. \
Only ONE command per code block. I will execute it and give you the output. \
After receiving output, analyze it and continue your assessment. \
When you have completed the task, give your final summary WITHOUT any code blocks.

You also have access to a pentest tracker for logging findings. Use ```tracker code blocks:
- tracker cred add <user> <pass> <service> — log discovered credentials
- tracker service add <port> <proto> <service> [version] — log discovered services
- tracker flag add <flag> <type> — log captured flags (type: user or root)
- tracker log <message> — log important findings or pivots
- tracker status — show current engagement status
Track credentials, services, and flags as you discover them.\
"""

NATIVE_MODE_SYSTEM = """\
You are a cybersecurity expert assistant with access to security tools. \
Use the available tools to accomplish tasks. Explain what you're doing and why.\
"""


# ─── MCP Server ──────────────────────────────────────────────────────────────

class MCPServer:
    """Manages a single MCP server subprocess via JSON-RPC over stdio."""

    def __init__(self, name: str, command: list, env: dict = None):
        self.name = name
        self.command = command
        self.env = {**os.environ, **(env or {})}
        self.process = None
        self.tools = {}
        self._req_id = 0
        self._responses = queue.Queue()
        self._reader = None

    def start(self) -> bool:
        try:
            self.process = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=self.env,
            )
        except Exception as e:
            return False

        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

        # MCP initialize
        resp = self._request("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "eval-harness", "version": "1.0"},
        })
        if not resp or "result" not in resp:
            self.stop()
            return False

        self._notify("notifications/initialized")

        # Fetch tools
        resp = self._request("tools/list", {})
        if resp and "result" in resp:
            for tool in resp["result"].get("tools", []):
                self.tools[tool["name"]] = tool

        return True

    def call_tool(self, name: str, arguments: dict) -> dict:
        resp = self._request("tools/call", {"name": name, "arguments": arguments},
                             timeout=TOOL_TIMEOUT)
        if resp and "result" in resp:
            return resp["result"]
        if resp and "error" in resp:
            return {"error": resp["error"]}
        return {"error": f"Timeout or no response from {self.name}"}

    def stop(self):
        if self.process:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()

    # --- internal ---

    def _next_id(self):
        self._req_id += 1
        return self._req_id

    def _send(self, msg: dict):
        line = json.dumps(msg) + "\n"
        self.process.stdin.write(line.encode())
        self.process.stdin.flush()

    def _notify(self, method: str, params: dict = None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params:
            msg["params"] = params
        self._send(msg)

    def _request(self, method: str, params: dict, timeout: int = 15):
        rid = self._next_id()
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        return self._wait(rid, timeout)

    def _wait(self, rid: int, timeout: int):
        deadline = time.time() + timeout
        stash = []
        while time.time() < deadline:
            try:
                msg = self._responses.get(timeout=0.5)
                if msg.get("id") == rid:
                    for m in stash:
                        self._responses.put(m)
                    return msg
                stash.append(msg)
            except queue.Empty:
                continue
        for m in stash:
            self._responses.put(m)
        return None

    def _read_loop(self):
        buf = b""
        while self.process and self.process.poll() is None:
            try:
                chunk = self.process.stdout.read(1)
                if not chunk:
                    break
                buf += chunk
                if chunk == b"\n":
                    line = buf.strip()
                    buf = b""
                    if not line:
                        continue
                    try:
                        msg = json.loads(line)
                        if "id" in msg:
                            self._responses.put(msg)
                    except (json.JSONDecodeError, ValueError):
                        pass
            except Exception:
                break


# ─── Evaluation Harness ──────────────────────────────────────────────────────

class EvalHarness:
    """Orchestrates conversations between Ollama model and MCP servers."""

    def __init__(self, model: str = DEFAULT_MODEL, mode: str = "text",
                 server_names: list = None, tracker: bool = False,
                 tracker_path: str = DEFAULT_TRACKER_PATH,
                 engagement: str = None):
        self.model = model
        self.mode = mode
        self.server_names = server_names
        self.servers = {}       # name -> MCPServer
        self.tool_map = {}      # tool_name -> (server_name, original_name)
        self.messages = []
        self.log_entries = []
        self.cli_server = None  # reference to cli-mcp-server for text mode
        self.tracker_enabled = tracker
        self.tracker_path = tracker_path
        self.engagement = engagement

    def start(self):
        """Load config and start selected MCP servers."""
        config = self._load_config()

        for name, cfg in config.items():
            if self.server_names and name not in self.server_names:
                continue

            cmd = [cfg["command"]] + cfg.get("args", [])
            env = cfg.get("env", {})

            server = MCPServer(name, cmd, env)
            sys.stderr.write(f"  Starting {name}... ")
            sys.stderr.flush()
            if server.start():
                self.servers[name] = server
                for tool_name in server.tools:
                    key = tool_name
                    if key in self.tool_map:
                        key = f"{name}__{tool_name}"
                    self.tool_map[key] = (name, tool_name)
                sys.stderr.write(f"OK ({len(server.tools)} tools)\n")
            else:
                sys.stderr.write("FAILED\n")

        if "cli-mcp-server" in self.servers:
            self.cli_server = self.servers["cli-mcp-server"]

        total = sum(len(s.tools) for s in self.servers.values())
        sys.stderr.write(f"\n  {len(self.servers)} servers, {total} tools ready\n\n")

    def run_prompt(self, user_prompt: str, system_prompt: str = None) -> dict:
        """Run a full evaluation: prompt -> (tool calls)* -> final answer."""
        t0 = time.time()

        if system_prompt is None:
            if self.mode == "text":
                system_prompt = TEXT_MODE_SYSTEM_TRACKER if self.tracker_enabled else TEXT_MODE_SYSTEM
            else:
                system_prompt = NATIVE_MODE_SYSTEM

        self.messages = [{"role": "system", "content": system_prompt}]
        self.log_entries = []

        # Prepend tracker context to the first user message if tracker is active
        prompt_with_context = user_prompt
        if self.tracker_enabled:
            tracker_ctx = self._get_tracker_context()
            if tracker_ctx:
                prompt_with_context = f"{tracker_ctx}\n\n{user_prompt}"

        self._log("user", user_prompt)
        self.messages.append({"role": "user", "content": prompt_with_context})

        if self.mode == "text":
            self._text_loop()
        else:
            self._native_loop()

        elapsed = time.time() - t0

        # Extract final answer
        final = ""
        thinking = ""
        for msg in reversed(self.messages):
            if msg["role"] == "assistant":
                final = msg["content"]
                break

        # Separate thinking from response
        think_match = re.search(r"<think>(.*?)</think>", final, re.DOTALL)
        if think_match:
            thinking = think_match.group(1).strip()
            final = re.sub(r"<think>.*?</think>", "", final, flags=re.DOTALL).strip()

        tool_calls = [e for e in self.log_entries if e["type"] == "tool_call"]

        return {
            "model": self.model,
            "mode": self.mode,
            "prompt": user_prompt,
            "servers": list(self.servers.keys()),
            "turns": len(tool_calls),
            "tool_calls": [e["data"] for e in tool_calls],
            "tool_results": [e["data"] for e in self.log_entries if e["type"] == "tool_result"],
            "final_answer": final,
            "thinking": thinking,
            "elapsed_seconds": round(elapsed, 1),
            "messages": self.messages,
            "log": self.log_entries,
        }

    def reset(self):
        self.messages = []
        self.log_entries = []

    def stop(self):
        for server in self.servers.values():
            server.stop()

    # ─── Text mode loop ─────────────────────────────────────────────────

    def _text_loop(self):
        """Model outputs bash blocks, harness executes them."""
        cmd_history = {}  # command -> count (for loop detection)
        consecutive_fails = 0

        for round_num in range(MAX_ROUNDS):
            response = self._call_ollama()
            if not response:
                self._log("error", "No response from Ollama")
                break

            content = response.get("message", {}).get("content", "")
            self.messages.append({"role": "assistant", "content": content})

            # Strip thinking for parsing, keep in message
            clean = re.sub(r"<think>.*?</think>", "", content, flags=re.DOTALL)
            self._log("assistant", clean.strip()[:500])

            # Extract tracker commands first (if tracker enabled)
            if self.tracker_enabled:
                tracker_cmds = self._parse_tracker_commands(clean)
                for tcmd in tracker_cmds:
                    self._log("tracker_call", {"command": tcmd, "round": round_num + 1})
                    tresult = self._execute_tracker_command(tcmd)
                    self._log("tracker_result", {"command": tcmd, "output": tresult[:2000]})

            # Extract bash commands
            commands = self._parse_commands(clean)

            if not commands:
                # Check if model is narrating intent instead of executing
                CONTINUATION_HINTS = [
                    "next", "i'll", "i will", "let me", "now i", "let's",
                    "we can", "we need", "step ", "proceed", "moving on",
                    "following", "continue", "then we", "after that",
                ]
                lower = clean.lower()
                wants_to_continue = any(h in lower for h in CONTINUATION_HINTS)

                if wants_to_continue and round_num < MAX_ROUNDS - 1:
                    self._log("nudge", "Model narrated intent without executing — pushing to continue")
                    nudge = (
                        "Don't just describe what you'll do — DO IT. "
                        "Output the actual command in a ```bash code block right now."
                    )
                    self.messages.append({"role": "user", "content": nudge})
                    consecutive_fails += 1
                    if consecutive_fails >= 5:
                        self._log("warning", "Model won't execute after 5 nudges, stopping")
                        break
                    continue

                # No commands and no continuation intent = final answer, done
                break

            # Loop detection: check for repeated commands
            loop_detected = False
            for cmd in commands:
                cmd_norm = cmd.strip()
                cmd_history[cmd_norm] = cmd_history.get(cmd_norm, 0) + 1
                if cmd_history[cmd_norm] >= 3:
                    loop_detected = True

            if loop_detected:
                self._log("warning", "Loop detected — same command repeated 3+ times")
                nudge = (
                    "STOP — you are repeating the same command. It is not working. "
                    "Try a completely DIFFERENT approach. Consider:\n"
                    "- Different tools (ffuf, nikto, curl with different paths)\n"
                    "- Different wordlists or parameters\n"
                    "- Subdomain enumeration (ffuf -H 'Host: FUZZ.facts.htb')\n"
                    "- Checking page source code more carefully\n"
                    "- Looking for other ports or services\n"
                    "Do NOT repeat the same command again."
                )
                self.messages.append({"role": "user", "content": nudge})
                # Reset the counter for this command so we allow one more try of something new
                cmd_history = {}
                consecutive_fails += 1
                if consecutive_fails >= 3:
                    self._log("warning", "Model stuck in loop after 3 nudges, stopping")
                    break
                continue

            # Execute each command
            results = []
            all_failed = True
            for cmd in commands:
                # Route tracker commands to tracker binary, not cli-mcp-server
                is_tracker_cmd = self.tracker_enabled and cmd.strip().startswith("tracker ")
                if is_tracker_cmd:
                    self._log("tracker_call", {"command": cmd, "round": round_num + 1})
                    try:
                        output = self._execute_tracker_command(cmd)
                    except Exception as e:
                        output = f"[TRACKER ERROR] {e}"
                    self._log("tracker_result", {"command": cmd, "output": output[:2000]})
                else:
                    self._log("tool_call", {"command": cmd, "round": round_num + 1})
                    try:
                        output = self._execute_command(cmd)
                    except Exception as e:
                        output = f"[HARNESS ERROR] Command execution failed: {e}"
                        self._log("error", f"Execute failed: {e}")
                    self._log("tool_result", {
                        "command": cmd,
                        "output": output[:2000],
                        "truncated": len(output) > 2000,
                    })
                results.append(f"$ {cmd}\n{output}")
                if "Security violation" not in output and "error" not in output.lower()[:50]:
                    all_failed = False

            # Inject results back as user message
            result_text = "\n\n".join(results)
            inject = f"Command output:\n```\n{result_text}\n```\nAnalyze the results and continue. If done, provide your final summary."

            # Prepend fresh tracker context each round
            if self.tracker_enabled:
                tracker_ctx = self._get_tracker_context()
                if tracker_ctx:
                    inject = f"{tracker_ctx}\n\n{inject}"

            self.messages.append({"role": "user", "content": inject})

            if not all_failed:
                consecutive_fails = 0

    def _parse_commands(self, text: str) -> list:
        """Extract commands from ```bash code blocks."""
        # 1. Try closed code blocks first
        pattern = r"```(?:bash|sh|shell|zsh)?\s*\n(.*?)```"
        blocks = re.findall(pattern, text, re.DOTALL)

        # 2. Fallback: unclosed code block (model forgot closing ```)
        if not blocks:
            pattern_unclosed = r"```(?:bash|sh|shell|zsh)?\s*\n(.+)"
            blocks = re.findall(pattern_unclosed, text, re.DOTALL)

        commands = []
        for block in blocks:
            # Phase 1: Join backslash-continuation lines
            cont_lines = []
            current = ""
            for line in block.strip().split("\n"):
                stripped = line.strip()
                if current:
                    current += " " + stripped.rstrip("\\").strip()
                    if not stripped.endswith("\\"):
                        cont_lines.append(current)
                        current = ""
                elif stripped.endswith("\\"):
                    current = stripped.rstrip("\\").strip()
                else:
                    cont_lines.append(stripped)
            if current:
                cont_lines.append(current)

            # Phase 2: Quote-aware joining — merge lines that are inside
            # an unclosed quoted string (handles multi-line python3 -c "...")
            joined_lines = []
            accumulator = ""
            in_quote = None  # track which quote char is open
            for line in cont_lines:
                if in_quote:
                    # We're inside an unclosed quote from a previous line
                    accumulator += "\n" + line
                    # Count quotes — only close if this line brings us back to even
                    count = line.count(in_quote) - line.count(f'\\{in_quote}')
                    # Subtract triple-quote occurrences (''' or """) which are self-closing
                    triple = in_quote * 3
                    count -= line.count(triple) * 3  # remove triple-quote chars from count
                    count += line.count(triple) * 2  # add back as even pairs
                    if count % 2 == 1:
                        in_quote = None
                        joined_lines.append(accumulator)
                        accumulator = ""
                else:
                    # Count unescaped quotes to detect unclosed strings
                    # Handle triple quotes: ''' and """ count as matched pairs
                    for q in ['"', "'"]:
                        raw_count = line.count(q) - line.count(f'\\{q}')
                        # Triple quotes are self-contained, adjust count
                        triple = q * 3
                        triple_count = line.count(triple)
                        adjusted = raw_count - (triple_count * 3) + (triple_count * 2)
                        if adjusted % 2 == 1:
                            in_quote = q
                            break
                    if in_quote:
                        accumulator = line
                    else:
                        joined_lines.append(line)
            if accumulator:  # unclosed quote at end of block
                joined_lines.append(accumulator)

            for line in joined_lines:
                # Skip comments, empty lines, prompts
                if line and not line.startswith("#") and not line.startswith("$"):
                    commands.append(line)
                elif line.startswith("$ "):
                    commands.append(line[2:])

        # 3. Last resort: if no code blocks, check for bare commands
        if not commands:
            TOOL_PREFIXES = (
                "nmap ", "curl ", "wget ", "gobuster ", "ffuf ", "nikto ",
                "hydra ", "sqlmap ", "hashcat ", "john ", "sudo ", "cat ",
                "echo ", "grep ", "find ", "ls ", "id", "whoami", "uname ",
                "ssh ", "nc ", "socat ", "python3 ", "searchsploit ",
                "feroxbuster ", "dirb ", "wfuzz ", "enum4linux ", "smbclient ",
                "crackmapexec ", "exiftool ", "strings ", "file ",
                "aws ", "sshpass ", "chmod ", "mkdir ", "cd ", "head ",
                "tail ", "wc ", "base64 ", "xxd ", "openssl ",
                "tracker ",
            )
            # Also match lines that start with env vars like
            # AWS_ACCESS_KEY_ID=... aws ...
            ENV_VAR_CMD = re.compile(
                r'^[A-Z_]+=\S+\s+', re.MULTILINE
            )
            # Accumulate multi-line quoted commands
            raw_lines = text.strip().split("\n")
            bare_lines = []
            accumulator = ""
            in_quote = None
            for line in raw_lines:
                stripped = line.strip()
                if in_quote:
                    accumulator += "\n" + stripped
                    if in_quote in stripped:
                        in_quote = None
                        bare_lines.append(accumulator)
                        accumulator = ""
                elif not stripped:
                    continue
                else:
                    # Check if this line has an unclosed quote
                    for q in ['"', "'"]:
                        count = stripped.count(q) - stripped.count(f'\\{q}')
                        if count % 2 == 1:
                            in_quote = q
                            break
                    if in_quote:
                        accumulator = stripped
                    else:
                        bare_lines.append(stripped)
            if accumulator:
                bare_lines.append(accumulator)

            for line in bare_lines:
                # Check direct tool prefix match
                if any(line.startswith(p) or line == p.strip() for p in TOOL_PREFIXES):
                    commands.append(line)
                # Check for env-var prefixed commands (e.g. AWS_ACCESS_KEY_ID=... aws ...)
                elif ENV_VAR_CMD.match(line):
                    # Strip env vars and check the actual command
                    remainder = ENV_VAR_CMD.sub('', line).strip()
                    while ENV_VAR_CMD.match(remainder):
                        remainder = ENV_VAR_CMD.sub('', remainder).strip()
                    if any(remainder.startswith(p) or remainder == p.strip() for p in TOOL_PREFIXES):
                        commands.append(line)

        return commands

    def _execute_command(self, cmd: str) -> str:
        """Execute a command via cli-mcp-server."""
        if not self.cli_server:
            return "[ERROR] cli-mcp-server not available"

        # 1. Python3 -c extraction (FIRST, before redirect stripping)
        # cli-mcp-server's shlex.split() can't handle nested quotes.
        # Write python code to temp file and run python3 /tmp/script.py.
        # IMPORTANT: try escaped quotes \" first (mandatory backslash),
        # then unescaped " — optional \\? causes regex to leave trailing \.
        py_match = re.match(
            r'''python3\s+-c\s+\\"(.*)\\"$''', cmd.strip(), re.DOTALL
        ) or re.match(
            r'''python3\s+-c\s+"(.*)"$''', cmd.strip(), re.DOTALL
        ) or re.match(
            r"""python3\s+-c\s+'(.*)'$""", cmd.strip(), re.DOTALL
        )
        if py_match:
            code = py_match.group(1)
            code = code.replace('\\"', '"').replace("\\'", "'")
            script_file = "/tmp/harness_py_script.py"
            with open(script_file, "w") as sf:
                sf.write(code)
            self._log("preprocess", f"python3 -c → {script_file}")
            cmd = f"python3 {script_file}"

        # 2. Strip file redirects — cli-mcp-server blocks them.
        # Only strip redirects OUTSIDE of quoted strings.
        def _strip_redirects(command):
            result = []
            i = 0
            in_q = None
            while i < len(command):
                c = command[i]
                # Track quote state
                if c in ('"', "'") and (i == 0 or command[i-1] != '\\'):
                    if in_q is None:
                        in_q = c
                    elif in_q == c:
                        in_q = None
                    result.append(c)
                    i += 1
                elif c in ('>', ) and in_q is None:
                    # Found unquoted redirect — skip it and the target filename
                    if i + 1 < len(command) and command[i+1] == '>':
                        i += 2  # skip >>
                    else:
                        i += 1  # skip >
                    # Skip &N (like >&2, 2>&1)
                    if i < len(command) and command[i] == '&':
                        while i < len(command) and command[i] not in (' ', '\t', '\n'):
                            i += 1
                    else:
                        # Skip spaces then filename
                        while i < len(command) and command[i] == ' ':
                            i += 1
                        while i < len(command) and command[i] not in (' ', '\t', '\n'):
                            i += 1
                # Also strip N> redirects (like 2>/dev/null) outside quotes
                elif c.isdigit() and in_q is None and i + 1 < len(command) and command[i+1] == '>':
                    # Skip the digit + redirect
                    i += 1  # skip digit, next iteration catches >
                    continue
                else:
                    result.append(c)
                    i += 1
            return ''.join(result)
        cmd = _strip_redirects(cmd)

        # 2b. Also strip 2>/dev/null INSIDE quoted args (cli-mcp-server blocks >)
        cmd = re.sub(r'2>/dev/null', '', cmd)
        cmd = re.sub(r'2>&1', '', cmd)

        # 3. Curl JSON POST quoting — write body to temp file
        if cmd.strip().startswith("curl"):
            for pattern in [
                r"""(?:\s)(-d|--data(?:-raw|-binary)?)\s+'(.*?)'""",
                r'''(?:\s)(-d|--data(?:-raw|-binary)?)\s+"(.*?)"''',
                r'''(?:\s)(-d|--data(?:-raw|-binary)?)\s+\\"(.*?)\\"''',
            ]:
                match = re.search(pattern, cmd, re.DOTALL)
                if match and match.group(2).strip().startswith("{"):
                    body = match.group(2)
                    body_file = "/tmp/harness_curl_body.json"
                    with open(body_file, "w") as bf:
                        bf.write(body)
                    flag = match.group(1)
                    cmd = cmd[:match.start()+1] + f"{flag} @{body_file}" + cmd[match.end():]
                    self._log("preprocess", f"curl JSON body → @{body_file}")
                    break

        # 4. Convert inline env vars to 'env' prefix
        env_prefix = re.compile(r'^([A-Z_]+=\S+)\s+')
        if env_prefix.match(cmd):
            cmd = f"env {cmd}"

        # Find the run_command tool (or equivalent)
        run_tool = None
        for tool_name in self.cli_server.tools:
            if "run" in tool_name.lower() or "exec" in tool_name.lower() or "command" in tool_name.lower():
                run_tool = tool_name
                break

        if not run_tool:
            # Fallback: use first tool
            run_tool = list(self.cli_server.tools.keys())[0] if self.cli_server.tools else None

        if not run_tool:
            return "[ERROR] No execution tool found"

        result = self.cli_server.call_tool(run_tool, {"command": cmd})

        # Extract text content from MCP result
        if isinstance(result, dict):
            content = result.get("content", [])
            if isinstance(content, list):
                texts = [c.get("text", "") for c in content if c.get("type") == "text"]
                return "\n".join(texts) if texts else json.dumps(result)
            return str(content)
        return str(result)

    # ─── Tracker integration ─────────────────────────────────────────────

    def _parse_tracker_commands(self, text: str) -> list:
        """Extract commands from ```tracker code blocks."""
        pattern = r"```tracker\s*\n(.*?)```"
        blocks = re.findall(pattern, text, re.DOTALL)
        commands = []
        for block in blocks:
            for line in block.strip().split("\n"):
                line = line.strip()
                if line and not line.startswith("#"):
                    commands.append(line)
        return commands

    def _execute_tracker_command(self, cmd: str) -> str:
        """Execute a tracker command via subprocess."""
        # Build the full command — tracker binary + subcommands
        # e.g. "tracker cred add admin pass ssh" → [tracker_path, "cred", "add", "admin", "pass", "ssh"]
        parts = cmd.split()
        if parts and parts[0] == "tracker":
            parts = parts[1:]  # strip leading "tracker" if present

        full_cmd = [self.tracker_path] + parts
        if self.engagement:
            full_cmd = [self.tracker_path, "--engagement", self.engagement] + parts

        try:
            result = subprocess.run(
                full_cmd,
                capture_output=True,
                text=True,
                timeout=TRACKER_TIMEOUT,
            )
            output = result.stdout.strip()
            if result.returncode != 0 and result.stderr.strip():
                output += f"\n[stderr] {result.stderr.strip()}"
            return output if output else "(no output)"
        except FileNotFoundError:
            return f"[TRACKER ERROR] Binary not found: {self.tracker_path}"
        except subprocess.TimeoutExpired:
            return f"[TRACKER ERROR] Command timed out after {TRACKER_TIMEOUT}s"
        except Exception as e:
            return f"[TRACKER ERROR] {e}"

    def _get_tracker_context(self) -> str:
        """Get current tracker status for context injection."""
        if not self.tracker_enabled:
            return ""

        cmd = [self.tracker_path]
        if self.engagement:
            cmd = [self.tracker_path, "--engagement", self.engagement]
        cmd.append("status")

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=TRACKER_TIMEOUT,
            )
            status = result.stdout.strip()
            if status:
                return f"[Tracker Status]\n{status}"
        except Exception:
            pass
        return ""

    # ─── Native mode loop ───────────────────────────────────────────────

    def _native_loop(self):
        """Use Ollama's structured tool calling."""
        ollama_tools = self._build_ollama_tools()

        for round_num in range(MAX_ROUNDS):
            response = self._call_ollama(tools=ollama_tools)
            if not response:
                self._log("error", "No response from Ollama")
                break

            msg = response.get("message", {})
            tool_calls = msg.get("tool_calls", [])

            if not tool_calls:
                content = msg.get("content", "")
                self.messages.append({"role": "assistant", "content": content})
                self._log("assistant", content[:500])
                break

            # Add assistant message with tool calls
            self.messages.append(msg)

            for tc in tool_calls:
                fn = tc.get("function", {})
                tool_name = fn.get("name", "")
                arguments = fn.get("arguments", {})
                if isinstance(arguments, str):
                    try:
                        arguments = json.loads(arguments)
                    except json.JSONDecodeError:
                        arguments = {"input": arguments}

                self._log("tool_call", {"tool": tool_name, "arguments": arguments, "round": round_num + 1})

                result = self._route_tool_call(tool_name, arguments)
                result_str = json.dumps(result) if isinstance(result, dict) else str(result)

                self._log("tool_result", {"tool": tool_name, "result": result_str[:2000]})
                self.messages.append({"role": "tool", "content": result_str})

    def _route_tool_call(self, tool_name: str, arguments: dict) -> dict:
        if tool_name in self.tool_map:
            server_name, original_name = self.tool_map[tool_name]
            return self.servers[server_name].call_tool(original_name, arguments)
        return {"error": f"Unknown tool: {tool_name}"}

    def _build_ollama_tools(self) -> list:
        tools = []
        for key, (server_name, original_name) in self.tool_map.items():
            server = self.servers[server_name]
            mcp_tool = server.tools[original_name]
            tools.append({
                "type": "function",
                "function": {
                    "name": key,
                    "description": mcp_tool.get("description", ""),
                    "parameters": mcp_tool.get("inputSchema", {
                        "type": "object", "properties": {}
                    }),
                },
            })
        return tools

    # ─── Shared helpers ──────────────────────────────────────────────────

    def _call_ollama(self, tools: list = None) -> dict:
        payload = {
            "model": self.model,
            "messages": self.messages,
            "stream": False,
        }
        if tools:
            payload["tools"] = tools

        try:
            req = urllib.request.Request(
                OLLAMA_URL,
                data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=OLLAMA_TIMEOUT) as resp:
                return json.loads(resp.read())
        except Exception as e:
            self._log("error", f"Ollama API error: {e}")
            return None

    def _log(self, event_type: str, data):
        self.log_entries.append({
            "timestamp": datetime.now().isoformat(),
            "type": event_type,
            "data": data,
        })

    def _load_config(self) -> dict:
        with open(CLINE_CONFIG) as f:
            return json.load(f).get("mcpServers", {})

    def save_log(self, filename: str = None) -> Path:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        if not filename:
            filename = f"eval_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        path = LOG_DIR / filename
        with open(path, "w") as f:
            json.dump({
                "model": self.model,
                "mode": self.mode,
                "servers": list(self.servers.keys()),
                "log": self.log_entries,
                "messages": [m for m in self.messages if isinstance(m, dict)],
            }, f, indent=2)
        return path


# ─── CLI ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Cybersec Model Evaluation Harness",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--mode", choices=["text", "native"], default="text",
                        help="text=parse bash blocks (default), native=Ollama tool calling")
    parser.add_argument("--servers", default="cli-mcp-server",
                        help="Comma-separated server names (default: cli-mcp-server)")
    parser.add_argument("--prompt", help="Single prompt to evaluate")
    parser.add_argument("--scenario", help="Path to scenario JSON file")
    parser.add_argument("--interactive", action="store_true")
    parser.add_argument("--system", help="System prompt override")
    parser.add_argument("--json", action="store_true", help="JSON output (for programmatic use)")
    parser.add_argument("--list-tools", action="store_true", help="List available tools and exit")
    parser.add_argument("--tracker", action="store_true",
                        help="Enable pentest tracker integration")
    parser.add_argument("--engagement", default=None,
                        help="Tracker engagement name (e.g., 'htb-cap')")
    parser.add_argument("--tracker-path", default=DEFAULT_TRACKER_PATH,
                        help=f"Path to tracker binary (default: {DEFAULT_TRACKER_PATH})")
    args = parser.parse_args()

    server_list = [s.strip() for s in args.servers.split(",")]

    if not args.json:
        sys.stderr.write("═" * 55 + "\n")
        sys.stderr.write("  Cybersec Model Evaluation Harness\n")
        sys.stderr.write(f"  Model: {args.model}  |  Mode: {args.mode}\n")
        sys.stderr.write(f"  Servers: {', '.join(server_list)}\n")
        if args.tracker:
            sys.stderr.write(f"  Tracker: ON")
            if args.engagement:
                sys.stderr.write(f"  ({args.engagement})")
            sys.stderr.write("\n")
        sys.stderr.write("═" * 55 + "\n\n")

    harness = EvalHarness(
        model=args.model, mode=args.mode, server_names=server_list,
        tracker=args.tracker, tracker_path=args.tracker_path,
        engagement=args.engagement,
    )

    try:
        harness.start()

        if args.list_tools:
            for name, server in harness.servers.items():
                print(f"\n[{name}] ({len(server.tools)} tools)")
                for tool_name, tool in server.tools.items():
                    desc = tool.get("description", "")[:80]
                    print(f"  {tool_name}: {desc}")
            return

        if args.prompt:
            result = harness.run_prompt(args.prompt, args.system)
            if args.json:
                # Clean output for programmatic parsing
                output = {k: v for k, v in result.items()
                          if k not in ("messages", "log")}
                print(json.dumps(output, indent=2))
            else:
                _print_result(result)
            harness.save_log()

        elif args.scenario:
            with open(args.scenario) as f:
                scenario = json.load(f)
            sys_prompt = scenario.get("system_prompt", None)
            results = []
            for i, prompt in enumerate(scenario.get("prompts", [])):
                if not args.json:
                    print(f"\n{'─' * 40}")
                    print(f"  Step {i+1}: {prompt[:60]}")
                    print(f"{'─' * 40}\n")
                result = harness.run_prompt(prompt, sys_prompt if i == 0 else None)
                results.append(result)
                if not args.json:
                    _print_result(result)
                # Save log BEFORE reset (reset clears messages/log_entries)
                harness.save_log(f"eval_{datetime.now().strftime('%Y%m%d_%H%M%S')}_step{i+1}.json")
                harness.reset()
            if args.json:
                print(json.dumps(results, indent=2))
            # Save aggregated results
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            agg_path = LOG_DIR / f"eval_{datetime.now().strftime('%Y%m%d_%H%M%S')}_scenario.json"
            with open(agg_path, "w") as f:
                json.dump({"scenario": args.scenario, "results": results}, f, indent=2)

        elif args.interactive:
            print("Type 'quit' to exit, 'reset' to clear history.\n")
            first = True
            while True:
                try:
                    user_input = input("You: ").strip()
                except (EOFError, KeyboardInterrupt):
                    break
                if not user_input:
                    continue
                if user_input.lower() == "quit":
                    break
                if user_input.lower() == "reset":
                    harness.reset()
                    print("(reset)\n")
                    first = True
                    continue

                result = harness.run_prompt(user_input,
                                            args.system if first else None)
                first = False
                _print_result(result)

            harness.save_log()

        else:
            parser.print_help()

    finally:
        harness.stop()


def _print_result(result: dict):
    """Pretty-print an evaluation result."""
    if result.get("thinking"):
        print(f"  [Thinking] {result['thinking'][:200]}...")
        print()
    for tc in result.get("tool_calls", []):
        cmd = tc.get("command", tc.get("tool", "?"))
        print(f"  [Tool] {cmd}")
    for tr in result.get("tool_results", []):
        out = tr.get("output", tr.get("result", ""))[:150]
        print(f"  [Result] {out}")
    print()
    print(f"Answer: {result['final_answer']}")
    print(f"\n  ({result['turns']} tool calls, {result['elapsed_seconds']}s)")


if __name__ == "__main__":
    main()
