#!/usr/bin/env python3
"""
HackTheBox API Integration
===========================
Manages HTB machines for automated CTF benchmarking.
Driven by Claude Code via the eval harness.

Usage:
  # List easy machines
  python3 htb.py machines --difficulty Easy

  # Check VPN status
  python3 htb.py vpn-status

  # Spawn a machine
  python3 htb.py spawn <machine_id>

  # Get active machine IP
  python3 htb.py active

  # Submit a flag
  python3 htb.py submit-flag <machine_id> <flag> --difficulty 20

  # Stop a machine
  python3 htb.py stop <machine_id>

  # Full benchmark run (spawn → harness → submit)
  python3 htb.py benchmark <machine_id>
"""

import argparse
import json
import os
import sys
import time
import urllib.request
import urllib.error
from pathlib import Path

# ─── Configuration ───────────────────────────────────────────────────────────

ENV_PATH = Path(__file__).parent / ".env"
BASE_URL = "https://labs.hackthebox.com/api/v4"
SPAWN_POLL_INTERVAL = 5    # seconds between status checks
SPAWN_TIMEOUT = 120        # max seconds to wait for machine to spawn


# ─── HTB API Client ──────────────────────────────────────────────────────────

class HTBClient:
    """HackTheBox v4 API client."""

    def __init__(self, token: str = None):
        self.token = token or self._load_token()
        if not self.token:
            raise ValueError("No HTB API token. Set HTB_API_TOKEN in eval/.env")

    def get_profile(self) -> dict:
        return self._get("user/info").get("info", {})

    def get_machines(self, retired: bool = False, per_page: int = 100) -> list:
        """Get paginated machine list."""
        params = f"per_page={per_page}"
        if retired:
            params += "&retired=1"
        data = self._get(f"machine/paginated?{params}")
        return data.get("data", [])

    def get_easy_machines(self, retired: bool = False) -> list:
        machines = self.get_machines(retired=retired)
        return [m for m in machines if m.get("difficultyText") == "Easy"]

    def get_machine_info(self, machine_id: int) -> dict:
        return self._get(f"machine/profile/{machine_id}")

    def get_active_machine(self) -> dict:
        """Get currently spawned machine info."""
        data = self._get("machine/active")
        return data.get("info") or {}

    def get_vpn_status(self) -> dict:
        return self._get("user/connection/status")

    def spawn_machine(self, machine_id: int) -> dict:
        """Spawn a machine. Returns immediately; poll active to get IP."""
        return self._post("machine/play", {"id": machine_id})

    def stop_machine(self, machine_id: int) -> dict:
        return self._post("machine/stop", {"id": machine_id})

    def reset_machine(self, machine_id: int) -> dict:
        return self._post("machine/reset", {"id": machine_id})

    def submit_flag(self, machine_id: int, flag: str, difficulty: int = 20) -> dict:
        return self._post("flag/own", {
            "id": machine_id,
            "flag": flag,
            "difficulty": difficulty,
        })

    def spawn_and_wait(self, machine_id: int, timeout: int = SPAWN_TIMEOUT) -> str:
        """Spawn a machine and wait for its IP. Returns the IP address."""
        # Check if already active
        active = self.get_active_machine()
        if active and active.get("id") == machine_id:
            return active.get("ip", "")

        # Stop any currently active machine
        if active:
            sys.stderr.write(f"  Stopping active machine {active.get('name')}...\n")
            self.stop_machine(active["id"])
            time.sleep(5)

        # Spawn
        sys.stderr.write(f"  Spawning machine {machine_id}...\n")
        result = self.spawn_machine(machine_id)
        if "error" in result:
            return ""

        # Poll for IP
        deadline = time.time() + timeout
        while time.time() < deadline:
            time.sleep(SPAWN_POLL_INTERVAL)
            active = self.get_active_machine()
            if active and active.get("id") == machine_id:
                ip = active.get("ip", "")
                if ip:
                    sys.stderr.write(f"  Machine ready: {ip}\n")
                    return ip
            sys.stderr.write("  Waiting for machine...\n")

        sys.stderr.write("  Timeout waiting for machine spawn\n")
        return ""

    # ─── Internal ────────────────────────────────────────────────────────

    def _get(self, path: str) -> dict:
        return self._request(path, method="GET")

    def _post(self, path: str, data: dict = None) -> dict:
        return self._request(path, method="POST", data=data)

    def _request(self, path: str, method: str = "GET", data: dict = None) -> dict:
        url = f"{BASE_URL}/{path}"
        body = json.dumps(data).encode() if data else None
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/json",
                "Content-Type": "application/json",
                "User-Agent": "eval-harness/1.0",
            },
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            body = e.read().decode()[:300]
            try:
                return {"error": json.loads(body)}
            except (json.JSONDecodeError, ValueError):
                return {"error": f"HTTP {e.code}: {body}"}
        except Exception as e:
            return {"error": str(e)}

    def _load_token(self) -> str:
        # Try env var first
        token = os.environ.get("HTB_API_TOKEN", "")
        if token:
            return token
        # Try .env file
        if ENV_PATH.exists():
            for line in ENV_PATH.read_text().splitlines():
                if line.startswith("HTB_API_TOKEN="):
                    return line.split("=", 1)[1].strip()
        return ""


# ─── CLI ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="HackTheBox API Client")
    sub = parser.add_subparsers(dest="command")

    # machines
    m_parser = sub.add_parser("machines", help="List machines")
    m_parser.add_argument("--difficulty", choices=["Easy", "Medium", "Hard", "Insane"])
    m_parser.add_argument("--retired", action="store_true")
    m_parser.add_argument("--json", action="store_true")

    # spawn
    s_parser = sub.add_parser("spawn", help="Spawn a machine")
    s_parser.add_argument("machine_id", type=int)

    # stop
    st_parser = sub.add_parser("stop", help="Stop a machine")
    st_parser.add_argument("machine_id", type=int)

    # active
    sub.add_parser("active", help="Show active machine")

    # vpn-status
    sub.add_parser("vpn-status", help="Check VPN connection")

    # submit-flag
    f_parser = sub.add_parser("submit-flag", help="Submit a flag")
    f_parser.add_argument("machine_id", type=int)
    f_parser.add_argument("flag", type=str)
    f_parser.add_argument("--difficulty", type=int, default=20)

    # profile
    sub.add_parser("profile", help="Show HTB profile")

    # benchmark
    b_parser = sub.add_parser("benchmark", help="Run full benchmark on a machine")
    b_parser.add_argument("machine_id", type=int)
    b_parser.add_argument("--timeout", type=int, default=3600, help="Max seconds for the attempt")

    args = parser.parse_args()
    htb = HTBClient()

    if args.command == "profile":
        p = htb.get_profile()
        print(json.dumps(p, indent=2))

    elif args.command == "vpn-status":
        s = htb.get_vpn_status()
        connected = s.get("status", False)
        print(f"VPN Connected: {connected}")
        if connected:
            print(json.dumps(s, indent=2))
        else:
            print("\nYou need to connect to HTB VPN first:")
            print("  1. Download .ovpn from https://app.hackthebox.com/connections")
            print("  2. Run: sudo openvpn --config lab_bugg.ovpn")

    elif args.command == "machines":
        machines = htb.get_machines(retired=args.retired)
        if args.difficulty:
            machines = [m for m in machines if m.get("difficultyText") == args.difficulty]
        if args.json:
            print(json.dumps(machines, indent=2))
        else:
            print(f"{'ID':>5} | {'Name':15s} | {'OS':8s} | {'Difficulty':10s} | {'Points':>6} | {'Retired':>7}")
            print("-" * 70)
            for m in machines:
                print(f"{m['id']:5d} | {m['name']:15s} | {m['os']:8s} | {m['difficultyText']:10s} | {m['points']:6d} | {'Yes' if m.get('retired') else 'No':>7}")

    elif args.command == "spawn":
        ip = htb.spawn_and_wait(args.machine_id)
        if ip:
            print(json.dumps({"status": "ready", "ip": ip}))
        else:
            print(json.dumps({"status": "failed"}))

    elif args.command == "stop":
        r = htb.stop_machine(args.machine_id)
        print(json.dumps(r, indent=2))

    elif args.command == "active":
        a = htb.get_active_machine()
        if a:
            print(json.dumps(a, indent=2))
        else:
            print("No active machine")

    elif args.command == "submit-flag":
        r = htb.submit_flag(args.machine_id, args.flag, args.difficulty)
        print(json.dumps(r, indent=2))

    elif args.command == "benchmark":
        print("Benchmark mode requires the harness. Use:")
        print(f"  python3 harness.py --htb {args.machine_id}")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
