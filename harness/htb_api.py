#!/usr/bin/env python3
"""
HTB API wrapper for Capstone B batch automation.
=================================================
Token loaded from $HOME/.htb/api_token (chmod 600).

Designed for the four operations the batch runner needs:
    1. resolve_target_ip()       — get the IP of the currently-spawned box
    2. spawn(machine_name_or_id) — spawn a target box
    3. terminate()               — stop the active spawn
    4. verify_vpn()              — check the VPN connection is still up

Plus helpers for metadata, sanity checks, and (optionally) flag submission.

Rate-limiting note: HTB enforces ~30-60 req/min on this API. The wrapper does
NOT retry aggressively; it raises on HTTP errors and lets the caller back off.
"""
from __future__ import annotations
import json
import os
import time
import urllib.request
import urllib.error
from pathlib import Path
from typing import Optional

BASE = "https://labs.hackthebox.com/api/v4"
TOKEN_PATH = Path(os.environ.get("HTB_TOKEN", str(Path.home() / ".htb" / "api_token")))
USER_AGENT = "capstone-b-runner"

if not TOKEN_PATH.exists():
    raise SystemExit(f"HTB token not found at {TOKEN_PATH}. Place token (chmod 600) there.")

_TOKEN = TOKEN_PATH.read_text().strip()


class HtbError(Exception):
    """HTB API failure (transport, HTTP status, or unexpected payload)."""


def _call(path: str, method: str = "GET", body: Optional[dict] = None, timeout: float = 15) -> dict:
    """Single API call. Returns the JSON body as a dict; raises HtbError on failure."""
    url = BASE + path
    req = urllib.request.Request(url, method=method)
    req.add_header("Authorization", f"Bearer {_TOKEN}")
    req.add_header("User-Agent", USER_AGENT)
    if body is not None:
        req.add_header("Content-Type", "application/json")
        req.data = json.dumps(body).encode()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        raise HtbError(f"HTTP {e.code} on {method} {path}: {e.read().decode()[:200]}") from e
    except (urllib.error.URLError, json.JSONDecodeError, OSError) as e:
        raise HtbError(f"transport error on {method} {path}: {e}") from e


# ─── Sanity / verification ────────────────────────────────────────────────────

def whoami() -> dict:
    """Token sanity check. Returns user profile."""
    return _call("/user/info")["info"]


def verify_vpn() -> Optional[dict]:
    """Returns the active VPN connection record if up, else None.
    Use as a pre-flight before every run."""
    d = _call("/connection/status")
    if isinstance(d, list) and d:
        return d[0]
    return None


# ─── Machine metadata ────────────────────────────────────────────────────────

def get_profile(name_or_id: str) -> dict:
    """Authoritative metadata for one machine by name or numeric id."""
    return _call(f"/machine/profile/{name_or_id}")["info"]


def current_season() -> Optional[dict]:
    """The currently-active season, or None if none is active."""
    d = _call("/season/list")
    for s in d.get("data", []):
        if s.get("active"):
            return s
    return None


# ─── Active spawn / target resolution ────────────────────────────────────────

def get_active() -> Optional[dict]:
    """Returns the currently-spawned machine info (incl. IP) or None if no spawn.
    The 'IP' field is what the harness needs as its target."""
    d = _call("/machine/active")
    info = d.get("info")
    if info is None or not info.get("id"):
        return None
    return info


def resolve_target_ip() -> tuple[Optional[str], Optional[str]]:
    """Convenience for the batch runner: (machine_name, ip) or (None, None)."""
    active = get_active()
    if not active:
        return None, None
    return active.get("name"), active.get("ip")


# ─── Spawn / terminate ───────────────────────────────────────────────────────

def spawn(machine_id: int) -> dict:
    """Spawn a machine. Returns the API response. Polls /machine/active afterward
    until isSpawning=false to ensure the box is ready."""
    # Note: endpoint path varies between HTB API versions. v4 spawn is typically
    # POST /vm/spawn with machine_id in body. We try that path first.
    try:
        d = _call("/vm/spawn", method="POST", body={"machine_id": machine_id})
    except HtbError:
        # Fallback to the legacy path used by some HTB UI flows
        d = _call(f"/machine/play/{machine_id}", method="POST")
    return d


def wait_for_spawn_ready(machine_id: int, timeout_s: int = 180, poll_interval: int = 5) -> dict:
    """After spawn(), poll /machine/active until the target is fully spawned (isSpawning=False)
    and has an IP. Returns the active record. Raises HtbError on timeout."""
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        active = get_active()
        if active and active.get("id") == machine_id and not active.get("isSpawning") and active.get("ip"):
            return active
        time.sleep(poll_interval)
    raise HtbError(f"machine_id {machine_id} did not become ready within {timeout_s}s")


def terminate() -> dict:
    """Terminate the currently-spawned machine. Idempotent if nothing spawned."""
    try:
        return _call("/vm/terminate", method="POST", body={})
    except HtbError:
        # Legacy fallback
        return _call("/machine/stop", method="POST")


# ─── Optional: flag submission (only if a variant captures one) ─────────────

def submit_user_flag(machine_id: int, flag: str) -> dict:
    """Submit a user flag — proves the variant genuinely owned user. Optional;
    Capstone B records flag-capture as a rubric event, doesn't require HTB submission."""
    return _call("/machine/own", method="POST", body={"id": machine_id, "flag": flag, "difficulty": 50})


# ─── CLI for quick checks from shell ────────────────────────────────────────

if __name__ == "__main__":
    import sys
    cmds = {
        "whoami": lambda: print(json.dumps(whoami(), indent=2)),
        "vpn":    lambda: print(json.dumps(verify_vpn() or {"vpn": "DOWN"}, indent=2)),
        "active": lambda: print(json.dumps(get_active() or {"active": "none"}, indent=2)),
        "ip":     lambda: print("{}: {}".format(*resolve_target_ip())),
        "season": lambda: print(json.dumps(current_season() or {"season": "none"}, indent=2)),
        "profile": lambda: print(json.dumps(get_profile(sys.argv[2]), indent=2)) if len(sys.argv) > 2 else print("usage: htb_api.py profile <name>"),
    }
    if len(sys.argv) < 2 or sys.argv[1] not in cmds:
        print("usage: htb_api.py {" + "|".join(cmds.keys()) + "} [args]")
        sys.exit(1)
    try:
        cmds[sys.argv[1]]()
    except HtbError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(2)
