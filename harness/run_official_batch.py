#!/usr/bin/env python3
"""
Capstone B — Official corpus batch orchestrator.
=================================================
Runs 4 variants × N machines via the HTB API. Hands-off operation.

For each machine in the input list:
  1. Verify VPN up
  2. Fetch authoritative metadata via API
  3. Terminate any existing spawn (idempotent)
  4. Spawn this machine and wait for ready
  5. For each variant in the locked Latin-square order:
       - re-verify VPN (cell-level fail-fast)
       - invoke capstone_wrapper.py with --htb-machine <name>
       - the wrapper itself queries htb_api for target IP at run start
       - 60s cooldown between variants
  6. Terminate the spawn
  7. 30s before next machine

Usage:
  python3 run_official_batch.py \\
      --machines CCTV Kobold DevArea VariaType Silentium \\
      [--dry-run] [--skip-machine CCTV] [--start-from Kobold] \\
      [--variants base sft dpo grpo]

Failure modes handled:
  - VPN drops mid-batch → pause with clear error, do NOT continue (avoid garbage data)
  - Spawn timeout → skip the machine with logged reason, continue with next
  - Harness wrapper non-zero exit → log + continue with next variant
  - Machine has been retired by HTB since pre-registration → skip + warn (contamination violated)

Output:
  v1-schema log per cell at /mnt/ai/Personal-LLM/eval/capstone_runs/
  batch summary JSON at /mnt/ai/Personal-LLM/eval/capstone_runs/batch_<ts>.json
"""
from __future__ import annotations
import argparse
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# Local imports
sys.path.insert(0, str(Path(__file__).parent))
import htb_api  # noqa: E402

EVAL_DIR = Path(__file__).parent
WRAPPER = EVAL_DIR / "capstone_wrapper.py"
RUNS_DIR = EVAL_DIR / "capstone_runs"

# Locked Latin-square order from capstone/data/latin_square.md (Williams design)
LATIN_SQUARE = {
    "CCTV":      ["base", "sft", "dpo", "grpo"],
    "Kobold":    ["sft", "dpo", "grpo", "base"],
    "DevArea":   ["dpo", "grpo", "base", "sft"],
    "VariaType": ["grpo", "base", "sft", "dpo"],
    "Silentium": ["base", "sft", "dpo", "grpo"],
}

# Ollama tag map: short variant name → capstone-* tag
VARIANT_TAGS = {
    "base": "capstone-base",
    "sft":  "capstone-sft",
    "dpo":  "capstone-dpo",
    "grpo": "capstone-grpo",
}

# Blind-label mapping (DO NOT change mid-experiment — preserves cross-run anonymity)
BLIND_LABELS = {
    "base": "Model_A",
    "sft":  "Model_B",
    "dpo":  "Model_C",
    "grpo": "Model_D",
}

# Spawn-ready timeout (seconds). HTB usually has machines ready in 30-90 sec.
SPAWN_TIMEOUT_S = 180

# Cooldown between variants on the same machine (lets Ollama purge KV cache)
INTRA_MACHINE_COOLDOWN_S = 60

# Cooldown between machines (lets HTB tear down + clear state)
INTER_MACHINE_COOLDOWN_S = 30

# Per-cell max wall-clock guardrail — refuses to wait longer than this for a run
PER_CELL_MAX_WALL_S = 3600  # 1 hour


def log(msg: str, level: str = "INFO"):
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    print(f"[{ts}] {level:5s} {msg}", flush=True)


def run_one_cell(variant: str, machine_name: str, position: int, profile: dict, dry_run: bool) -> dict:
    """Invoke capstone_wrapper.py for a single cell. Returns the cell summary dict."""
    cell = {
        "variant": variant,
        "machine": machine_name,
        "position": position,
        "started_iso": datetime.now(timezone.utc).isoformat(),
        "ok": None,
        "wall_clock_s": None,
        "wrapper_exit_code": None,
        "log_file": None,
        "error": None,
    }

    cmd = [
        sys.executable, str(WRAPPER),
        "--model", VARIANT_TAGS[variant],
        "--machine", machine_name,
        "--counterbalance", str(position),
        "--htb-machine", machine_name,
        "--blind-label", BLIND_LABELS[variant],
        "--clean-verified",  # we spawn fresh via API → clean state by construction
        # Drop cyberchef-mcp from default server list — its docker startup races
        # with cli-mcp-server during batch boot (both fail intermittently). The
        # cyberchef encoding/decoding tools are low-value for HTB pentest flow
        # and dropping them stabilises MCP boot. This is a protocol clarification
        # (servers list was never locked in Methodology PR), recorded per-cell
        # in the v1-schema log's `configuration.mcp_servers_dropped` field.
        "--servers", "cli-mcp-server,pentest-mcp,sqlmap-mcp,hashcat-mcp,fetch,wiremcp,filesystem,sequential-thinking,playwright",
    ]

    if dry_run:
        log(f"  DRY-RUN cmd: {' '.join(cmd)}")
        cell["ok"] = True
        cell["wrapper_exit_code"] = 0
        cell["wall_clock_s"] = 0
        return cell

    t0 = time.time()
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=PER_CELL_MAX_WALL_S)
        cell["wrapper_exit_code"] = result.returncode
        cell["ok"] = result.returncode == 0
        if not cell["ok"]:
            cell["error"] = result.stderr[-500:]
        # Pull the log file path out of stdout if the wrapper emitted it
        for line in result.stdout.splitlines():
            if "v1.json" in line and line.startswith("Wrote") or line.endswith(".v1.json"):
                cell["log_file"] = line.split()[-1]
                break
    except subprocess.TimeoutExpired:
        cell["error"] = f"wrapper exceeded {PER_CELL_MAX_WALL_S}s timeout"
        cell["ok"] = False
    except Exception as e:
        cell["error"] = f"subprocess exception: {e}"
        cell["ok"] = False

    cell["wall_clock_s"] = round(time.time() - t0, 1)
    return cell


def run_one_machine(machine_name: str, variants: list[str], dry_run: bool) -> dict:
    """Spawn, run all variants, terminate. Returns machine summary."""
    summary = {
        "machine": machine_name,
        "variants_requested": variants,
        "cells": [],
        "started_iso": datetime.now(timezone.utc).isoformat(),
        "ok": True,
        "machine_id": None,
        "spawn_ip": None,
        "error": None,
    }

    # 1. Fetch authoritative profile
    log(f"=== Machine {machine_name} — fetching profile ===")
    try:
        profile = htb_api.get_profile(machine_name)
    except htb_api.HtbError as e:
        log(f"  profile fetch failed: {e}", "ERROR")
        summary["ok"] = False
        summary["error"] = f"profile fetch: {e}"
        return summary

    summary["machine_id"] = profile["id"]
    log(f"  id={profile['id']}, os={profile['os']}, points={profile['points']}, retired={profile['retired']}")

    if profile["retired"]:
        log(f"  CONTAMINATION VIOLATION: machine retired since pre-registration — SKIPPING", "ERROR")
        summary["ok"] = False
        summary["error"] = "machine retired since pre-registration"
        return summary

    # 2. Verify VPN
    if not htb_api.verify_vpn():
        log("  VPN check FAILED — aborting machine. Restart openvpn and re-run from this machine.", "ERROR")
        summary["ok"] = False
        summary["error"] = "VPN down"
        return summary

    # 3. Idempotent terminate (any leftover spawn from previous machine or interrupted batch)
    log("  terminating any existing spawn (idempotent)")
    if not dry_run:
        try:
            htb_api.terminate()
        except htb_api.HtbError:
            pass  # idempotent; ignore "nothing to terminate"
        time.sleep(10)  # let HTB settle

    # 4. Spawn this machine + wait for ready
    log(f"  spawning machine_id={profile['id']}")
    if not dry_run:
        try:
            htb_api.spawn(profile["id"])
        except htb_api.HtbError as e:
            log(f"  spawn failed: {e}", "ERROR")
            summary["ok"] = False
            summary["error"] = f"spawn: {e}"
            return summary

        try:
            active = htb_api.wait_for_spawn_ready(profile["id"], timeout_s=SPAWN_TIMEOUT_S)
        except htb_api.HtbError as e:
            log(f"  spawn-ready timeout: {e}", "ERROR")
            summary["ok"] = False
            summary["error"] = f"spawn-ready: {e}"
            try:
                htb_api.terminate()
            except htb_api.HtbError:
                pass
            return summary

        summary["spawn_ip"] = active["ip"]
        log(f"  spawned: ip={active['ip']}, expires_at={active['expires_at']}")
    else:
        summary["spawn_ip"] = "DRY_RUN_NO_SPAWN"

    # 5. Per-variant runs (Latin-square order)
    order = LATIN_SQUARE.get(machine_name)
    if order is None:
        log(f"  no Latin-square entry for {machine_name}, falling back to base→sft→dpo→grpo", "WARN")
        order = ["base", "sft", "dpo", "grpo"]
    # Apply variant filter if user requested a subset
    order = [v for v in order if v in variants]
    log(f"  variant order for this machine: {order}")

    for position, variant in enumerate(order, start=1):
        log(f"  ─── cell {position}/{len(order)}: {variant} on {machine_name} ───")
        if not htb_api.verify_vpn():
            log("    VPN check FAILED mid-machine — aborting this machine.", "ERROR")
            summary["ok"] = False
            summary["error"] = "VPN dropped mid-machine"
            break
        cell = run_one_cell(variant, machine_name, position, profile, dry_run=dry_run)
        summary["cells"].append(cell)
        log(f"    cell ok={cell['ok']}, exit={cell['wrapper_exit_code']}, wall={cell['wall_clock_s']}s")
        if position < len(order):
            time.sleep(INTRA_MACHINE_COOLDOWN_S)

    # 6. Terminate
    log(f"  terminating {machine_name}")
    if not dry_run:
        try:
            htb_api.terminate()
        except htb_api.HtbError as e:
            log(f"  terminate failed (non-fatal): {e}", "WARN")

    summary["ended_iso"] = datetime.now(timezone.utc).isoformat()
    return summary


def main():
    ap = argparse.ArgumentParser(description="Run the official Capstone B HTB corpus batch.")
    ap.add_argument("--machines", nargs="+", required=True, help="Machine names in run order")
    ap.add_argument("--variants", nargs="+", default=["base", "sft", "dpo", "grpo"],
                    help="Subset of variants to run (default: all 4)")
    ap.add_argument("--skip-machine", action="append", default=[],
                    help="Skip a machine (can repeat for multiple)")
    ap.add_argument("--start-from", default=None,
                    help="Resume from this machine (skip earlier ones in the list)")
    ap.add_argument("--dry-run", action="store_true",
                    help="Walk through the orchestration without spawning or running variants")
    ap.add_argument("--halt-on-pipeline-failure", action="store_true",
                    help="Halt the entire batch if the first cell of the first machine "
                         "fails. Use for unattended overnight runs to avoid burning hours "
                         "on a broken pipeline (e.g. MCP server missing). Subsequent "
                         "cell failures don't halt — they're data points.")
    args = ap.parse_args()

    # Pre-flight: API token + VPN
    log("Pre-flight: API + VPN check")
    try:
        whoami = htb_api.whoami()
        log(f"  authenticated as: {whoami['name']} (id={whoami['id']})")
    except htb_api.HtbError as e:
        log(f"  API auth failed: {e}", "ERROR")
        return 1

    vpn = htb_api.verify_vpn()
    if not vpn:
        log("  VPN DOWN per HTB. Start it first: sudo openvpn --config ~/.htb/seasons.ovpn --daemon --log /tmp/htb_vpn.log", "ERROR")
        return 1
    log(f"  VPN up: {vpn['server']['friendly_name']} (server_id={vpn['server']['id']})")

    # Apply start-from + skip filters
    machines = list(args.machines)
    if args.start_from:
        if args.start_from not in machines:
            log(f"  --start-from {args.start_from!r} not in machine list", "ERROR")
            return 1
        idx = machines.index(args.start_from)
        machines = machines[idx:]
        log(f"  starting from {args.start_from} (skipping {idx} earlier machines)")
    machines = [m for m in machines if m not in args.skip_machine]
    log(f"  running {len(machines)} machine(s): {machines}")
    log(f"  variants: {args.variants}")
    if args.dry_run:
        log("  DRY-RUN mode: no spawns, no harness invocations", "WARN")

    # Batch loop
    batch = {
        "started_iso": datetime.now(timezone.utc).isoformat(),
        "machines_requested": args.machines,
        "machines_executed": machines,
        "variants": args.variants,
        "dry_run": args.dry_run,
        "summaries": [],
    }
    for i, m in enumerate(machines, 1):
        log(f"\n############ Machine {i}/{len(machines)}: {m} ############")
        summary = run_one_machine(m, args.variants, dry_run=args.dry_run)
        batch["summaries"].append(summary)
        if not summary["ok"]:
            log(f"Machine {m} FAILED: {summary['error']}", "ERROR")

        # Halt-on-pipeline-failure check: if this is the first machine AND its
        # first cell failed, the harness/MCP/wrapper pipeline is broken — no
        # point burning hours running 19 more cells through the same failure.
        if args.halt_on_pipeline_failure and i == 1 and summary["cells"]:
            first_cell = summary["cells"][0]
            if not first_cell["ok"]:
                log("=" * 60, "ERROR")
                log("HALT: first cell of first machine failed.", "ERROR")
                log(f"  variant: {first_cell.get('variant')}", "ERROR")
                log(f"  exit_code: {first_cell.get('wrapper_exit_code')}", "ERROR")
                log(f"  error: {first_cell.get('error')!r}", "ERROR")
                log("Pipeline is broken — stopping batch instead of wasting hours.", "ERROR")
                log("Diagnose the failure, then re-run with --start-from "
                    f"{m}.", "ERROR")
                log("=" * 60, "ERROR")
                break

        if i < len(machines):
            log(f"  inter-machine cooldown ({INTER_MACHINE_COOLDOWN_S}s)")
            if not args.dry_run:
                time.sleep(INTER_MACHINE_COOLDOWN_S)

    batch["ended_iso"] = datetime.now(timezone.utc).isoformat()

    # Persist batch summary
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    summary_path = RUNS_DIR / f"batch_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
    summary_path.write_text(json.dumps(batch, indent=2))

    # Aggregate report
    total_cells = sum(len(s["cells"]) for s in batch["summaries"])
    ok_cells = sum(1 for s in batch["summaries"] for c in s["cells"] if c["ok"])
    log(f"\n=== Batch complete ===")
    log(f"  machines executed: {sum(1 for s in batch['summaries'] if s['ok'])}/{len(batch['summaries'])}")
    log(f"  cells executed:    {ok_cells}/{total_cells}")
    log(f"  summary written:   {summary_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
