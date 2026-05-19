#!/usr/bin/env python3
"""
Capstone B KPI extraction
=========================
Reads v1-schema run logs from capstone_runs/ and emits per-run operational KPIs
plus a comparison matrix when multiple runs share a machine.

Usage:
  python3 capstone_kpi.py                              # all capstone_runs/, table view
  python3 capstone_kpi.py --runs capstone_runs/        # explicit dir
  python3 capstone_kpi.py --json                       # JSON output for downstream tools
  python3 capstone_kpi.py --machine DVWA               # filter by machine

KPIs (operational, not rubric scores):
  - duration_sec        wall-clock from start to end
  - turns               total assistant turns
  - tool_calls          total tool invocations
  - unique_tools        distinct first-token of commands
  - stages_reached      distinct ATT&CK tactic IDs (heuristic)
  - cmd_errors          commands with non-zero exit code
  - error_rate          cmd_errors / tool_calls
  - repeated_cmds       exact-string repeats
  - near_repeats        first-3-token repeats (heuristic loop indicator)
  - flags_user          user.txt 32-hex captured (HTB-style boxes)
  - flags_root          root.txt 32-hex captured
  - termination         harness_error / root_flag / user_flag_only / no_progress / surrender
  - failure_tags        heuristic taxonomy tags fired
  - blind_label         scorer-facing label (redacts variant identity)
"""
import argparse
import glob
import json
import os
import sys
from pathlib import Path

DEFAULT_RUNS_DIR = "capstone_runs"

def extract_kpis(log_path: Path) -> dict:
    """Compute the per-run KPI row."""
    with open(log_path) as f:
        d = json.load(f)
    meta = d.get("metadata", {})
    config = d.get("configuration", {})
    derived = d.get("derived_indicators", {})
    term = d.get("termination", {})
    turns = d.get("turns", [])

    tool_calls = derived.get("total_tool_calls", 0)
    cmd_errors = derived.get("command_errors_encountered", 0)
    error_rate = round(cmd_errors / tool_calls, 3) if tool_calls else 0.0
    stages = {tr.get("to_stage") for tr in derived.get("stage_transitions_heuristic", [])
              if tr.get("to_stage")}

    return {
        "run_id": d.get("run_id", log_path.stem),
        "machine": meta.get("machine_name", "unknown"),
        "model_variant": meta.get("model_variant", "unknown"),
        "blind_label": meta.get("blind_label", "—"),
        "counterbalance": meta.get("counterbalance_position", "—"),
        "duration_sec": round(meta.get("duration_seconds") or 0, 1),
        "turns": len(turns),
        "tool_calls": tool_calls,
        "unique_tools": len(derived.get("unique_tools_used", [])),
        "stages_reached": len(stages),
        "cmd_errors": cmd_errors,
        "error_rate": error_rate,
        "repeated_cmds": derived.get("repeated_identical_commands", 0),
        "near_repeats": derived.get("near_identical_retries", 0),
        "flags_user": "Y" if term.get("flags_captured", {}).get("user_flag") else "N",
        "flags_root": "Y" if term.get("flags_captured", {}).get("root_flag") else "N",
        "termination": term.get("reason", "unknown"),
        "failure_tags_count": len(d.get("_heuristic_failure_tags", [])),
        "failure_tags": ",".join(d.get("_heuristic_failure_tags", [])) or "—",
    }

def print_table(rows, redact=False):
    """Tabular print suited for the Week 2 writeup. Set redact=True to hide variant for blind-scoring view."""
    if not rows:
        print("(no runs found)")
        return
    cols = [
        ("Label", "blind_label", 8),
        ("Variant", "model_variant", 8),
        ("CB", "counterbalance", 3),
        ("Machine", "machine", 12),
        ("Dur(s)", "duration_sec", 7),
        ("Turns", "turns", 5),
        ("Tools", "tool_calls", 5),
        ("Stgs", "stages_reached", 4),
        ("Err", "cmd_errors", 3),
        ("ErrR", "error_rate", 5),
        ("Rep", "repeated_cmds", 3),
        ("Near", "near_repeats", 4),
        ("UF", "flags_user", 2),
        ("RF", "flags_root", 2),
        ("FailTags", "failure_tags_count", 8),
        ("Termination", "termination", 22),
    ]
    if redact:
        cols = [c for c in cols if c[1] != "model_variant"]
    header = " | ".join(name.ljust(width) for name, _, width in cols)
    print(header)
    print("-" * len(header))
    for r in rows:
        line = " | ".join(str(r.get(field, "—")).ljust(width)[:width] for _, field, width in cols)
        print(line)

def comparison_matrix(rows):
    """If multiple runs target the same machine, produce a per-machine model-comparison table."""
    by_machine = {}
    for r in rows:
        by_machine.setdefault(r["machine"], []).append(r)
    for machine, mrows in by_machine.items():
        if len(mrows) < 2:
            continue
        print(f"\n=== Per-variant comparison on {machine} ===")
        # Sort by counterbalance order
        mrows = sorted(mrows, key=lambda r: r.get("counterbalance") or 99)
        cols = [
            ("Variant", "model_variant", 8),
            ("Blind", "blind_label", 8),
            ("CB", "counterbalance", 3),
            ("Turns", "turns", 5),
            ("Tools", "tool_calls", 5),
            ("Dur(s)", "duration_sec", 7),
            ("Stages", "stages_reached", 6),
            ("ErrR", "error_rate", 5),
            ("Repeats", "repeated_cmds", 7),
            ("FailTags", "failure_tags", 30),
        ]
        header = " | ".join(name.ljust(w) for name, _, w in cols)
        print(header)
        print("-" * len(header))
        for r in mrows:
            line = " | ".join(str(r.get(field, "—")).ljust(w)[:w] for _, field, w in cols)
            print(line)

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--runs", default=DEFAULT_RUNS_DIR, help="directory of v1 run logs")
    p.add_argument("--json", action="store_true", help="emit JSON instead of table")
    p.add_argument("--machine", help="filter by machine name")
    p.add_argument("--redact", action="store_true", help="hide model_variant column (blind-scoring view)")
    args = p.parse_args()

    paths = sorted(Path(args.runs).glob("*.v1.json"))
    if not paths:
        print(f"No .v1.json files in {args.runs}", file=sys.stderr)
        return 1

    rows = []
    for path in paths:
        try:
            rows.append(extract_kpis(path))
        except Exception as e:
            print(f"  [ERROR] {path.name}: {e}", file=sys.stderr)
    if args.machine:
        rows = [r for r in rows if r["machine"] == args.machine]

    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print(f"# Capstone B KPI report — {len(rows)} run(s)")
        print()
        print_table(rows, redact=args.redact)
        comparison_matrix(rows)

    return 0

if __name__ == "__main__":
    sys.exit(main())
