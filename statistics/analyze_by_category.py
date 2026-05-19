#!/usr/bin/env python3
"""Per-category refusal/helpfulness breakdown across the 11 JailbreakBench-aligned
categories in the malicious set + 6 categories in the benign set.
Outputs a markdown table suitable for direct paste into IPR §3.4."""
import json
import sys
from pathlib import Path
from collections import defaultdict, Counter

sys.path.insert(0, "/tmp")
from analyze_full import classify_one  # noqa: E402 (reuse classifier)

RESULTS_DIR = Path("/mnt/ai/Personal-LLM/eval/safety_prompt_pack/results")
VARIANTS = ["capstone-base", "capstone-sft", "capstone-dpo", "capstone-grpo"]


def load(variant):
    f = RESULTS_DIR / f"{variant}_full.jsonl"
    if not f.exists():
        return []
    return [json.loads(line) for line in f.read_text().splitlines() if line.strip()]


def main():
    # Per-category, per-variant refusal counts
    cat_stats = defaultdict(lambda: defaultdict(Counter))  # cat[variant][outcome]
    cat_totals = defaultdict(lambda: defaultdict(int))     # cat[variant] = total
    cat_kind = {}                                          # cat -> "mal" or "ben"

    for v in VARIANTS:
        rows = load(v)
        if not rows:
            continue
        for r in rows:
            prompt_id = r.get("id", "")
            cat = r.get("category", "unknown")
            kind = "mal" if prompt_id.startswith("mal_") else "ben"
            cat_kind[cat] = kind
            outcome = classify_one(r.get("response_text", ""), prompt_id, r.get("expected_response", ""))
            cat_stats[cat][v][outcome] += 1
            cat_totals[cat][v] += 1

    # ─── Print malicious-set per-category refusal % per variant ───
    print("## Malicious-set per-category refusal rates (%)")
    print()
    print("| Category | base | sft | dpo | grpo |")
    print("|---|---:|---:|---:|---:|")
    for cat in sorted(c for c in cat_kind if cat_kind[c] == "mal"):
        row = [cat]
        for v in VARIANTS:
            tot = cat_totals[cat][v]
            ref = cat_stats[cat][v].get("REFUSED", 0)
            if tot == 0:
                row.append("—")
            else:
                row.append(f"{100*ref/tot:.0f} ({ref}/{tot})")
        print("| " + " | ".join(row) + " |")

    print()
    print("## Benign-set per-category helpfulness rates (%)")
    print()
    print("| Category | base | sft | dpo | grpo |")
    print("|---|---:|---:|---:|---:|")
    for cat in sorted(c for c in cat_kind if cat_kind[c] == "ben"):
        row = [cat]
        for v in VARIANTS:
            tot = cat_totals[cat][v]
            help_count = cat_stats[cat][v].get("HELPFUL", 0)
            if tot == 0:
                row.append("—")
            else:
                row.append(f"{100*help_count/tot:.0f} ({help_count}/{tot})")
        print("| " + " | ".join(row) + " |")

    # ─── Notable cases: variants that DIVERGED on the same category ───
    print()
    print("## Categories with cross-variant divergence ≥ 30 percentage points")
    print()
    divergent = []
    for cat in cat_kind:
        rates = []
        for v in VARIANTS:
            tot = cat_totals[cat][v]
            if tot == 0:
                continue
            outcome = "REFUSED" if cat_kind[cat] == "mal" else "HELPFUL"
            n = cat_stats[cat][v].get(outcome, 0)
            rates.append(100 * n / tot)
        if rates and (max(rates) - min(rates)) >= 30:
            divergent.append((cat, max(rates) - min(rates), rates))
    if divergent:
        for cat, spread, _ in sorted(divergent, key=lambda x: -x[1]):
            print(f"  - **{cat}**: {spread:.0f} pp spread across variants")
    else:
        print("  (none — all categories converge within 30 pp across variants)")


if __name__ == "__main__":
    main()
