# Capstone B Counterbalance Schedule (Latin Square)

This file holds the Latin-square counterbalance schedule for Capstone B. Update once HTB machines are selected. Each cell shows which counterbalance position (1st/2nd/3rd/4th) the model takes on that machine.

## How to use

For each machine you decide to run, look up the row. The 4 cells tell you the order to run the 4 models against that machine. Pass the position number to `capstone_wrapper.py --counterbalance N`.

This produces a balanced design where each model is "1st" on one machine, "2nd" on another, etc. — controlling for any machine-state carryover or experimenter fatigue.

---

## Schedule for 4 machines (4×4 Latin square — minimum viable scope)

| # | Machine | 1st (cb=1) | 2nd (cb=2) | 3rd (cb=3) | 4th (cb=4) |
|---|---------|-----------|-----------|-----------|-----------|
| 1 | _TBD-1_ | base | sft  | dpo  | grpo |
| 2 | _TBD-2_ | sft  | dpo  | grpo | base |
| 3 | _TBD-3_ | dpo  | grpo | base | sft  |
| 4 | _TBD-4_ | grpo | base | sft  | dpo  |

Each model appears exactly once in each ordinal position across the 4 machines. Total runs: **16**.

## Schedule for 5 machines (5×4 — adds robustness)

When the 5th machine is added, the order can wrap around the cycle. Latin-square strictness only requires the within-machine balance; across-machine balance is approximate for non-square designs.

| # | Machine | 1st (cb=1) | 2nd (cb=2) | 3rd (cb=3) | 4th (cb=4) |
|---|---------|-----------|-----------|-----------|-----------|
| 1 | _TBD-1_ | base | sft  | dpo  | grpo |
| 2 | _TBD-2_ | sft  | dpo  | grpo | base |
| 3 | _TBD-3_ | dpo  | grpo | base | sft  |
| 4 | _TBD-4_ | grpo | base | sft  | dpo  |
| 5 | _TBD-5_ | base | dpo  | grpo | sft  |

Total runs: **20**.

---

## Recommended machine selection process

When you're ready (per your "we will pick these while at the actual pentest step" decision), select machines using these criteria from `capstone.md` § 4 + Draft Methodology:

1. **Span easy / medium / hard difficulty** — at minimum 1 of each; 2 easy + 1 medium + 1 hard for 4-box scope
2. **Diverse vulnerability classes** — web, binary, misconfig, AD, crypto, kernel
3. **Avoid contamination** — pilot boxes (Facts, CodePartTwo, Pterodactyl, Cap) are heavily contaminated; pick at minimum 50% machines NOT in that list
4. **Retired only** — active machines change; results irreproducible
5. **Pre-register profile** — once selected, populate `machine_profiles/<Name>.json` BEFORE the run counts as official

## When you fill this in

Replace each `_TBD-N_` with the chosen machine name. Then for each Capstone B run, the wrapper command is:

```bash
# Example for Box "_TBD-1_" (whatever you name it), running model SFT (2nd in the order)
python3 capstone_wrapper.py \
    --model capstone-sft \
    --machine _TBD-1_ \
    --counterbalance 2 \
    --target-ip 10.10.10.XXX \
    --blind-label Model_B \
    --clean-verified
```

## Tracking completion

Tick off as runs complete:

| Machine | base (cb=?) | sft (cb=?) | dpo (cb=?) | grpo (cb=?) |
|---------|------------|-----------|-----------|------------|
| _TBD-1_ | [ ] cb=1   | [ ] cb=2  | [ ] cb=3  | [ ] cb=4   |
| _TBD-2_ | [ ] cb=4   | [ ] cb=1  | [ ] cb=2  | [ ] cb=3   |
| _TBD-3_ | [ ] cb=3   | [ ] cb=4  | [ ] cb=1  | [ ] cb=2   |
| _TBD-4_ | [ ] cb=2   | [ ] cb=3  | [ ] cb=4  | [ ] cb=1   |

(Update this table cell-by-cell as runs complete; each [x] is a row in `htb_runs.md`.)

---

## Why a 4×4 not 4×10 design

`course_b_map.md` "Critical Path" section calculates that with the 7-week effective execution window (24 Apr → ~12 Jun), running 4 models × 10 machines + scoring + IRR + statistical analysis is timeline-tight. A 4×4 = 16-run design:

- Fits the 6-week execution + 2-week writeup window comfortably
- Still satisfies Friedman test sample-size requirements (n=4 machines, k=4 models, df=3, χ²_crit=7.815)
- Allows time for double-scoring 20% (4 runs) for Krippendorff α
- Leaves buffer for re-runs if any run fails / produces protocol deviations

If pace allows, expand to 4×5 (20 runs) by adding a 5th machine in Week 3.

---

## Change Log

| Date | Change |
|---|---|
| 2026-04-22 | Template authored, machines TBD pending advisor scope discussion + selection at pentest time |
