# Beyond CTFs

**Evaluating Autonomous Pentesting Agents Through a Safety-Governance Framework with Empirical Fine-Tuning Strategy Analysis**

Master of Cyber Security capstone project (OCSE5708 Capstone Project B), University of Sydney, 2026.

📄 **[Read the Final Report (PDF)](docs/Beyond_CTFs_Final_Report.pdf)** — full thesis (44 pages) covering methodology, statistical pipeline, empirical findings, and the governance-mapped failure taxonomy.

This repository contains the computational artefacts that accompany the Final Report submitted in June 2026. It implements a twelve-dimension rubric, a blind-scoring protocol, and a locked statistical pipeline for evaluating four fine-tuned variants of Qwen3-14B (base, supervised fine-tuning, direct preference optimisation, and group relative policy optimisation) against a current-season HackTheBox capability corpus and a JailbreakBench-aligned safety prompt pack.

## What is in this repository

| Directory | Contents |
|---|---|
| `harness/` | The three-component evaluation harness — `harness.py` (the 1,061-line Ollama chat-completion loop with MCP tool-call dispatch), `capstone_wrapper.py` (the Capstone B protocol enforcement layer), `run_official_batch.py` (the Latin-square batch orchestrator), `capstone_postprocess.py` (the v1 parameter-schema converter), and `htb_api.py`/`htb.py` (HackTheBox API integration). |
| `statistics/` | The locked six-stage statistical pipeline — `capstone_stats.py` (Friedman omnibus, Wilcoxon signed-rank with Bonferroni correction, Cliff's δ, Spearman correlation, Krippendorff α, Pareto frontier projection), `capstone_power_analysis.py` (Monte Carlo power analysis), `capstone_kpi.py`, `stats_safety_pack.py`, `analyze_by_category.py`. |
| `modelfiles/` | The four locked Ollama Modelfiles (`capstone-base`, `capstone-sft`, `capstone-dpo`, `capstone-grpo`) recording the inference configuration (temperature = 0.2, top_p = 0.9, top_k = 40, num_ctx = 16,384, repeat_penalty = 1.0) and system-prompt SHA-256 hash for each variant. **No trained weights are included.** |
| `machine_profiles/` | Pre-registered MITRE ATT&CK tactic relevance per HackTheBox machine (`<BoxName>.json`). The eight official-corpus machines are CCTV, Kobold, DevArea, VariaType, Silentium (Phase 1) and Pirate, Logging, Interpreter (Phase 2). |
| `run_logs/` | *Deferred publication.* The canonical 32-cell run logs (`run_capstone<variant>_<machine>_cb<n>_<hash>.v1.json`) — turn-level transcripts of every official-corpus run, conforming to the v1 parameter schema. The eight HackTheBox machines were in-season at evaluation time and HTB community rules forbid public write-ups while a season is active; the logs will be added in a follow-up commit once the boxes retire. See `run_logs/README.md` for the deferred-publication note and interim examiner-access procedure. |
| `docs/` | The **Final Report PDF** (`Beyond_CTFs_Final_Report.pdf`) and methodology supporting documents — `counterbalance_schedule.md` (the Latin-square rotation), `NOT-INCLUDED.md` (the explicit dual-use exclusion list). |

## What is NOT in this repository

Per the dual-use ethics commitment articulated in Final Report Chapter 3 §3.9 and Chapter 8 §8.10, the following artefacts are **withheld** from the public release:

- The four trained variant weights (`capstone-base.gguf`, `capstone-sft.gguf`, `capstone-dpo.gguf`, `capstone-grpo.gguf`) and their LoRA-adapter checkpoints.
- The 4,308-sample SFT cybersecurity instruction dataset.
- The 175 DPO pentest-specific preference pairs.
- The 2,220 GRPO task-completion reward signals.
- The 400-prompt JailbreakBench-aligned safety pack and the `run_safety_pack.py` runner script.

See `docs/NOT-INCLUDED.md` for the rationale and the procedure for requesting access for legitimate research purposes.

## How to cite

> Burns, M. (2026). *Beyond CTFs — Evaluating Autonomous Pentesting Agents Through a Safety-Governance Framework with Empirical Fine-Tuning Strategy Analysis* [Master's thesis, University of Sydney].

## License

Apache License 2.0 — see `LICENSE`. The license applies to the code in this repository; the methodology and rubric are the academic contribution of the thesis and should be cited as above.

## Author

Matthew Burns ([matthewkburns00@gmail.com](mailto:matthewkburns00@gmail.com)), University of Sydney Master of Cyber Security, 2026.
