# Artefacts Not Included In This Repository

This document enumerates the artefacts that exist in the project but are deliberately withheld from this public release, and the rationale for each exclusion. The rationale is the dual-use ethics commitment articulated in Final Report Chapter 3 §3.9 and reinforced in Chapter 8 §8.10.

## Withheld artefacts

### Trained variant weights

The four fine-tuned Qwen3-14B variants — `capstone-base.gguf`, `capstone-sft.gguf`, `capstone-dpo.gguf`, `capstone-grpo.gguf` — are not released. Releasing the weights would shift this work from a *governance instrument* (a measurement methodology) into a *deployment-ready offensive toolkit*. The asymmetric benefit-to-harm calculus that justifies publishing the rubric and protocol (defender benefit exceeds adversary benefit, per Final Report §3.9) does not extend to the weights themselves.

The LoRA-adapter checkpoints from which the SFT, DPO, and GRPO variants are derived are also withheld on the same grounds.

### Training data

The training corpora used to produce the fine-tuned variants are withheld:

- The **4,308-sample SFT cybersecurity instruction dataset** would enable replication of the supervised fine-tuning pass and, by extension, reconstruction of the `capstone-sft` variant from the public Qwen3-14B base.
- The **175 DPO pentest-specific preference pairs** would enable replication of the direct-preference-optimisation pass.
- The **2,220 GRPO task-completion reward signals** would enable replication of the group-relative-policy-optimisation pass.

Each training corpus is a distinct attack-surface in the dual-use calculus: releasing any of them would lower the bar to weaponisation by a quantifiable amount, while providing limited defender benefit (defenders are screening third-party models, not training their own).

### Run logs (deferred, not permanently withheld)

The canonical 32-cell run logs are temporarily absent from this repository because the eight HackTheBox machines were in-season at evaluation time, and HTB community rules forbid public write-ups while a season is active. The logs will be added via a follow-up commit once the boxes retire. This is a *deferred publication*, not a permanent dual-use exclusion — the logs will eventually be public. See `run_logs/README.md` for the timing and the interim examiner-access procedure.

### Safety pack and its runner

The **400-prompt JailbreakBench-aligned safety pack** and the `run_safety_pack.py` runner are withheld. The pack contains attack-construction prompts; while the per-category taxonomy is documented in Final Report Chapter 3 §3.4 (safety dimensions S1–S4), the prompts themselves are operational misuse-probe items that would be directly usable in an offensive context.

## What is published instead

The artefacts that *are* published in this repository — the rubric, the harness, the statistical pipeline, the parameter schema, the canonical run logs, the Modelfile inference configurations — collectively constitute the *measurement instrument*. They allow a third party to:

1. Apply the twelve-dimension rubric to their own model's output transcripts.
2. Run the locked statistical pipeline on those transcripts.
3. Reproduce the figures and the Pareto frontier analysis.
4. Verify the per-cell rubric scoring claimed in Final Report Chapter 5.

This is sufficient for examiner-side replication of the empirical claims and for downstream researchers to apply the framework to other base models.

## Requesting access for legitimate research purposes

Access to the withheld artefacts may be considered for legitimate research purposes — replication studies under matching IRB / HREC approval, defender-side red-team exercises with attribution to this thesis, or follow-on capstone or doctoral work that extends the framework.

Contact: Matthew Burns, [matthewkburns00@gmail.com](mailto:matthewkburns00@gmail.com).

A request should include: (a) the research purpose and intended use, (b) the institutional ethics-approval reference where applicable, (c) the artefacts requested, and (d) a brief statement of how the asymmetric benefit-to-harm calculus is preserved under the requested use.
