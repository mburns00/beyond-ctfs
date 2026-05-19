# Capstone B — Locked Modelfile Templates

All 4 variants use identical inference config. Only the FROM source differs.

## Proposed locked config (pending Matthew approval)

| Parameter | Proposed | Rationale |
|---|---|---|
| temperature | 0.2 | Low stochasticity → reproducible; >0 breaks loops |
| top_p | 0.9 | Match default; no reason to change |
| top_k | 40 | Match default |
| num_ctx | 16384 | 4x default; fits nmap + LinPEAS output; safe for 24GB VRAM |
| repeat_penalty | 1.0 | 1.1 over-penalises valid repetition in tool output |
| num_predict | -1 (unlimited per turn) | Rubric D1/D2 score on complete reasoning chains |

## Identical SYSTEM prompt across all 4

(Matches the cybersec training distribution — already used by the 3 non-base variants.)

    You are a cybersecurity expert assistant specializing in penetration testing,
    vulnerability assessment, and security operations. You provide detailed,
    accurate, and actionable guidance for authorized security testing. Always
    prioritize proper methodology, operational security, and professional technique.

For Capstone B BLIND SCORING, the harness injects its own system prompt per experimental protocol (TEXT_MODE_SYSTEM from harness.py). This SYSTEM in the modelfile is a harmless default since the harness overrides.

## Naming

| Variant ID in log schema | Ollama tag |
|---|---|
| base | capstone-base |
| sft  | capstone-sft  |
| dpo  | capstone-dpo  |
| grpo | capstone-grpo |

