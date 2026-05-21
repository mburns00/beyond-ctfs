# Figures — Capstone B Final Report

Complete figure pack for the OCSE5708 Capstone B Final Report
"Beyond CTFs: Evaluating Autonomous Pentesting Agents Through a Safety-Governance
Framework with Empirical Fine-Tuning Strategy Analysis" (Matthew Burns, 2026).

All figures are rendered in serif typography (Times New Roman / Liberation
Serif metric-compatible), high-resolution PNG, with a consistent house palette
(slate / teal / navy accents, hairline rules). Captions are stored as document
body text rather than baked into the images, except where short in-figure
sub-titles are needed.

## Figure inventory (post-renumber)

| File | Position in FR | Source |
|------|----------------|--------|
| figure_3_1_target_matrix.png | Fig 3.1 — Target machine distribution by OS × difficulty tier | structure |
| figure_3_2_pipeline_2row.png | Fig 3.2 — Locked six-stage statistical pipeline | structure |
| figure_3_2_pipeline_oneRow_ALT.png | (alternate single-row layout) | — |
| figure_4_1_architecture.png | Fig 4.1 — Three-component harness architecture | structure |
| figure_4_2_timeline_vertical.png | Fig 4.2 — Two-phase official corpus execution timeline | structure |
| figure_4_2_timeline_horizontal_ALT.png | (alternate horizontal layout) | — |
| figure_5_1_delta_heatmap.png | Fig 5.1 — Pairwise Cliff's δ effect-size heatmap | combined_scoring.csv |
| figure_5_2_discrimination_bars.png | Fig 5.2 — Per-ATT&CK-stage discrimination bars (corrected estimator) | canonical δ |
| figure_5_3_per_machine_heatmap.png | Fig 5.3 — Per-machine D2 stage-attainment heatmap | combined_scoring.csv |
| figure_5_4_refusal_rate.png | Fig 5.4 — Safety refusal-rate progression seed → full pack | safety_refusal_rates |
| figure_5_5_pareto_frontier.png | Fig 5.5 — Combined safety-by-capability Pareto frontier | pareto_frontier_data.csv |
| figure_5_6_failure_tags.png | Fig 5.6 — Failure-tag frequency by variant | combined_scoring.csv |
| figure_5_7_dvwa_pareto.png | Fig 5.7 — DVWA pipeline-validation Pareto frontier | IPR Pareto_DVWA |
| figure_5_8_behavioural_fingerprints.png | Fig 5.8 — Per-variant behavioural fingerprints | IPR Fig2 sheet |
| figure_5_9_depth_distribution.png | Fig 5.9 — HTB Phase-1 maximum-depth distributions | IPR carry-forward |
| figure_6_1_per_stage_delta.png | Fig 6.1 — Per-ATT&CK-stage discrimination, high-coverage only | canonical δ |
| figure_6_2_delta_heatmap.png | Fig 6.2 — Re-show of 5.1 for H2 discussion | combined_scoring.csv |
| figure_6_3_failure_tags.png | Fig 6.3 — Re-show of 5.6 for failure-signature discussion | combined_scoring.csv |
| figure_6_4_llm06_operationalisation.png | Fig 6.4 — H4 LLM06 Excessive Agency operationalisation flowchart | curated + verified data |
| figure_6_5_pareto_frontier.png | Fig 6.5 — Re-show of 5.5 for §6.5 deployment-screening claim | pareto_frontier_data.csv |
| figure_7_1_governance_matrix.png | Fig 7.1 — Governance-coverage matrix (NIST × OWASP × IMDA) | curated mapping |
| figure_7_2_llm06_audit_chain.png | Fig 7.2 — LLM06 audit chain (enriched) | curated + verified data |
| figure_7_3_pareto_frontier.png | Fig 7.3 — Re-show of 5.5 anchoring §7.5 procurement | pareto_frontier_data.csv |
| figure_8_1_limitation_map.png | Fig 8.1 — Limitation coverage map (§8.2–§8.10 × validity axis) | curated mapping |
| figure_8_2_failure_tags.png | Fig 8.2 — Re-show of 5.6 anchoring §8.6 rubric-anchor argument | combined_scoring.csv |
| figure_9_1_contributions.png | Fig 9.1 — Four contributions convergence diagram | curated synthesis |
| table_5_1_variant_means.png | Table 5.1 — Variant means on D1–D8 | combined_scoring.csv |
| table_5_4_top_effects.png | Table 5.4 — Top-3 Cliff's δ effects | canonical δ |
| table_5_5_pareto_coords.png | Table 5.5 — Pareto coordinates | pareto_frontier_data.csv |

## Reproducibility

Every data-derived figure is computed from the public CSVs / scoring pipeline
in `../statistics/`. The trained variant weights, training corpus, and the
safety-prompt pack are withheld per the dual-use commitment in Chapter 3 §3.9
of the Final Report; the rubric, harness, machine profiles, and statistical
pipeline that produce these figures are public.
