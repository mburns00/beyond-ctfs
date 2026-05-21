# Capstone Figures & Tables — Final Set

All rendered in Times New Roman (Liberation Serif, metric-compatible), high-resolution PNG,
consistent house style (slate/teal palette, hairline rules, captions kept as document body text).

## Data-verified against source files
Every data-derived figure was audited against its CSV/XLSX source and matches exactly.

| File | Source | Notes |
|------|--------|-------|
| table_5_1_variant_means.png | combined_scoring.csv | All dimension means exact, incl. D2 aggregate |
| table_5_4_top_effects.png | canonical Cliff's δ (relevant-box) | Top-3 effects |
| table_5_5_pareto_coords.png | pareto_frontier_data.csv | Exact match to source |
| figure_3_2_target_matrix.png | (caption/structure) | Target machine matrix |
| figure_3_3_pipeline_2row.png | (caption/structure) | Stats pipeline, 2-row layout |
| figure_4_1_architecture.png | (caption/structure) | Harness architecture |
| figure_4_2_timeline_vertical.png | (caption/structure) | Two-phase execution, vertical |
| figure_5_2_delta_heatmap.png | combined_scoring.csv | Pairwise δ heatmap |
| figure_5_3_discrimination_bars.png | canonical δ (relevant-box) | CORRECTED estimator |
| figure_5_4_per_machine_heatmap.png | combined_scoring.csv | Per-machine D2, spot-checks exact |
| figure_5_5_refusal_rate.png | Safety_Refusal_Rates | Exact |
| figure_5_6_pareto_frontier.png | pareto_frontier_data.csv | Exact |
| figure_5_7_failure_tags.png | combined_scoring.csv | All caption %'s exact |
| figure_5_8_dvwa_pareto.png | Pareto_DVWA | Exact |
| figure_5_9_behavioural_fingerprints.png | Fig2 sheet | Stray (1,1) point excluded |
| figure_5_10_depth_distribution.png | CAPTION ONLY | IPR carry-forward; not in dataset — unverifiable |
| figure_6_1_per_stage_delta.png | canonical δ (relevant-box) | High-coverage stages only (n≥6); TA0004/TA0006 tie at 0.54. Low-coverage n≤3 stages folded into prose, no separate figure |
| figure_6_2_delta_heatmap.png | combined_scoring.csv | Identical re-show of Fig 5.2. NOTE: ft-ft rows reach medium band (max |δ|=0.42), not all <0.28 — caption softened accordingly |
| figure_6_3_failure_tags.png | combined_scoring.csv | Identical re-show of Fig 5.7. All caption claims (DPO 62.5%/75%, GRPO 100/87.5/87.5, base 62.5%) verified exact |
| figure_6_4_llm06_operationalisation.png | caption + verified data | NEW flowchart (image was a different diagram). δ=+0.953 & 3-tag rates verified. Mechanism-box wording is inferred — confirm against §6.4 |
| figure_6_5_pareto_frontier.png | pareto_frontier_data.csv | Identical re-show of Fig 5.6. Coords exact. NOTE: caption says N=400 but 5.5/5.6/Table5.5 say N=50 |
| figure_7_1_governance_matrix.png | curated mapping (transcribed) | Governance coverage table. NOTE: LLM06 'δ≥+0.92' slightly overclaims (D4/D6=+0.91); consider 'δ≥+0.91' or 'up to +0.95' |
| figure_7_2_llm06_audit_chain.png | caption + verified data | Enriched LLM06 chain (coexists w/ 6.4, structured differently). D8=+0.953 & D5=+0.922 verified. Credential strings (PLACEHOLDER_PASS123/Alpine@123) not in corpus — illustrative |
| figure_7_3_pareto_frontier.png | pareto_frontier_data.csv | THIRD copy of Pareto frontier (=5.6=6.5). Coords exact. NOTE: N=400 label vs N=50 elsewhere; consider referencing 5.6 instead of re-showing 3x |
| figure_8_1_limitation_map.png | curated mapping (transcribed) | Limitation coverage matrix (portrait, slate palette). Distribution claims verified. NOTE: drop § from caption to match figure |
| figure_8_2_failure_tags.png | combined_scoring.csv | THIRD copy of failure-tags (=5.7=6.3). All claims incl. new DPO cat_02=12.5% verified. NOTE: caption says 'eight categories' but chart has 15 tags |
| figure_9_1_contributions.png | curated synthesis (transcribed) | Four-contribution convergence diagram. Recoloured to house palette (4 distinct quadrant colours). Content consistent w/ 7.1 governance matrix |

## Layout alternates (same data, different shape)
- figure_3_3_pipeline_oneRow_ALT.png — single-row version of 3.3
- figure_4_2_timeline_horizontal_ALT.png — horizontal version of 4.2

## Editing-pass reminders (caption/text, not data)
1. N-label conflict: Fig 5.5 & Table 5.5 say N=50 safety pack; Fig 5.6 caption says N=400. Same values plotted.
2. Fig 5.3 caption: use your ORIGINAL caption (the earlier rewrite is obsolete). Only fix: don't call
   Discovery "lowest" — it's mid-pack at 0.37; true floor is Persistence/Execution/Initial Access.
3. Captions are NOT baked into images (except short in-figure notes) — paste as body text under each.
4. Fig 5.10 numbers come from the caption, not data — confirm against the IPR source if possible.
