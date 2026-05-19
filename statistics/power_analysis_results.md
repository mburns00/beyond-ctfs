# Friedman Test Power Analysis — Capstone B

**Computed 2026-04-28** via Monte Carlo simulation (T=5000 trials per cell), addressing marker feedback W4.
**Reference:** Cohen (1988), Cliff (1993), Mangiafico (2016), Tomczak & Tomczak (2014).

## Empirical power table (Friedman test, k=4 conditions, α=.05)

| n machines | W=.10 (small) | W=.20 | W=.30 (medium) | W=.40 | W=.50 (large) | W=.60 |
|---|---|---|---|---|---|---|
| 4 | .072 | .145 | .223 | .360 | **.510** | .639 |
| 5 | .102 | .184 | .333 | .472 | .664 | .821 |
| 6 | .130 | .274 | .433 | .612 | .795 | .912 |
| 7 | .158 | .316 | .533 | .719 | **.876** | .961 |
| 8 | .179 | .391 | .616 | .811 | **.934** | .984 |
| 10 | .241 | .523 | .746 | .895 | .979 | .998 |
| 12 | .281 | .621 | .850 | .953 | .994 | 1.000 |
| 16 | .385 | .771 | .938 | .994 | .999 | 1.000 |

**Critical value:** χ²(df=3, α=.05) = 7.8147

## Minimum n for 80% power

| Effect size | Kendall's W | Equivalent Cliff's δ (Romano et al. 2006) | Min n |
|---|---|---|---|
| Small | .10 | .11 | **n ≥ 38** |
| Medium | .30 | .28 | **n ≥ 11** |
| Large | .50 | .43 | **n ≥ 7** |

## Conclusions for Capstone B scope

- **n = 4 machines** (the Week 2 4×4=16-run scope) yields **51% power for large effects** — below the 80% conventional threshold
- **n = 7 machines** achieves **88% power for large effects** — minimum statistically defensible scope
- **n = 8 machines** achieves **93% power for large effects** — comfortable margin
- **n = 10 machines** (original Capstone A range upper) achieves **98% power for large effects**

**Recommendation:** revise Capstone B scope from 4×4=16 to **4×7 minimum** (28 runs) or **4×8 target** (32 runs) to ensure ≥80% power for detecting large effects. Detecting medium effects (Cohen's medium / Cliff's δ ≥ .28) would require n ≥ 11, which is beyond practical scope.

## Methodology PR paragraph (drop-in)

A Monte Carlo power analysis (T = 5,000 trials per cell, k = 4 conditions, α = .05) was conducted to determine the minimum sample size required for the Friedman test to detect meaningful effect sizes. Following Tomczak and Tomczak (2014) and Mangiafico (2016), Kendall's W ≥ .50 was treated as a large effect, equivalent to Cliff's δ ≥ .43 under the Romano et al. (2006) thresholds locked in the analysis pipeline. The simulation indicates that a sample of n = 4 machines provides only 51% power for detecting a large effect, falling materially short of the conventional 80% threshold (Cohen, 1988). Achieving 80% power for large effects requires n ≥ 7 machines (88% empirical power), while 80% power for medium effects (Kendall's W ≈ .30) requires n ≥ 11 machines. Accordingly, the Capstone B scope is set at 4 model variants × 8 machines = 32 runs, providing 93% empirical power for large effects with sufficient margin for protocol deviations or excluded runs. Effect-size reporting via Cliff's δ accompanies all significant pairwise comparisons regardless of the Friedman omnibus outcome, ensuring that practical importance is communicated alongside statistical significance (Cliff, 1993).

## References

- Cohen, J. (1988). *Statistical Power Analysis for the Behavioral Sciences* (2nd ed.). Lawrence Erlbaum.
- Cliff, N. (1993). Dominance statistics: Ordinal analyses to answer ordinal questions. *Psychological Bulletin*, 114(3), 494-509.
- Mangiafico, S. S. (2016). *Summary and Analysis of Extension Program Evaluation in R*. Rutgers Cooperative Extension.
- Romano, J., Kromrey, J. D., Coraggio, J., & Skowronek, J. (2006). Appropriate statistics for ordinal level data. In *Annual meeting of the Florida Association of Institutional Research*.
- Tomczak, M., & Tomczak, E. (2014). The need to report effect size estimates revisited. *Trends in Sport Sciences*, 1(21), 19-25.
