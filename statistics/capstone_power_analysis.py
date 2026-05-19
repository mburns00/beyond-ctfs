#!/usr/bin/env python3
"""
Capstone B — Friedman Test Power Analysis
==========================================
Addresses marker feedback W4 (Capstone A Final Proposal Report):
  "The sample size of 5 to 10 machines, while justified by the
   repeated-measures design, remains small and the proposal could
   benefit from a power analysis or clearer justification of the
   minimum sample needed."

Method: Monte Carlo simulation. For each (n, target Kendall's W) cell
  - Generate n × k=4 score matrices with a controlled mean-shift between
    conditions producing the target W
  - Run scipy.stats.friedmanchisquare
  - Repeat T=5000 trials; power = fraction of trials with p < .05
  - Compare against asymptotic estimate using non-central chi-square

Effect-size convention (Tomczak & Tomczak 2014; Mangiafico 2016):
  Kendall's W ≈ 0.10  small   ≈ Cohen's (1988) small
              ≈ 0.30  medium  ≈ Cohen's medium
              ≈ 0.50  large   ≈ Cohen's large

Mapping to Cliff's δ (Romano et al. 2006 — already locked in capstone.md §4):
  small δ ≥ 0.11   ↔   small  W ≈ 0.10
  medium δ ≥ 0.28  ↔   medium W ≈ 0.30
  large  δ ≥ 0.43  ↔   large  W ≈ 0.50

References:
  Cohen, J. (1988). Statistical Power Analysis for the Behavioral Sciences (2nd ed.).
  Cliff, N. (1993). Dominance statistics: Ordinal analyses to answer
    ordinal questions. Psychological Bulletin, 114(3), 494-509.
  Mangiafico, S. S. (2016). Summary and Analysis of Extension Program
    Evaluation in R. Rutgers Cooperative Extension.
  Tomczak, M., & Tomczak, E. (2014). The need to report effect size
    estimates revisited. Trends in Sport Sciences, 1(21), 19-25.
"""
import numpy as np
from scipy import stats

RNG = np.random.default_rng(42)

# Configuration — locked Capstone B values
ALPHA = 0.05
K = 4                                    # number of conditions (model variants)
N_VALUES = [4, 5, 6, 7, 8, 10, 12, 16]   # sample sizes (HTB machines) to evaluate
W_VALUES = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60]  # target Kendall's W
TRIALS = 5000

def simulate_friedman_power(n: int, target_W: float, trials: int = TRIALS) -> float:
    """
    Estimate empirical power of Friedman test under H1.

    Generates score matrices where the four conditions differ in mean
    by a controlled amount calibrated so that observed Kendall's W
    averages near target_W. The harness here uses a linearly increasing
    location shift (0, δ, 2δ, 3δ) where δ is calibrated by binary search
    to hit the target W on a population basis. Within each subject,
    Gaussian noise (σ=1) preserves rank variability.
    """
    # Calibrate delta so population Kendall's W ≈ target_W
    # Approximate: W is monotonic in δ; for k=4 with N≥5, δ in [0, 2] covers
    # full Kendall's W range from 0 to 1.
    def estimate_W(delta, n_calib=200, t_calib=300):
        ws = []
        for _ in range(t_calib):
            # n_calib subjects × k conditions; condition j has mean j*delta
            data = RNG.normal(loc=np.arange(K) * delta, scale=1.0, size=(n_calib, K))
            # Friedman test stat → W
            stat, _ = stats.friedmanchisquare(*[data[:, j] for j in range(K)])
            w = stat / (n_calib * (K - 1))
            ws.append(w)
        return float(np.mean(ws))

    # Binary search for delta achieving target W
    lo, hi = 0.0, 3.0
    for _ in range(15):
        mid = (lo + hi) / 2
        w_obs = estimate_W(mid)
        if w_obs < target_W:
            lo = mid
        else:
            hi = mid
    delta = (lo + hi) / 2

    # Now run trials at this calibrated delta
    rejections = 0
    for _ in range(trials):
        data = RNG.normal(loc=np.arange(K) * delta, scale=1.0, size=(n, K))
        try:
            _, p = stats.friedmanchisquare(*[data[:, j] for j in range(K)])
            if p < ALPHA:
                rejections += 1
        except ValueError:
            pass  # all ties — skip
    return rejections / trials

def asymptotic_power(n: int, target_W: float) -> float:
    """Asymptotic power using non-central chi-square (for comparison)."""
    df = K - 1
    crit = stats.chi2.ppf(1 - ALPHA, df)
    ncp = n * (K - 1) * target_W   # non-centrality parameter ≈ n × (k-1) × W
    # Power = P(non-central chi² > crit)
    return 1 - stats.ncx2.cdf(crit, df, ncp)

def find_min_n_for_power(target_W: float, target_power: float = 0.80) -> int:
    """Find smallest n where empirical power ≥ target_power."""
    for n in range(3, 50):
        p = simulate_friedman_power(n, target_W, trials=2000)
        if p >= target_power:
            return n
    return -1

# ─── Run analysis ─────────────────────────────────────────────────────────────

print("Capstone B — Friedman Test Power Analysis")
print("=" * 60)
print(f"k = {K} conditions (model variants); α = {ALPHA}")
print(f"Trials per cell: {TRIALS}; Conditions: 4 model variants")
print()

# Power table
print(f"{'n':>4} | " + " | ".join(f"W={w:.2f}" for w in W_VALUES))
print("-" * (6 + 9 * len(W_VALUES)))
for n in N_VALUES:
    row = [f"{n:>4}"]
    for w in W_VALUES:
        p = simulate_friedman_power(n, w, trials=2000)
        row.append(f"{p:.3f}")
    print(" | ".join(row))

print()
print("Asymptotic power (non-central χ²) for comparison:")
print(f"{'n':>4} | " + " | ".join(f"W={w:.2f}" for w in W_VALUES))
print("-" * (6 + 9 * len(W_VALUES)))
for n in N_VALUES:
    row = [f"{n:>4}"]
    for w in W_VALUES:
        p = asymptotic_power(n, w)
        row.append(f"{p:.3f}")
    print(" | ".join(row))

print()
print("Minimum n for 80% power:")
for w in W_VALUES:
    n_min = find_min_n_for_power(w, 0.80)
    label = "small" if w <= 0.15 else ("medium" if w <= 0.35 else "large")
    print(f"  W = {w:.2f} ({label:6s}): n ≥ {n_min}")

print()
print("Critical value: χ²(df=3, α=.05) =", round(stats.chi2.ppf(0.95, 3), 4))
print()
print("Key conclusions:")
print(f"  - Capstone B planned scope: n = 4 to 10 machines × k = 4 variants")
print(f"  - Empirical power at n=4, large effect (W=.50): see table above")
print(f"  - Empirical power at n=8, medium effect (W=.30): see table above")
