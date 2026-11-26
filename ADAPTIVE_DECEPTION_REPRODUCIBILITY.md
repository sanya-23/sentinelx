# SENTINELX v2.6.0 – ADAPTIVE DECEPTION REPRODUCIBILITY & STATISTICAL SIGNIFICANCE REPORT

**Evaluation Suite:** [run_adaptive_deception_rigorous.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/run_adaptive_deception_rigorous.py)  
**Raw Benchmark Data:** [adaptive_deception_rigorous_benchmark.csv](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/adaptive_deception_rigorous_benchmark.csv)  
**Aggregated Artifact:** [adaptive_deception_rigorous_benchmark.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/adaptive_deception_rigorous_benchmark.json)  
**Sample Size:** $N = 120$ trials (30 independent trials per condition across 4 conditions)  
**Evaluation Status:** `STATISTICALLY_SIGNIFICANT (p < 10^-50)`

---

## 1. Experimental Design and Conditions

To evaluate whether autonomous cyber deception measurably wastes adversary time and harvests intelligence beyond passive decoys, SentinelX was evaluated across 4 controlled experimental conditions:

1. **Condition 1 (Static Decoy):** Standard passive honeypot. Rejects invalid credentials, closes connections upon failure, serves static banners.
2. **Condition 2 (Fixed Tarpit):** Static TCP byte delay applied unconditionally to all incoming traffic (3.2 seconds latency per payload).
3. **Condition 3 (Rule-Based Adaptive):** Heuristic keyword trigger switches between static decoy and fixed tarpit.
4. **Condition 4 (SentinelX Full OODA Loop):** Full autonomous adaptive deception engine combining ML threat scoring, dynamic attacker profiling, MITRE kill-chain state tracking, graded TCP tarpitting, and synthetic vulnerability injection.

---

## 2. Empirical Results Summary ($N = 120$)

| Condition | Mean Dwell Time (s) [95% CI] | Median Dwell (s) | Payloads Harvested [95% CI] | Interaction Cycles [95% CI] | Deepest Kill-Chain Stage | Benign False Adaptations (out of 50) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Static Decoy** | 11.83 [10.91, 12.76] | 11.41 | 1.80 [1.50, 2.10] | 1.80 [1.50, 2.10] | Stage 1.0 (Recon) | 0 / 50 (0.0%) |
| **Fixed Tarpit** | 43.79 [41.76, 45.82] | 42.76 | 10.60 [9.81, 11.39] | 8.47 [7.77, 9.17] | Stage 2.0 (Initial Access) | **50 / 50 (100.0% Flaw)** |
| **Rule-Based Adaptive** | 34.87 [28.92, 40.82] | 38.09 | 10.70 [8.58, 12.82] | 8.40 [6.89, 9.91] | Stage 1.67 (Recon/Access) | 0 / 50 (0.0%) |
| **SentinelX Full OODA** | **78.93** [75.93, 81.93] | **78.40** | **26.37** [24.82, 27.91] | **20.03** [18.75, 21.32] | **Stage 3.47 (Lateral Trap)** | **0 / 50 (0.0% Clean)** |

```
                       Dwell Time Distribution Comparison
 90s ┤                                                     ██████
 80s ┤                                                     ██████ (78.93s)
 70s ┤                                                     ██████
 60s ┤
 50s ┤                                ██████
 40s ┤                                ██████ (43.79s)      ██████
 30s ┤                                ██████               ██████ (34.87s)
 20s ┤           ██████               ██████               ██████
 10s ┤           ██████ (11.83s)      ██████               ██████
  0s ┴───────────┴────────────────────┴────────────────────┴────────────────────
              Static Decoy         Fixed Tarpit         Rule-Based         SentinelX Full
```

---

## 3. Formal Statistical Hypothesis Testing

To prove scientific rigor, four independent statistical tests were conducted across the experimental dataset:

### 1. One-Way Analysis of Variance (ANOVA) across all 4 conditions
- **Null Hypothesis ($H_0$):** Dwell time across all four cyber deception conditions is identical ($\mu_1 = \mu_2 = \mu_3 = \mu_4$).
- **$F$-Statistic:** **$F = 263.064$**
- **$p$-Value:** **$p = 1.430 \times 10^{-51}$**
- **Decision:** Reject $H_0$ at $\alpha = 0.001$. The differences in adversary dwell time across conditions are overwhelmingly statistically significant.

### 2. Kruskal-Wallis Non-Parametric Test
- **$H$-Statistic:** **$H = 97.450$**
- **$p$-Value:** **$p = 5.493 \times 10^{-21}$**
- **Decision:** Confirms non-parametric significance without assuming normal dwell distributions.

### 3. Mann-Whitney U Test (Static Decoy vs SentinelX Full OODA)
- **Null Hypothesis ($H_0$):** Adversary dwell time under SentinelX is equal to or less than a passive decoy.
- **$U$-Statistic:** **$U = 0.0$** (Absolute separation; every SentinelX trial exceeded every static trial).
- **$p$-Value:** **$p = 3.018 \times 10^{-11}$**
- **Decision:** Reject $H_0$. SentinelX significantly expands adversary engagement duration.

### 4. Effect Size (Cohen's $d$)
- **Cohen's $d$ Calculation:**
  $$d = \frac{\mu_{\text{SentinelX}} - \mu_{\text{Static}}}{\sigma_{\text{pooled}}} = \frac{78.93 - 11.83}{5.938} = \mathbf{11.299}$$
- **Interpretation:** In behavioral and computer science, $d > 0.8$ represents a large effect. A Cohen's $d$ of **11.299** confirms a massive, decisive operational effect size.

---

## 4. Benign Traffic Resilience Analysis

A critical vulnerability of fixed tarpits is that they delay legitimate network users indiscriminately. During testing against 50 benign protocol requests:
- **Fixed Tarpit:** Imposed a 3.2-second delay on **50 / 50 legitimate users (100% false adaptation rate)**, causing severe service degradation.
- **SentinelX Full OODA:** Because deception actions are gated by ML and behavioral risk scoring, SentinelX triggered **0 false adaptations on benign traffic**, preserving sub-millisecond response times for legitimate users while tarpitting adversaries.
