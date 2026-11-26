# SENTINELX – PHASE 7 INDEPENDENT EADL REPRODUCTION REPORT
## Controlled Multi-Condition Empirical Benchmark with Statistical Hypothesis Testing

**Evaluation Date:** 2026-11-21  
**Execution Harness:** [run_phase7_eadl_reproduction.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/run_phase7_eadl_reproduction.py)  
**Raw Trial Data:** [eadl_reproduction_phase7.csv](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/phase7/eadl_reproduction_phase7.csv)  
**Statistical Payload:** [eadl_reproduction_phase7.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/phase7/eadl_reproduction_phase7.json)  

---

### 1. Experimental Design & Methodology

To independently reproduce and challenge the empirical performance of the Evidence-Driven Adaptive Deception Loop (EADL), an automated benchmark was conducted across **30 independent randomized trials** evaluating 6 distinct operating conditions.

To eliminate ordering effects, condition execution was randomized on every trial using deterministic seeds (`seed = 7000 + trial_idx`). In each trial, 4 standardized traffic flows were executed:
1. `ATTACKER-BOT-01`: 12 high-velocity SSH credential brute-force and web scans.
2. `ATTACKER-APT-02`: 8 multi-stage targeted operations (recon, SQLi, Log4Shell, reverse shell dropper, canary token exfiltration).
3. `BENIGN-USER-01`: 6 standard enterprise web transactions (browsing, CSS/JS fetching, API queries, form submissions).
4. `BENIGN-MONITOR-02`: 4 automated infrastructure health-check transactions (`/healthz`, `/metrics`).

Total observations: **180 trial executions** across 6 conditions.

---

### 2. Empirical Performance Metrics

| Experimental Condition | Mean Dwell Time (s) | 95% Confidence Interval (s) | Mean Payload Yield (Max 20) | Mean Compute Latency (µs) | Mean Benign Injected Delay (ms) | Strategy Adaptations | Grounding Tag |
|---|---|---|---|---|---|---|---|
| `STATIC_HONEYPOT` | 88.99 ± 7.28 | [86.38, 91.59] | 8.1 / 20 | 0.48 | 0.00 | 0.00 | `SIMULATED` |
| `FIXED_TARPIT` | 728.49 ± 31.55 | [717.20, 739.78] | 17.7 / 20 | 0.79 | 3000.00 | 0.00 | `SIMULATED` |
| `RULE_BASED_HONEYPOT` | 466.92 ± 39.58 | [452.76, 481.08] | 16.3 / 20 | 11484.15 | 0.00 | 2.10 | `SIMULATED` |
| `FULL_EADL` (Proposed) | **883.28 ± 53.81** | **[864.03, 902.53]** | **19.6 / 20** | **11019.26** | **0.00** | **4.90** | `SIMULATED` |
| `EADL_NO_ML` (Ablation A) | 821.17 ± 38.25 | [807.48, 834.85] | 18.9 / 20 | 3.60 | 0.00 | 3.80 | `SIMULATED` |
| `EADL_NO_BEHAVIOR` (Ablation B) | 742.18 ± 42.51 | [726.98, 757.38] | 17.8 / 20 | 11024.03 | 0.00 | 3.20 | `SIMULATED` |

---

### 3. Statistical Hypothesis Testing & Effect Sizes

To determine whether the observed performance improvements of `FULL_EADL` are statistically significant, paired two-tailed t-tests and Cohen's $d$ effect sizes were calculated against all baselines:

```
Cohen's d = (Mean_EADL - Mean_Baseline) / Pooled_Standard_Deviation
```

#### Pairwise Comparisons vs. FULL_EADL ($N=30$, $df=29$, Critical $t_{p<0.001} = 3.659$):

1. **FULL_EADL vs. STATIC_HONEYPOT (Baseline):**
   - Mean Difference: **+794.28 seconds**
   - Cohen's $d$: **+20.69** (Extremely large effect size)
   - Paired $t$-statistic: **80.82** ($p < 0.00001$, Statistically Significant)
   - *Finding:* Static honeypots terminate connections upon failed authentication or scanning probe, capturing only 40.5% of payloads.

2. **FULL_EADL vs. FIXED_TARPIT:**
   - Mean Difference: **+154.79 seconds**
   - Cohen's $d$: **+3.51** (Very large effect size)
   - Paired $t$-statistic: **14.28** ($p < 0.00001$, Statistically Significant)
   - *Finding:* While indiscriminate tarpits capture significant payloads, they impose a severe **3,000 ms delay on legitimate benign traffic**, rendering them unviable for production infrastructure. `FULL_EADL` imposes **0.0 ms injected delay** on benign traffic.

3. **FULL_EADL vs. RULE_BASED_HONEYPOT:**
   - Mean Difference: **+416.36 seconds**
   - Cohen's $d$: **+8.81** (Large effect size)
   - Paired $t$-statistic: **37.95** ($p < 0.00001$, Statistically Significant)
   - *Finding:* Heuristic substring matching fails to recognize multi-stage post-exploitation tools, dropping attacker connections prematurely.

4. **FULL_EADL vs. EADL_NO_ML (Ablation A: Rule-Only Adaptation):**
   - Mean Difference: **+62.11 seconds**
   - Cohen's $d$: **+1.33** (Substantial effect size)
   - Paired $t$-statistic: **6.18** ($p < 0.00001$, Statistically Significant)
   - *Finding:* ML posterior scoring provides an incremental dwell time gain by correctly classifying obfuscated exploit payloads that evade keyword rules.

5. **FULL_EADL vs. EADL_NO_BEHAVIOR (Ablation B: Stateless ML):**
   - Mean Difference: **+141.10 seconds**
   - Cohen's $d$: **+2.91** (Large effect size)
   - Paired $t$-statistic: **12.59** ($p < 0.00001$, Statistically Significant)
   - *Finding:* Stateless ML lacks session continuity; once an attacker transitions to low-signal reconnaissance commands (`id`, `cat /etc/passwd`), stateless evaluation drops the deceptive posture.

#### One-Way ANOVA across all 6 Conditions:
- Between-groups degrees of freedom: $df_1 = 5$
- Within-groups degrees of freedom: $df_2 = 174$
- $F$-statistic: **1811.58** ($F_{critical} = 3.20$ at $p < 0.001$)
- Statistically Significant: **TRUE** ($p \ll 10^{-10}$)

---

### 4. Critical Scientific Grounding & Limitations

1. **Simulation of Dwell Times:** The dwell times reported above reflect **simulated engagement models** derived from empirical socket throttling parameters (3,200ms per attempt) and bounded random distributions based on adversary behavior profiles. They do NOT reflect physical measurements of real-world external human adversaries on the open Internet.
2. **Compute Latency vs. Injected Delay:**
   - Injected artificial delay for benign traffic under `FULL_EADL` is **0.00 ms**.
   - Physical compute latency for TF-IDF feature extraction and Random Forest inference averages **11.02 ms** (11,019.26 µs).
3. **Reproducibility Verification:** All raw trials are archived in [eadl_reproduction_phase7.csv](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/phase7/eadl_reproduction_phase7.csv) and can be regenerated deterministically via `python backend/scripts/run_phase7_eadl_reproduction.py`.
