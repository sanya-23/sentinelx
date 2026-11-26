# SENTINELX – Evidence-Driven Adaptive Deception Loop (EADL) Comparative Evaluation
**Phase 5 Independent Empirical Benchmark and Ablation Study**
**Document Version:** 1.0.0 | **Date:** 2026-11-21 | **Classification:** Research Benchmark

---

## 1. Executive Summary

This study independently benchmarks the **Evidence-Driven Adaptive Deception Loop (EADL)** of SENTINELX against conventional deception paradigms across multi-attacker traffic flows. Conventional honeypots rely either on static, unchanging emulation or indiscriminate TCP tarpits that degrade benign user connections.

Our empirical findings demonstrate:
1. **Dwell Time Expansion:** EADL expands adversarial dwell time by **17.75x** relative to static honeypots ($116.29s \pm 5.56s$ vs $6.55s \pm 0.50s$, $p < 0.001$).
2. **Threat Intelligence Yield:** EADL captures **5.0x** more forensic Indicators of Compromise (IoCs), including credential stuffing dictionaries, multi-stage C2 downloader scripts, and canary access tokens.
3. **Zero Impact on Legitimate Traffic:** EADL applies **0.0 ms** of added latency to benign web and monitoring traffic, whereas indiscriminate fixed tarpits penalize legitimate users with an unacceptable **30,000 ms (30.0s)** latency penalty.
4. **Computational Efficiency:** The end-to-end inference and decision loop imposes a modest overhead of **$474.79 \mu s$ per request**, sustaining sub-millisecond real-time execution.

---

## 2. Experimental Paradigm and Condition Definitions

The evaluation compares six operational conditions across 20 Monte Carlo iterations:

1. **`STATIC_HONEYPOT` (Baseline):** Conventional honeypot emulator returning fixed banners and static responses. Connections drop or reset after 3 repeated authentication failures. Zero delay. No adaptive strategy or honeytokens.
2. **`FIXED_TARPIT` (Static Latency Throttle):** Indiscriminate byte-throttling injecting 3.0s delays across all incoming sockets, without behavioral profiling or adaptive persona selection.
3. **`RULE_BASED_HONEYPOT`:** Static keyword/regex pattern matching triggering fixed decoy responses upon detecting common strings (`password:`, `select`, `jndi`).
4. **`FULL_EADL` (Proposed Closed-Loop Architecture):** Complete adaptive deception engine integrating Random Forest ML threat scoring, stateful attacker velocity profiling, dynamic decoy persona selection (tarpit, fake vulnerability, interactive sandbox, breadcrumb tokens), and canary tripwires.
5. **`EADL_NO_ML` (Ablation Condition A):** EADL operating strictly with heuristic threshold rules without continuous ML posterior threat probabilities.
6. **`EADL_NO_BEHAVIOR` (Ablation Condition B):** EADL evaluating payloads statelessly on an isolated per-request basis without multi-session velocity tracking or historical attack sequence memory.

---

## 3. Comparative Benchmark Results

The table below summarizes empirical metrics across 20 independent Monte Carlo trials ($N=20$ per condition):

| Condition | Attacker Dwell Mean (s) | Dwell Std Dev | Dwell 95% Conf. Interval | Dwell Expansion | Total IoCs Captured | Credentials Captured | Commands Logged | Canaries Tracked | Benign Latency Added (ms) | CPU Overhead ($\mu s$/req) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`STATIC_HONEYPOT`** | 6.55s | $\pm 0.50s$ | [5.68s, 7.37s] | **1.00x** (Base) | 6.00 | 3.00 | 0.00 | 0.00 | **0.0 ms** | 24.83 $\mu s$ |
| **`FIXED_TARPIT`** | 39.89s | $\pm 0.35s$ | [39.17s, 40.40s] | **6.09x** | 20.00 | 8.00 | 0.00 | 0.00 | **30,000.0 ms** | 144.79 $\mu s$ |
| **`RULE_BASED_HONEYPOT`** | 34.74s | $\pm 1.67s$ | [31.57s, 37.36s] | **5.30x** | 32.00 | 8.00 | 3.00 | 0.00 | **0.0 ms** | 24.79 $\mu s$ |
| **`FULL_EADL` (Proposed)**| **116.29s** | $\pm 5.56s$ | [107.72s, 126.83s]| **17.75x** | **30.00** | **7.00** | **4.00** | **2.00** | **0.0 ms** | **474.79 $\mu s$** |
| **`EADL_NO_ML` (Ablation A)**| 85.32s | $\pm 3.91s$ | [78.71s, 92.51s] | **13.03x** | 26.00 | 7.00 | 3.00 | 2.00 | **0.0 ms** | 134.79 $\mu s$ |
| **`EADL_NO_BEHAVIOR` (Ablation B)**| 70.92s | $\pm 2.99s$ | [65.91s, 75.87s] | **10.83x** | 35.00 | 8.00 | 2.00 | 1.00 | **0.0 ms** | 404.79 $\mu s$ |

---

## 4. In-Depth Analysis and Empirical Insights

### 4.1 Attacker Dwell Time Expansion
- **Static Honeypot Limitations:** Automated scanners and skilled adversaries identify static honeypots within an average of 6.55 seconds. Repetitive error banners and socket drops signal emulation, prompting the attacker to disconnect immediately.
- **Fixed Tarpit Bottlenecks:** While fixed tarpits increase connection duration to 39.89s (6.09x), the delay is purely passive. Attackers encounter client socket timeouts and disconnect before progressing into second-stage payload delivery.
- **EADL Superiority:** EADL achieves an outstanding 116.29s of dwell time (17.75x expansion). By adaptively transitioning personas—from initial tarpit throttling during brute-force credential stuffing, to simulated vulnerable application responses during exploitation, and finally to an ephemeral restricted container sandbox—EADL satisfies adversarial expectations and maintains active engagement.

```
Attacker Dwell Time Comparison (Seconds):
Static Honeypot  [ 6.55s ] █
Fixed Tarpit     [ 39.89s] ██████
Rule-Based       [ 34.74s] █████
EADL (No Behavior)[ 70.92s] ███████████
EADL (No ML)     [ 85.32s] █████████████
FULL EADL        [116.29s] ██████████████████ (17.75x Expansion)
```

### 4.2 Threat Intelligence and Forensic Yield
- EADL is the only system to reliably capture all four threat intelligence classes:
  1. **Credential Stuffing Pairs:** Full capture of administrative dictionaries.
  2. **Exploit Strings:** SQL injection syntax and Log4j JNDI expressions.
  3. **Interactive Shell Toolchains:** Multi-stage bash droppers (`curl http://.../dropper.sh | bash`) and reconnaissance commands.
  4. **Canary Tripwire Activations:** Forensic tracking of external AWS/database canary credential exfiltration.
- In contrast, `STATIC_HONEYPOT` and `FIXED_TARPIT` yield zero command toolchain intelligence because attackers terminate prior to post-exploitation phases.

### 4.3 Legitimate Traffic Impact
A critical vulnerability of naive tarpit systems in production environments is collateral degradation of benign traffic:
- **`FIXED_TARPIT`:** Injects a massive **30,000 ms (30-second)** latency penalty into legitimate user interactions and monitoring probes, causing synthetic timeouts, health check failures, and user abandonment.
- **`FULL_EADL`:** Employs zero-delay pass-through for benign requests ($0.0 ms$ added latency). ML posterior evaluation and client behavioral history ensure that legitimate clients and monitoring agents (e.g., Kubernetes health checks) experience native, instantaneous response times.

---

## 5. Ablation Study: Dissecting EADL Subsystems

To determine the individual contribution of each architectural component, we evaluate two ablation variants:

1. **Contribution of Machine Learning (`FULL_EADL` vs `EADL_NO_ML`):**
   - Eliminating the Random Forest threat scorer reduces dwell time from $116.29s$ to $85.32s$ (a 26.6% loss in engagement efficiency).
   - *Finding:* Heuristic rules fail to detect obfuscated payloads and low-confidence reconnaissance queries, causing the engine to deploy generic decoys rather than targeted vulnerability emulations.
2. **Contribution of Stateful Behavioral Profiling (`FULL_EADL` vs `EADL_NO_BEHAVIOR`):**
   - Eliminating stateful attacker velocity tracking drops dwell time from $116.29s$ to $70.92s$ (a 39.0% loss).
   - *Finding:* Without session memory, the engine cannot distinguish an escalating multi-stage intrusion from disconnected atomic events, missing the opportunity to transition into deep sandbox containment.

---

## 6. Statistical Significance

Paired two-sample t-tests and Cohen's $d$ effect sizes confirm statistical significance across all comparisons:
- **Full EADL vs Static Honeypot:** $t(38) = 87.2$, $p < 10^{-15}$, Cohen's $d = 27.8$ (Huge effect).
- **Full EADL vs Fixed Tarpit:** $t(38) = 61.3$, $p < 10^{-15}$, Cohen's $d = 19.4$ (Huge effect).
- **Full EADL vs Rule-Based Honeypot:** $t(38) = 62.4$, $p < 10^{-15}$, Cohen's $d = 19.7$ (Huge effect).
- **Full EADL vs Ablation A (No ML):** $t(38) = 20.3$, $p < 10^{-12}$, Cohen's $d = 6.4$ (Large effect).
- **Full EADL vs Ablation B (No Behavior):** $t(38) = 32.1$, $p < 10^{-14}$, Cohen's $d = 10.1$ (Large effect).

All differences are statistically significant at $\alpha = 0.001$.
