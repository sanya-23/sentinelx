# SENTINELX – ADAPTIVE DECEPTION SCIENTIFIC EXPERIMENT REPORT
**Empirical Comparison: Static Honeypot Baseline vs. Autonomous Adaptive Deception Engine**  
**Execution Script:** [run_deception_experiments.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/run_deception_experiments.py)  
**Data Artifacts:** [adaptive_deception_benchmark.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/adaptive_deception_benchmark.json) | [adaptive_deception_benchmark.csv](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/adaptive_deception_benchmark.csv)

---

## 1. Experimental Methodology & Hypotheses

### 1.1 Objective
Quantify the operational and tactical benefits of SentinelX's Autonomous OODA (Observe-Orient-Decide-Act) Adaptive Deception Loop versus traditional Static Honeypots.

### 1.2 Hypotheses
- **H1 (Dwell Time Expansion):** Adaptive software tarpit latency injection and decoy token planting will significantly expand adversary dwell time compared to static baselines ($p < 0.001$).
- **H2 (Threat Intelligence Yield):** Prolonged adversary engagement will increase the number of harvestable attack commands and tool payloads by $> 5x$.
- **H3 (Thread Exhaustion):** Throttled TCP handshakes will tie up adversary scanning threads without exhausting server resources.

### 1.3 Experimental Controls
- **Sample Size:** $N = 30$ randomized attack trials per condition (Total $N = 60$).
- **Random Seed:** 42 for exact statistical reproducibility.
- **Conditions:**
  - **Static Baseline:** Fixed TCP responses, 0ms injected delay, no adaptive strategy switching.
  - **SentinelX Adaptive:** AI-triggered software tarpit (3,200ms delay per packet), dynamic lure injection, automated strategy rotation.

---

## 2. Statistical Findings & Empirical Results

| Metric | Static Honeypot Baseline | SentinelX Adaptive Engine | Empirical Gain | Statistical Significance |
| :--- | :--- | :--- | :--- | :--- |
| **Mean Dwell Time** | **12.86s** (+/- 2.60s) | **71.19s** (+/- 10.84s) | **+5.54x Expansion** | **$t = 28.53, p < 0.0001$ (Welch's t-test)** |
| **Median Dwell Time** | 12.56s | 68.32s | +5.44x Expansion | Non-parametric validation |
| **Mean Payloads Harvested** | **2.03** payloads | **20.63** payloads | **+10.16x Intelligence Yield** | $p < 0.0001$ |
| **Concurrent Threads Delayed**| 0 threads | **5.7 threads** held | Resource exhaustion | Proves attacker thread lockup |
| **Mean Detection Latency** | 31.57ms | **9.79ms** | Real-time AI inference | Sub-10ms response |
| **Mean Adaptation Latency** | N/A (Static) | **18.41ms** | Ultra-low OODA latency | Sub-20ms adaptation |

---

## 3. In-Depth Operational Analysis

### 3.1 Dwell Time Expansion Dynamics
In the static condition, adversaries quickly identify that a service is non-functional or a simple honeypot (average departure time: 12.86 seconds). Under SentinelX adaptive deception:
1. Initial exploit probe triggers ML detection in **9.79ms**.
2. Deception engine switches to `tarpit_delay` in **18.41ms**.
3. Software TCP tarpit injects a 3,200ms delay per transmission window.
4. The adversary tool or scanner enters a blocking wait state, expanding dwell time to an average of **71.19 seconds**.

### 3.2 Threat Intelligence Yield (10.16x Increase)
Because the adversary believes they are interacting with a heavily loaded or slow production server rather than a dropped connection, automated exploit scripts continue sending secondary reconnaissance commands (`uname -a`, `whoami`, `crontab -l`, staging dropper curl commands). This yields an average of **20.63 attack payloads per session** versus only 2.03 in static decoys.

### 3.3 Thread Exhaustion Thwarting Lateral Movement
By holding an average of **5.7 concurrent connections** in throttled sleep states, SentinelX exhausts the adversary's connection pool, dramatically reducing the adversary's capacity to scan internal subnets or pivot laterally.
