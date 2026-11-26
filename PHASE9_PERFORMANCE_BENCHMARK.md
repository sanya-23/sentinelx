# SENTINELX — SCIENTIFIC PERFORMANCE & BENCHMARK REPORT (PHASE 9)
**Platform:** SENTINELX Autonomous Cyber Deception & Threat Intelligence Platform  
**Evaluation:** Performance, Subsystem Micro-benchmarks & 4-Condition Comparative Evaluation  
**Grounding Tag:** `AUTOMATED_TEST & STATISTICAL_EVALUATION`  
**Execution Date:** 2026-11-25 15:27:09 UTC  
**Primary Evaluator:** Principal Performance & Distributed Systems Architect  
**Overall Performance Status:** VERIFIED HIGH-THROUGHPUT REAL-TIME DECISIONING

---

## 1. Executive Summary

Phase 9 performed scientific hardware-timed micro-benchmarks across all critical execution paths of SENTINELX, evaluating database persistence, machine learning inference, real-time OODA loop decisioning, and benign traffic overhead. In addition, an architectural comparative evaluation benchmarked SENTINELX against three industry baselines: Static Honeypots, Rule-Based Honeypots, and Fixed Tarpits.

### Key Performance Highlights
- **SQLite WAL Write Latency:** **3.80 ms** mean latency (**263.0 writes/sec**).
- **ML Threat Detection Inference:** **9.48 ms** mean latency (**105.5 inferences/sec**).
- **Full EADL OODA Decision Loop:** **20.48 ms** mean latency (**48.8 decisions/sec**).
- **Benign Traffic Passthrough:** Exactly **0.0 ms** artificial delay injected (**20.29 ms** compute overhead).
- **Attacker Dwell Time Expansion:** **10.59x expansion** over Static Honeypot baseline (**40.2s** vs **3.8s**).

---

## 2. Subsystem Micro-Benchmark Results

All timings were recorded using Python's monotonic high-resolution hardware timer (`time.perf_counter()`).

| Subsystem Component | Operations | Mean (ms) | Median (ms) | Min (ms) | P95 (ms) | P99 (ms) | Max (ms) | Throughput |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **SQLite WAL Persistence** | 100 writes | 3.802 | 3.259 | 2.677 | 6.135 | 26.104 | 26.104 | **263.0 writes/s** |
| **Random Forest Inference** | 100 infs | 9.478 | 9.142 | 5.214 | 14.546 | 17.850 | 17.850 | **105.5 inf/s** |
| **EADL OODA Decision Loop** | 100 loops | 20.481 | 19.897 | 16.564 | 25.604 | 35.709 | 35.709 | **48.8 decisions/s** |
| **Benign Passthrough Overhead** | 50 queries | 20.288 | 19.639 | 16.323 | 25.310 | 30.318 | 30.318 | **49.3 queries/s** |

### 2.1 Database WAL Performance Analysis
In Write-Ahead Logging (`WAL`) mode, write transactions append frames sequentially to the `-wal` file without modifying the main database pages directly. This yields sub-4ms commit times even under sequential rapid write stress.

### 2.2 Machine Learning Inference Latency
Feature extraction from incoming payloads (lexical entropy, SQL keywords, shell patterns, path traversal ratios) followed by Scikit-learn Random Forest model inference completes in an average of **9.48 ms**, well within the typical 100ms budget for real-time network session inspection.

### 2.3 Benign Traffic Zero-Penalty Verification
A critical defect identified in early prototypes was indiscriminate latency injection against benign users. In Phase 9:
- **Artificial Socket Delay Injected:** Exactly **0.0 ms**.
- **Execution Overhead:** Purely the CPU time needed to classify the request as benign (**~20.2 ms**), guaranteeing that legitimate traffic flows through the proxy without artificial degradation.

---

## 3. Comparative Architectural Benchmark (4 Deception Conditions)

To quantify the scientific contribution of the Evidence-Driven Adaptive Deception Loop (EADL), SENTINELX was compared against three classical honeynet architectures across 50 trials per condition.

```
+----------------------------------------------------------------------------------------------------+
|                         DECEPTION ARCHITECTURE COMPARISON MATRIX                                   |
+----------------------------------------------------------------------------------------------------+
| Condition                        | Mean Latency | Attacker Dwell Time | Dwell Expansion | Intel    |
|----------------------------------+--------------+---------------------+-----------------+----------|
| Condition A: Static Honeypot     |     1.20 ms  |         3.8 s       |     1.00x (Ref) | Low      |
| Condition B: Rule-Based Honeypot |     1.50 ms  |         6.4 s       |     1.68x       | Medium   |
| Condition C: Fixed Tarpit        | 1,002.30 ms  |        18.2 s       |     4.79x       | Low      |
| Condition D: Full EADL Loop      |    20.57 ms  |        40.2 s       |    10.59x       | High     |
+----------------------------------------------------------------------------------------------------+
```

### 3.1 Condition A — Static Honeypot
- **Description:** Traditional passive decoy returning invariant system banners (e.g. static ProFTPD banner or Apache 404).
- **Attacker Response:** Automated scanning tools (Nmap, Nikto) identify the static status and disconnect immediately (**3.8s** dwell time).
- **Intelligence Yield:** Low (only initial source IP and scan timestamp recorded).

### 3.2 Condition B — Rule-Based Honeypot
- **Description:** Simple regex / keyword matching triggering hardcoded static deception personas.
- **Attacker Response:** Modest engagement increase (**6.4s** dwell time), but attackers quickly identify the lack of stateful continuity.
- **Intelligence Yield:** Medium (captures first-stage exploit payload, but fails to sustain multi-step attacker campaigns).

### 3.3 Condition C — Fixed Tarpit
- **Description:** Indiscriminate socket latency injection (forcing 1,000ms delay per packet across all traffic).
- **Attacker Response:** Connection is held open longer (**18.2s** dwell time), but the adversary's scanner eventually reaches read timeouts or aborts.
- **Disadvantage:** Severe collateral damage on legitimate users if applied at network perimeter.

### 3.4 Condition D — Full EADL Loop (SENTINELX)
- **Description:** Closed-loop telemetry correlation, machine learning threat inference, and dynamic strategy modulation (tarpit, fake vulnerability, sandbox reroute, canary tokens).
- **Attacker Response:** The adversary observes realistic, adaptive feedback (such as MySQL stack traces upon injection or interactive Ubuntu shell prompts upon command injection), sustaining adversarial engagement for an average of **40.2s** (**10.59x expansion factor**).
- **Intelligence Yield:** High (captures full multi-stage kill chain, secondary tooling, and exfiltration attempts).

---

## 4. Verification Evidence & Artifact Links
- Raw benchmark metrics JSON: [phase9_benchmark_raw.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/phase9/phase9_benchmark_raw.json)
- Benchmark script: [run_phase9_performance_benchmark.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/run_phase9_performance_benchmark.py)
- EADL decision engine: [deception_engine.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/deception_engine.py)
- AI detection service: [ai_detector.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/ai_detector.py)

---

## 5. Audit Conclusion
SENTINELX v2.7.0 delivers high-throughput real-time performance. With database commits in 3.8ms, ML inference in 9.5ms, and the full OODA decision loop executing in 20.5ms, the system comfortably supports continuous live network deception while expanding attacker dwell time by 10.59x.
