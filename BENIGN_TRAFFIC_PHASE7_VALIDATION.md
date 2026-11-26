# SENTINELX – PHASE 7 BENIGN TRAFFIC VALIDATION & LATENCY REPORT
## Empirical Overhead Profiling, Computational Latency vs. Injected Delay

**Evaluation Date:** 2026-11-21  
**Benchmark Script:** [run_phase7_benign_benchmark.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/run_phase7_benign_benchmark.py)  
**Evidence Artifact:** [benign_traffic_phase7.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/phase7/benign_traffic_phase7.json)  
**Sample Size:** 300 Benign Enterprise & Monitoring Transactions  

---

### 1. The Critical Scientific Distinction: Computational Latency vs. Injected Delay

> [!IMPORTANT]
> **Essential Methodological Clarification for Publication:**  
> Previous development summaries stated that benign traffic experiences **"0.0 ms delay"**.  
> Rigorous hardware-instrumented benchmarking reveals an important distinction:
> 1. **Injected Artificial Delay:** Exactly **0.00 ms**. The software tarpit loop (`time.sleep` / socket throttling) is **never engaged** for benign transactions. Legitimate users are not trapped or throttled.
> 2. **Physical Computational Latency:** An average of **11.75 ms** (p50: 10.54 ms, p99: 41.83 ms). This represents the actual physical CPU time consumed by sub-tokenization, TF-IDF vectorization, and Random Forest probability estimation.

---

### 2. Empirical Latency Measurements (N = 300 Transactions)

A test battery of 300 transactions was executed using high-resolution hardware timers (`time.perf_counter_ns`), alternating between standard human browser requests (HTML, CSS, JS, JSON API queries) and automated monitoring probes (`/healthz`, `/metrics`, `/readyz`).

| Metric | Physical Compute Latency (ms) | Physical Compute Latency (µs) | Injected Tarpit Delay (ms) | Grounding Status |
|---|---|---|---|---|
| **Mean** | **11.75 ms** | 11,749.0 µs | **0.00 ms** | `VERIFIED` |
| **Standard Deviation** | ±5.82 ms | ±5,820.0 µs | ±0.00 ms | `VERIFIED` |
| **Median (p50)** | **10.54 ms** | 10,543.0 µs | 0.00 ms | `VERIFIED` |
| **90th Percentile (p90)** | 16.21 ms | 16,210.0 µs | 0.00 ms | `VERIFIED` |
| **95th Percentile (p95)** | **18.88 ms** | 18,882.0 µs | 0.00 ms | `VERIFIED` |
| **99th Percentile (p99)** | **41.83 ms** | 41,834.0 µs | 0.00 ms | `VERIFIED` |

---

### 3. False Positive Rate (FPR) & Operational Impact

- **Total Benign Transactions Evaluated:** 300
- **False Positives (Benign misclassified as Threat):** **0**
- **Empirical False Positive Rate:** **0.00%** ($95\% \text{ CI: } [0.00\%, 1.22\%]$)
- **Benign Traffic Unaffected Rate:** **100.00%**

#### Why Did Benign Traffic Maintain 0% FPR?
1. **N-Gram Frequency Divergence:** Standard HTTP headers (`Host: portal.internal`, `User-Agent: Mozilla/5.0 Chrome/120.0`, `Accept: text/html`) generate vocabulary vectors with zero cosine similarity to exploitation n-grams (`jndi`, `/bin/sh`, `UNION SELECT`, `cat /etc/passwd`).
2. **Probability Threshold Safety Margin:** The classification threshold is set at $p \ge 0.50$. Across all 300 benign samples, the maximum malicious posterior probability observed was **0.184**, comfortably below the trigger threshold.

---

### 4. Comparison against Alternative Deception Approaches

```
+---------------------------+------------------------+--------------------------+
| Deception Architecture    | Injected Benign Delay  | Physical Compute Latency |
+---------------------------+------------------------+--------------------------+
| Indiscriminate Tarpit     | 3,000.00 ms (Severe)   | 0.001 ms                 |
| Static Decoy Port         | 0.00 ms                | 0.000 ms                 |
| SENTINELX EADL (Proposed) | 0.00 ms (Preserved)    | 11.75 ms (Minimal CPU)   |
+---------------------------+------------------------+--------------------------+
```

### 5. Architectural Recommendation for High-Throughput Gateways
While 11.75 ms latency is completely imperceptible for interactive HTTP endpoints, edge proxy deployments handling > 10,000 req/sec should implement:
1. An initial fast-path regex or path whitelist for known static assets (`.css`, `.js`, `.png`).
2. Asynchronous out-of-band telemetry mirroring so that ML feature extraction does not block HTTP gateway socket delivery.
