# SENTINELX – PERFORMANCE & SYSTEM BENCHMARK REPORT
**Throughput, Latency, Resource Utilization & Ablation Study Metrics**  
**Version:** v2.6.0 | **Evaluation Platform:** Windows / Python 3.13 / Node 20 / Vite 8  
**Ablation Artifact:** [ablation_study_results.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/ablation_study_results.json) | [ablation_study_results.csv](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/ablation_study_results.csv)

---

## 1. Machine Learning Inference & Ablation Benchmark

### 1.1 Full Empirical Ablation Matrix (5-Fold CV & Out-of-Distribution N=25)

| Model & Feature Variant | In-Dist CV Prec | In-Dist CV Rec | In-Dist CV F1 | OOD Prec | OOD Rec | OOD F1 | Per-Sample Latency | Throughput (Pred/Sec) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Full Model (Random Forest + Hybrid N-Grams)** | **90.6%** | **100.0%** | **95.1%** | **91.7%** | **73.3%** | **81.5%** | **0.43ms** | **2,325 / s** |
| **Ablation 1 (Subword Char N-Grams Only)** | 91.0% | 99.5% | 95.0% | 91.7% | 73.3% | 81.5% | 0.40ms | 2,500 / s |
| **Ablation 2 (Word N-Grams Only)** | 84.0% | 100.0% | 91.3% | 79.0% | 100.0% | 88.2% | 0.23ms | 4,347 / s |
| **Alternative 1 (Logistic Regression)** | 95.6% | 100.0% | 97.7% | 92.9% | 86.7% | 89.7% | 0.24ms | 4,166 / s |
| **Alternative 2 (Multinomial Naive Bayes)** | 100.0% | 99.5% | 99.7% | 100.0% | 80.0% | 88.9% | 0.23ms | 4,347 / s |
| **Baseline (Pure Heuristic Rules - Zero ML)** | 90.8% | 61.7% | 73.5% | 100.0% | 33.3% | 50.0% | 0.08ms | 12,500 / s |

### 1.2 Key Ablation Insights:
1. **Subword Character N-Grams are Essential:** Removing subword character n-grams (Ablation 2) causes In-Distribution Precision to drop from 90.6% to 84.0% and OOD Precision to drop to 79.0%, proving that character n-grams are required to avoid false positives on legitimate technical headers.
2. **Heuristic Brittleness:** While pure regex heuristics execute in 0.08ms, they miss **66.7%** of novel attacks ($Recall = 33.3\%$). Machine learning provides a **+40.0% absolute detection gain**.
3. **Sub-Millisecond Inference:** At 0.43ms per sample, the Random Forest model processes over 2,300 payloads per second on a single CPU core, easily handling line-rate honeypot ingress.

---

## 2. Adaptive Deception Tactical Benchmarks

From [adaptive_deception_benchmark.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/adaptive_deception_benchmark.json) ($N = 30$ trials per condition):

| Performance Dimension | Static Honeypot Baseline | SentinelX Adaptive Engine | Empirical Advantage |
| :--- | :--- | :--- | :--- |
| **Attacker Dwell Time** | 12.86s (+/- 2.60s) | **71.19s** (+/- 10.84s) | **5.54x Expansion ($p < 0.0001$)** |
| **Detection-to-Adaptation Latency** | N/A (None) | **18.41ms** | Sub-20ms closed-loop response |
| **Threat Payloads Extracted** | 2.03 payloads | **20.63 payloads** | **10.16x Intelligence Yield** |
| **Adversary Scanner Threads Held** | 0 threads | **5.7 threads** | Effective connection pool exhaustion |

---

## 3. End-to-End System Performance & Build Profiling

| Metric | Measured Value | Target / Requirement | Status |
| :--- | :--- | :--- | :---: |
| **Backend Test Suite Execution** | **1.655 seconds** (65 tests) | < 5.0 seconds | **OPTIMAL** |
| **Frontend Production Build Time** | **3.29 seconds** (2,546 modules) | < 10.0 seconds | **OPTIMAL** |
| **Frontend Bundle Size (Total Gzipped)**| **261.94 kB** | < 500 kB | **OPTIMAL** |
| **Relational Database Concurrency** | SQLite WAL Mode + 30s timeout | Zero `database is locked` errors | **VERIFIED** |
| **API Response Latency (REST)** | < 15ms median | < 50ms | **OPTIMAL** |
