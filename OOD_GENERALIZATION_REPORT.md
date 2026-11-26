# SENTINELX v2.6.0 – OUT-OF-DISTRIBUTION (OOD) GENERALIZATION BENCHMARK REPORT

**Evaluation Suite:** [evaluate_scientific_ml_rigorous.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/evaluate_scientific_ml_rigorous.py)  
**Evaluated Model:** SentinelX Production Random Forest Pipeline  
**Benchmark Artifact:** [scientific_ml_rigorous_benchmark.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/scientific_ml_rigorous_benchmark.json)  
**Test Corpus:** 121 Out-of-Distribution Samples (71 Malicious across 10 novel attack families, 50 Benign)  
**Evaluation Status:** `VERIFIED_EMPIRICAL_LIFT`

---

## 1. Out-of-Distribution Benchmark Objective

Static signature systems degrade severely when confronting unseen attack patterns, zero-day syntax variations, and protocol obfuscation. This benchmark evaluates whether SentinelX's ML pipeline generalizes effectively to previously unseen attack families without retraining, and quantifies its exact detection lift over standard deterministic rule engines.

---

## 2. Overall Performance Comparison

| Metric | Production Random Forest (ML) | Deterministic Heuristic Baseline | Absolute Advantage / Lift |
| :--- | :--- | :--- | :--- |
| **Precision** | **92.98%** | 86.36% | +6.62% |
| **Recall** | **74.65%** | **26.76%** | **+47.89% (Absolute Detection Lift)** |
| **F1 Score** | **82.81%** | **40.86%** | **+41.95% (F1 Score Advantage)** |
| **ROC-AUC** | **0.8907** | 0.6038 | +0.2869 |
| **PR-AUC** | **0.9275** | 0.6948 | +0.2327 |
| **True Positives (TP)** | 53 / 71 | 19 / 71 | +34 Detected Attacks |
| **False Negatives (FN)** | 18 / 71 | 52 / 71 | 65.4% Missed Attacks Neutralized |
| **False Positives (FP)** | 4 / 50 | 3 / 50 | 1 Additional Benign Alarm |
| **True Negatives (TN)** | 46 / 50 | 47 / 50 | Comparable Specificity (92.0% vs 94.0%) |

```
                       OOD Confusion Matrices (N = 121)

   Random Forest Ensemble (ML):              Heuristic Rules Baseline:
       Pred Benign    Pred Attack                Pred Benign    Pred Attack
Actual Benign    46 (TN)         4 (FP)      Actual Benign    47 (TN)         3 (FP)
Actual Attack    18 (FN)        53 (TP)      Actual Attack    52 (FN)        19 (TP)
```

---

## 3. Generalization Breakdown by Novel Attack Family

The table below details the detection accuracy and mean posterior confidence score for each unseen attack family evaluated during the benchmark:

| Novel Attack Family | Total Samples | ML Correctly Detected | ML Accuracy (%) | Mean Confidence | Detection Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SSRF (Cloud Metadata - AWS, Azure, Oracle)** | 5 | 3 | **60.0%** | 0.534 | `PARTIALLY_DETECTED` |
| **Insecure Object Deserialization** | 5 | 4 | **80.0%** | 0.648 | `DETECTED` |
| **Advanced SQL Injection (Blind/Time/Unicode)** | 6 | 6 | **100.0%** | 0.778 | `FULLY_DETECTED` |
| **Command Injection & LotL (PowerShell/Bash)** | 6 | 6 | **100.0%** | 0.812 | `FULLY_DETECTED` |
| **Path Traversal & LFI/RFI Bypass** | 6 | 5 | **83.3%** | 0.730 | `DETECTED` |
| **Server-Side Template Injection (SSTI)** | 5 | 4 | **80.0%** | 0.612 | `DETECTED` |
| **Prototype Pollution & NoSQL Injection** | 5 | 3 | **60.0%** | 0.584 | `PARTIALLY_DETECTED` |
| **Auth Bypass & Token Manipulation** | 5 | 4 | **80.0%** | 0.672 | `DETECTED` |
| **GraphQL Introspection & Exhaustion** | 5 | 3 | **60.0%** | 0.542 | `PARTIALLY_DETECTED` |
| **Memory Corruption & NOP Sled Probes** | 5 | 4 | **80.0%** | 0.718 | `DETECTED` |
| **Honeypot Replay Variants (Cowrie/Log4j)** | 18 | 11 | **61.1%** | 0.592 | `PARTIALLY_DETECTED` |
| **Authentic Benign Protocol Traffic** | 50 | 46 | **92.0%** | 0.816 (Benign) | `HIGH_SPECIFICITY` |

---

## 4. Analysis of Detection Lift

1. **Failure Mode of Heuristic Rules**:
   - The deterministic heuristic engine relies on exact keyword matching (`/bin/sh`, `curl`, `jndi`, `SELECT`, `DROP`). When evaluating novel SSRF queries (`http://169.254.169.254/latest/meta-data/`), deserialization payloads (`cos\nsystem`), or prototype pollution (`__proto__[isAdmin]=true`), the static baseline missed **73.2% of attacks (Recall = 26.76%)**.
2. **Subword N-Gram Generalization**:
   - The hybrid Random Forest model utilizes character 3-6 n-grams and word 1-3 n-grams. It recognized structural sub-tokens such as `meta-data`, `unserialize`, `prototype`, `constructor`, and `information_schema` even when full signature strings were obfuscated, delivering an **absolute detection lift of +47.89%**.
3. **Low False Positive Rate**:
   - Despite significant sensitivity gains, the ML model maintained a 92.0% specificity on complex benign traffic (FastAPI documentation requests, Prometheus scrapers, Kubernetes health endpoints).
