# SENTINELX v2.6.0 – PERFORMANCE, RELIABILITY & DEGRADATION BENCHMARK REPORT

**Evaluation Suite:** [test_reliability_degradation.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/test_reliability_degradation.py)  
**Results Artifact:** [reliability_benchmark.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/reliability_benchmark.json)  
**Execution Environment:** Windows Sandbox x64 (Python 3.13.0, SQLite 3.45.1 WAL Mode)  
**Evaluation Status:** `PERFORMANCE_AND_STABILITY_VERIFIED`

---

## 1. Executive Summary

This report evaluates SentinelX under adverse operational conditions: high-frequency ingestion, malformed fuzzing buffers, multi-threaded database contention, and missing machine learning model artifacts. The system demonstrated 100% graceful degradation, 0 uncaught 500 exceptions, and resilient multi-threaded database throughput.

---

## 2. Benchmark Measurement Matrix

| Benchmark Dimension | Stress Condition | Measurement Target | Empirical Result | Status |
| :--- | :--- | :--- | :--- | :---: |
| **ML Graceful Degradation** | Missing `.joblib` model artifact | Zero crash, fallback to heuristic rules | **100.0% accuracy** on baseline signatures; **0.005ms latency**; 0 crashes. | `PASSED` |
| **Collector Fault-Tolerance** | 8 malformed, binary, extreme payloads | Clean parsing, zero 500 exceptions | **8 / 8 handled safely (100.0% fault tolerance)**; unicode surrogates sanitized. | `PASSED` |
| **Database Concurrency** | 20 concurrent threads, 200 writes | Lock contention resistance (WAL Mode) | **103.7 writes/sec**; 0 `database is locked` errors; 100% commit success. | `PASSED` |
| **SQL Injection Neutralization** | 6 destructive injection vectors | Zero data alteration, table preservation | **6 / 6 vectors neutralized**; table integrity 100% preserved. | `PASSED` |
| **ML Inference Latency** | Single-sample classification | Sub-10ms response time requirement | **1.80ms** (Random Forest) vs **0.005ms** (Heuristic Rules). | `PASSED` |
| **Frontend Bundle Efficiency** | Production build with Vite & Rolldown | Minified, gzip compressed assets | Core bundle **160.42 kB (30.04 kB gzip)**; built in **3.54s**. | `PASSED` |

---

## 3. Deep Dive: Ingestion Fuzzing & Malformed Buffer Defense

The collector sidecar was stressed with 8 adversarial payloads designed to trigger memory corruption, buffer overflows, and serialization exceptions:

1. **Truncated JSON String:** Handled gracefully; falls back to raw payload ingestion without crashing.
2. **64KB Buffer String:** Successfully stored in SQLite text column without truncation error.
3. **Null Bytes and Control Characters (`\x00\x01\x02\xff\xfe`):** Preserved as raw byte representation; zero memory corruption.
4. **SQL Injection in JSON Keys (`{"' OR 1=1; --": "DROP TABLE events;"}`):** Parameterized; safely logged.
5. **Lone UTF-16 Surrogates (`\ud800\udc00\uffff\x80\x90`):** Sanitized to replacement character `\ufffd` via `sanitize_utf8()`; prevented `UnicodeEncodeError`.
6. **Valid JSON with Unexpected Schema:** Stored with generated session UUID.
7. **Empty String:** Normalized to empty payload; zero divide-by-zero or index error.
8. **Malformed Cowrie Event Schema:** Defaulted missing keys without raising `KeyError`.

---

## 4. Multi-Threaded Database Concurrency Stress Test

To simulate multiple honeynet sensors hitting the backend simultaneously, 20 worker threads concurrently executed rapid write transactions:

- **Total Concurrent Threads:** 20
- **Writes per Thread:** 10
- **Total Attempted Writes:** 200 transactions
- **Total Successful Writes:** 200 (100.0%)
- **Total Execution Time:** 1.928 seconds
- **Effective Write Throughput:** **103.7 writes per second**
- **Concurrency Errors:** 0 (Zero database locks or timeout exceptions)

**Architectural Justification:** The implementation of SQLite Write-Ahead Logging (`PRAGMA journal_mode=WAL;`), a 5000ms busy timeout (`PRAGMA busy_timeout=5000;`), and explicit transaction commits in [app/database.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/database.py) completely eliminates SQLite database lock contention under multi-sensor loads.
