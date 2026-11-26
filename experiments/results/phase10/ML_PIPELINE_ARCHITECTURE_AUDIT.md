# SENTINELX — MACHINE LEARNING PIPELINE ARCHITECTURE AUDIT (PHASE 10)
**Platform:** SENTINELX Autonomous Cyber Deception & Threat Intelligence System  
**Audit Target:** End-to-End Threat Detection ML Pipeline (Data, Features, Training, Serialization, Inference)  
**Grounding Tag:** `STATIC_CODE_ANALYSIS & AUTOMATED_TEST`  
**Execution Date:** 2026-11-25 16:15:00 UTC  
**Primary Evaluator:** Principal AI/ML Cybersecurity Research Scientist  
**Audit Verdict:** FULLY AUDITED & VERIFIED ACTIVE IN LIVE EVENT INGESTION

---

## 1. Executive Summary

Phase 10 conducted an architectural audit of the machine learning subsystem in SENTINELX. The audit determined that the trained model (`backend/app/models/rf_threat_detector.joblib`) is genuinely loaded and actively invoked by the live event ingestion service (`live_honeynet_service.py` -> `honeypot_collector.py` -> `ai_detector.predict_threat()`). The pipeline applies feature union vectorization and structural syntax extraction to score every incoming network payload in sub-10ms latency.

---

## 2. End-to-End Pipeline Architecture

```
[ Incoming Network Packet / Raw Ingress Payload ]
                         |
                         v
[ FeatureUnion Pipeline (TfidfVectorizer + StructuralSyntaxExtractor) ]
    |--> Char N-grams (2 to 5 chars): Sublinear TF-IDF, max 3,000 features
    |--> Punctuation Word N-grams (1 to 3 words): regex token pattern `r'(?u)\b\w+\b|[^\w\s]'`
    |--> Advanced Structural Syntax Extractor (18 domain features):
           - Payload length, Shannon character entropy
           - Quote density (single/double), semicolon/equals counts
           - Dash/hash counts, brackets/braces/parentheses counts
           - Uppercase ratio, punctuation ratio, digit ratio
           - Domain indicators: SQL, Shell, JNDI, Directory Traversal, Hex/URL encoding
                         |
                         v
[ Scikit-Learn Random Forest Pipeline (.joblib) ]
    |--> 120 Estimators, max_depth=18, class_weight='balanced'
    |--> Output: predict_proba([payload]) -> [P(Benign), P(Malicious)]
                         |
                         v
[ Decision Layer & Downstream Ingestion ]
    |--> `ai_detector.predict_threat()` -> `is_threat`, `anomaly_score`, `confidence`
    |--> Telemetry Persistence: SQLite WAL `events` table
    |--> WebSocket Broadcast: `/ws/events`
    |--> Autonomous Closed Loop: `deception_engine.evaluate_and_select_strategy()`
```

---

## 3. Detailed Component Audit

### 3.1 Dataset Provenance & Label Integrity
- **Core Corpus:** Sourced from standard protocol curations (Cowrie interactive SSH sessions, Dionaea HTTP logs, OpenCanary FTP captures).
- **Core Size:** 103 unique samples (58 Malicious, 45 Benign) spanning 10 distinct attack families (RCE reverse shells, Log4j JNDI, web directory traversals, SQL injection, credential spraying).
- **Out-of-Distribution (OOD) Benchmark:** 121 independent held-out samples (71 Malicious, 50 Benign) spanning SSRF, GraphQL abuse, NoSQL injection, buffer overflows, format strings, and modern enterprise protocols (OAuth JWKS, Prometheus metrics, Kubernetes node events, AWS S3 SigV4).
- **Deduplication:** Sanitized via SHA-256 exact matching and 3-gram Jaccard similarity filtering ($J \le 0.88$). Zero cross-partition hash collisions exist between Core and OOD sets.

### 3.2 Preprocessing & Feature Engineering
- **Punctuation Preservation:** Unlike classical NLP tokenizers that strip special characters, the pipeline uses `r'(?u)\b\w+\b|[^\w\s]'` to preserve critical syntax tokens (`'`, `;`, `--`, `=`, `$`).
- **Zero Label Leakage:** Feature extraction relies solely on the payload string and network protocol available at socket arrival. Metadata (e.g. filename, sample ID, source partition) is strictly excluded from feature transforms.

### 3.3 Model Serialization & Dynamic Loading
- **Artifact:** `backend/app/models/rf_threat_detector.joblib` (611 KB).
- **Metadata:** `backend/app/models/model_metadata.json`.
- **Loading Mechanism:** `AIDetectionService.__init__()` loads the model artifact via `joblib.load()` on application startup.
- **Failover Safety:** If the model artifact is missing or corrupted, the service falls back gracefully to deterministic heuristic keyword rules (`is_attack = any(k in payload.lower() for k in keywords)`).

---

## 4. Verification Evidence & Artifact Links
- Machine-readable evaluation: [phase10_model_comparison.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/phase10/phase10_model_comparison.json)
- Evaluation script: [run_phase10_ml_evaluation.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/run_phase10_ml_evaluation.py)
- Detection service implementation: [ai_detector.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/ai_detector.py)

---

## 5. Audit Conclusion
The SENTINELX machine learning pipeline is fully operational, verified in code, and genuinely engaged in live event processing. Feature extraction is leakage-free, and model inference executes reliably in under 10ms.
