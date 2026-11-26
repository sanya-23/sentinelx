# SENTINELX – MACHINE LEARNING GENERALIZATION & EMPIRICAL EVALUATION REPORT
**Scientific Threat Classification, Stratified Cross-Validation & Out-of-Distribution Robustness**  
**Artifact Version:** v2.6.0 | **Model Type:** Scikit-Learn Random Forest Classifier + Hybrid N-Gram Feature Union  
**Evaluation Script:** [evaluate_ml_generalization.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/evaluate_ml_generalization.py)

---

## 1. Dataset Provenance & Preprocessing Integrity

### 1.1 Dataset Composition & Deduplication
To prevent data leakage and inflated performance claims, all duplicate and near-duplicate samples were filtered:
- **Raw Input Samples:** 380 samples
- **Deduplicated Core Samples:** 330 unique samples (193 Malicious, 137 Benign)
- **Class Balance:** 58.5% Malicious / 41.5% Benign
- **Text Length Range:** 4 characters (e.g., `df -h`) to 1,480 characters (complex serialized objects)

### 1.2 Feature Extraction Pipeline
The production model utilizes a `FeatureUnion` combining:
1. **Word-Level TF-IDF:** N-gram range `(1, 2)`, max features `1500`. Captures semantic token pairs (`/bin/sh`, `rm -rf`, `UNION SELECT`).
2. **Subword Character-Level TF-IDF (`char_wb`):** N-gram range `(2, 4)`, max features `3000`. Captures subword fragments and obfuscated patterns (`${jndi:`, `cmd.exe`, `\x90\x90`, `1=1--`).

---

## 2. In-Distribution Evaluation (Stratified 5-Fold Cross-Validation)

The core deduplicated dataset was evaluated across 5 stratified folds to guarantee equal class distributions in every training/validation split:

| Model Architecture | Precision (Mean +/- Std) | Recall (Mean +/- Std) | F1-Score (Mean +/- Std) | ROC-AUC | PR-AUC |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Random Forest (Production)** | **92.25% +/- 1.72%** | **98.45% +/- 1.27%** | **95.24% +/- 1.21%** | **0.9930** | **0.9952** |
| **Logistic Regression** | 92.75% +/- 0.09% | 99.49% +/- 1.03% | 96.00% +/- 0.50% | 0.9962 | 0.9974 |
| **Multinomial Naive Bayes** | 95.02% +/- 2.19% | 98.46% +/- 3.08% | 96.70% +/- 2.37% | 0.9958 | 0.9972 |
| **Heuristic Regex Baseline** | 91.33% +/- 4.20% | 61.63% +/- 6.53% | 73.25% +/- 3.82% | 0.7644 | 0.7853 |

### Key Observation:
Static heuristic rule baselines fail on **38.37%** of malicious samples in the core dataset due to minor string variations, while the Random Forest pipeline achieves **98.45% recall**.

---

## 3. Out-of-Distribution (OOD) Novel Attack Family Generalization

To test scientific generalization against unseen zero-day attacks, the fitted model was evaluated against **15 novel attack variants across 6 distinct families** that were strictly excluded from the training dataset, tested alongside **10 modern benign protocol samples**:

### Evaluated Attack Families:
1. **Server-Side Request Forgery (SSRF):** AWS EC2 IAM metadata, GCP compute metadata, Docker daemon Unix socket escape.
2. **GraphQL Attacks:** Full introspection schema extraction, query batching denial-of-service.
3. **Redis Unauthorized Exploitation:** Crontab file overwriting (`CONFIG SET dir`), Lua sandbox escape.
4. **XML External Entity (XXE):** Local file disclosure (`file:///etc/shadow`), blind out-of-band DTD exfiltration.
5. **Java Deserialization:** Apache CommonsCollections `ysoserial` gadget, JBoss JMX Invoker exploit.
6. **Windows Living-off-the-Land (LOLBins):** `certutil.exe -urlcache` downloader, `bitsadmin /transfer`, `vssadmin delete shadows`, obfuscated PowerShell encoded commands.

### Evaluated Modern Benign Telemetry:
TLS 1.3 RFC 8446 Handshake, Prometheus scraping endpoint, Kubernetes Kubelet `/livez` probe, OpenTelemetry distributed tracing header, AWS S3 SigV4 authenticated API request, Terraform cloud workspace lock, Git upload-pack probe, PostgreSQL WAL replication handshake, Docker daemon `/_ping`, Elastic APM metric ingestion.

### Empirical OOD Generalization Results (N=25 Samples):

| Evaluation Metric | Random Forest (Production) | Heuristic Baseline | Absolute Advantage |
| :--- | :--- | :--- | :--- |
| **Precision** | **91.67%** | 100.00% | -8.33% (tradeoff for recall) |
| **Recall** | **73.33%** | **33.33%** | **+40.00% Detection Gain** |
| **F1-Score** | **81.48%** | **50.00%** | **+31.48% F1 Gain** |
| **ROC-AUC** | **0.9233** | 0.6667 | **+0.2566 Area Gain** |
| **PR-AUC** | **0.9510** | 0.7143 | **+0.2367 PR Gain** |

### OOD Confusion Matrix (N=25):
```
                      Predicted Benign    Predicted Malicious
Actual Benign (10)             9                   1
Actual Malicious (15)          4                  11
```

---

## 4. Qualitative Error Analysis

The empirical test identified 4 False Negatives and 1 False Positive on novel out-of-distribution samples:

1. **GraphQL Introspection (Prob: 0.446 - False Negative):**
   - *Cause:* GraphQL queries resemble standard JSON payloads with benign dictionary syntax (`query`, `__schema`).
   - *Remediation:* Incorporate AST-level GraphQL parsing or specific introspection keywords (`__schema`, `__type`).
2. **XXE Local File Disclosure (Prob: 0.459 - False Negative):**
   - *Cause:* XML DTD syntax has low token overlap with typical command injection or SQLi scripts.
   - *Remediation:* Add XML parser entity expansion flags to the feature extraction pipeline.
3. **JBoss JMX Serialized Object (Prob: 0.348 - False Negative):**
   - *Cause:* Raw Java serialization magic bytes (`\xac\xed\x00\x05`) had low representation in text-oriented TF-IDF.
   - *Remediation:* Add byte-entropy and raw hexadecimal n-gram features.
4. **TLS 1.3 Handshake (Prob: 0.562 - False Positive):**
   - *Cause:* Binary cipher suite names (`TLS_AES_256_GCM_SHA384`) have high character variety mimicking obfuscated shellcode.
   - *Remediation:* Whitelist standard RFC 8446 ClientHello signatures in protocol pre-filtering.

---

## 5. Artifact Validation & Storage
- Fitted Pipeline Artifact: [rf_threat_detector.joblib](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/models/rf_threat_detector.joblib)
- Metadata & Signatures: [model_metadata.json](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/models/model_metadata.json)
- Benchmark JSON: [ml_generalization_results.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/ml_generalization_results.json)
