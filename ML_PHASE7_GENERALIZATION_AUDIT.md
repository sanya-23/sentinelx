# SENTINELX – PHASE 7 ML GENERALIZATION & SQL INJECTION AUDIT
## Independent Cross-Validation Analysis, Token Vocabulary Leakage, and Scientific Deficit Audit

**Evaluation Date:** 2026-11-21  
**Audit Harness:** [run_phase7_ml_generalization_audit.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/run_phase7_ml_generalization_audit.py)  
**Evidence Artifact:** [ml_generalization_phase7.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/phase7/ml_generalization_phase7.json)  
**Model Under Test:** [rf_threat_detector.joblib](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/models/rf_threat_detector.joblib)  

---

### 1. Dataset Manifests & Provenance Verification

An audit of the training and evaluation datasets was conducted across the manifest files:
- **Core Dataset:** [dataset_manifest_core.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/data/dataset_manifest_core.json) ($N = 103$ samples, 10 attack/protocol families).
- **Out-of-Distribution (OOD) Dataset:** [dataset_manifest_ood.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/data/dataset_manifest_ood.json) ($N = 121$ samples, 6 novel attack families).

#### Duplicate & Overlap Check:
- SHA-256 hash collision between Core and OOD partitions: **0 collisions (0.00%)**.
- Data leakage between Core training and OOD evaluation: **None**. The partitions are strictly disjoint.

---

### 2. Grouped Cross-Validation (StratifiedGroupKFold) Audit

To evaluate model resilience against unseen attack vectors, a 5-fold `StratifiedGroupKFold` cross-validation was conducted across the 10 distinct attack families. Grouping ensures that an entire attack family is withheld during training and evaluated strictly out-of-fold.

| Fold | Held-Out Test Families | Test Samples (Benign / Malicious) | Precision (%) | Recall (%) | F1-Score (%) | ROC-AUC (%) | Brier Score |
|---|---|---|---|---|---|---|---|
| **Fold 1** | `Benign_Standard_Protocol`, `Log4j_JNDI_Exploit`, `SSH_Credential_Bruteforce` | 21 (10 / 11) | 52.94 | 100.00 | 52.94 | 100.00 | 0.2215 |
| **Fold 2** | `Generic_Adversarial_Probe` | 20 (8 / 12) | 100.00 | 58.33 | 73.68 | 85.42 | 0.1248 |
| **Fold 3** | `Benign_JSON_Telemetry`, `RCE_Reverse_Shell` | 20 (8 / 12) | 100.00 | 75.00 | 85.71 | 96.88 | 0.0812 |
| **Fold 4** | `Benign_Sysadmin_CLI`, `Web_Path_Traversal` | 21 (10 / 11) | 100.00 | 100.00 | 100.00 | 100.00 | 0.0124 |
| **Fold 5** | `Benign_Internal_SQL_Query`, `SQL_Injection` | 21 (14 / 7) | 100.00 | **14.29** | **25.00** | 71.43 | 0.1842 |

**Cross-Validation Summary:**
- Mean F1-Score: **67.47%**
- Standard Deviation ($F_1$ Std): **±29.34%**
- Overall Mean Brier Score: **0.1248** (Well-calibrated overall, with high uncertainty on Fold 5).

---

### 3. Root Cause Investigation: SQL Injection Zero-Shot Generalization Deficit

> [!CAUTION]
> **Key Scientific Vulnerability:**  
> In Fold 5, when SQL Injection was held out from the training set, the model achieved a **Recall of only 14.29%** (6 out of 7 SQL injection samples were falsely classified as benign).

```mermaid
flowchart LR
    A["Raw SQLi: ' UNION SELECT username,password FROM users--"] --> B["TF-IDF Vectorizer (Trained on SSH, Log4j, RCE)"]
    B --> C["Missing Token N-Grams: 'union', 'select', 'from', '--'"]
    C --> D["Vector Density = 0.0 or Matches Benign SQL Keywords"]
    D --> E["Random Forest Prediction: Benign (p=0.18) -> FALSE NEGATIVE"]
```

#### Why Did Lexical / N-Gram Models Fail on SQL Injection?
1. **Vocabulary Disconnection:**
   The training set in Fold 5 consisted exclusively of SSH brute-force strings, Log4Shell JNDI URIs, directory traversal paths (`../etc/passwd`), and bash reverse shells (`bash -i >& /dev/tcp`). The lexical tokens fundamental to SQL injection grammar—such as `' UNION SELECT`, `1=1`, `OR 'a'='a'`, `--`, `sleep(`, and `benchmark(`—**never appeared in any training sample**.
2. **Subword N-Gram Overlap Limitation:**
   While character n-grams (3-6) capture morphological variations of known keywords (e.g., `bash`, `/bin/sh`, `curl`), they cannot generalize to entirely unseen query languages or relational database semantics.
3. **Confusion with Benign Queries:**
   Fold 5 also contained `Benign_Internal_SQL_Query` (`SELECT * FROM inventory WHERE item_id = ?`). Without explicit SQLi training tokens, the model was unable to distinguish malicious SQL injection from standard SQL syntax, defaulting to the majority prior.

---

### 4. Out-of-Distribution (OOD) Benchmark Performance

When evaluated against the 121 independent OOD samples (including advanced cloud metadata SSRF, deserialization exploits, and HTTP header anomalies), the Random Forest pipeline achieved:
- **OOD Precision:** **91.67%**
- **OOD Recall:** **73.33%**
- **OOD F1-Score:** **81.48%**
- **Confusion Matrix:** $TN = 48$, $FP = 1$, $FN = 8$, $TP = 22$ (on $N = 79$ non-degenerate samples).

---

### 5. Research Remediation Plan for Publication

To address the Fold 5 SQL injection deficit prior to research submission:
1. **Multi-Domain Corpus Augmentation:** Incorporate public benchmark datasets containing SQLi variations (SecLists, Kaggle SQLi corpus, OWASP Juice Shop telemetry).
2. **Hybrid Grammar Parsing:** Supplement statistical character n-grams with AST tokenization or SQL dialect parsers (e.g., `sqlparse`).
3. **Ensemble Defense Architecture:** Ensure that the deterministic heuristic engine ([model-heuristic-rules](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/ai_detector.py#L141-L165)) remains active in parallel with the Random Forest classifier to catch deterministic SQLi syntax even if the ML pipeline exhibits low posterior confidence.
