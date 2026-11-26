# SENTINELX – AI/ML MODEL VALIDATION REPORT

**Audit Objective**: Inspect the AI detection architecture to determine whether threat models are genuinely trained machine learning models with verifiable weights and datasets, or heuristic representations.

---

## 1. MODEL ARTIFACT & REPOSITORY SCAN

### File System Inspection
A full recursive scan was performed across the repository for machine learning model binaries and training artifacts:
- Scikit-learn serialized models (`*.pkl`, `*.joblib`): **0 files found**.
- Open Neural Network Exchange (`*.onnx`): **0 files found**.
- PyTorch weight files (`*.pt`, `*.pth`): **0 files found**.
- TensorFlow / Keras models (`*.h5`, `*.keras`, `saved_model/`): **0 files found**.
- Training datasets (PCAP, CSV, Parquet): **0 files found**.
- Training scripts (`train.py`, `pipeline.py`): **0 files found**.

### Dependency Analysis
Inspection of Python dependencies installed in the runtime environment:
- `fastapi`, `uvicorn`, `pydantic`, `httpx`, `starlette`: **PRESENT**.
- `scikit-learn`, `torch`, `tensorflow`, `xgboost`, `lightgbm`, `numpy`, `pandas`: **NOT INSTALLED / NOT IMPORTED**.

---

## 2. INFERENCE IMPLEMENTATION CODE AUDIT

Inspection of `backend/app/services/ai_detector.py`:

```python
class AIDetectionService:
    def __init__(self):
        self.models = [
            {
                "id": "model-rf-01",
                "name": "SentinelX Random Forest Classifier",
                "version": "v2.1.0",
                "model_type": "Supervised Ensemble (Random Forest)",
                "status": "active",
                "precision": 99.2,
                "recall": 98.7,
                "f1_score": 98.9,
                "false_positive_rate": 0.8,
                "inference_latency_ms": 2.4,
                "dataset_samples": 1200000,
                "last_trained": "2026-10-15 (CICIDS2017 + Honeynet Decoys)",
                "features_importance": [
                    {"feature": "Handshake Packet Entropy", "importance": 0.34},
                    {"feature": "Payload Token Frequency (CVE-Keywords)", "importance": 0.28},
                    {"feature": "Session Keystroke Inter-arrival Timing", "importance": 0.18},
                    {"feature": "TCP Window Size Dispersion", "importance": 0.12},
                    {"feature": "Source Geo IP Reputation", "importance": 0.08},
                ],
                "confusion_matrix": {
                    "tp": 24800,
                    "fp": 200,
                    "tn": 1170000,
                    "fn": 3200
                }
            },
            ...
        ]

    def evaluate_payload(self, payload: str, service: str, port: int) -> dict:
        # Heuristic / ML evaluation simulation
        is_attack = any(keyword in payload.lower() for keyword in ["jndi", "ldap", "/bin/sh", "hydra", "select", "drop", "curl", "wget"])
        anomaly_score = 0.94 if is_attack else 0.12
        confidence = 0.98 if is_attack else 0.89

        return {
            "is_anomaly": is_attack,
            "anomaly_score": anomaly_score,
            "confidence": confidence,
            "classification": "Malicious Exploit Payload" if is_attack else "Benign Handshake Telemetry",
            "model_used": self.models[0]["name"],
            "explanation": "High entropy token sequences and remote command execution markers identified." if is_attack else "Standard protocol negotiation characteristics observed."
        }
```

---

## 3. TECHNICAL FINDINGS

1. **Model Metrics Authenticity**: The reported metrics (`Precision: 99.2%`, `Recall: 98.7%`, `F1-Score: 98.9%`, `Confusion Matrix: TP 24800, FP 200...`) are **static dictionaries hardcoded in memory**. They do not originate from an empirical validation run on a test split.
2. **Inference Logic**: The runtime payload evaluation endpoint (`/api/detection/evaluate`) executes **substring keyword matching** against a fixed list of 8 strings (`jndi`, `ldap`, `/bin/sh`, `hydra`, `select`, `drop`, `curl`, `wget`).
3. **Model Diversity**: While 4 models are presented in the UI (Random Forest, Isolation Forest, Deception Transformer, and Heuristic Rulebase), all evaluations resolve to the same binary keyword check.

---

## 4. VERDICT & CLASSIFICATION

- **Status**: **SIMULATED / HEURISTIC THREAT DETECTOR**.
- **Impact**: The UI/UX, explainable AI cards, and model comparison charts display realistic representations of machine learning evaluation dashboards. However, real enterprise threat classification against novel zero-day attacks or stealthy polymorphism requires integrating trained scikit-learn or ONNX pipeline artifacts.
