# SENTINELX – SCIENTIFIC RESEARCH METHODOLOGY
**Experimental Framework, Model Ablation, Evaluation Protocols & Reproducibility**  
**Version:** v2.6.0 | **Framework:** Scikit-Learn, SciPy, FastAPI, TypeScript  
**Benchmark Scripts:** [evaluate_ml_generalization.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/evaluate_ml_generalization.py) | [run_ablation_study.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/run_ablation_study.py) | [run_deception_experiments.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/run_deception_experiments.py)

---

## 1. Research Objectives & Problem Formulation

Traditional cyber deception systems suffer from two fundamental limitations:
1. **Static Trap Ineffectiveness:** Once an attacker discovers an open port is a decoy or static honeypot, they quickly disconnect (low dwell time) and alter their techniques.
2. **Rule-Based Detection Brittleness:** Heuristic regex signatures fail when adversaries employ novel payload encodings, obfuscation, or zero-day exploitation chains.

SENTINELX addresses these challenges through:
- Hybrid Machine Learning threat classification that combines word-level and subword character-level n-grams.
- An autonomous, sub-20ms OODA loop that dynamically shifts defense strategies (tarpit throttling, lure planting, fake vulnerability injection) based on real-time threat levels.

---

## 2. Experimental Design & Protocols

### 2.1 Dataset Partitioning & Leakage Prevention
- **Core Corpus (Deduplicated):** 330 unique samples (193 Malicious, 137 Benign).
- **Stratified K-Fold Cross-Validation:** $K = 5$ folds. Each fold maintains identical class proportions (58.5% Malicious / 41.5% Benign).
- **Out-of-Distribution (OOD) Test Set:** 15 novel attack variants and 10 modern benign telemetry samples strictly isolated from all training and validation folds.

### 2.2 Ablation Study Formulation
To isolate the contribution of each system component, 6 model and feature representations were evaluated under identical cross-validation and OOD testing protocols:
1. **Full Model:** Random Forest + Hybrid N-Grams (`word` 1-2 + `char_wb` 2-4).
2. **Ablation 1 (Subwords Only):** Character n-grams only (`char_wb` 2-4), no word n-grams.
3. **Ablation 2 (Words Only):** Word n-grams only (`word` 1-2), no subword character n-grams.
4. **Alternative 1:** Logistic Regression with full hybrid representation.
5. **Alternative 2:** Multinomial Naive Bayes with full hybrid representation.
6. **Baseline:** Pure Regex / Heuristic keyword matching (Zero ML).

---

## 3. Evaluation Metrics

1. **Precision:** $\frac{TP}{TP + FP}$ — Quantifies immunity against false alarms on benign infrastructure traffic.
2. **Recall:** $\frac{TP}{TP + FN}$ — Quantifies evasion resistance and zero-day capture capability.
3. **F1-Score:** $2 \cdot \frac{\text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$ — Harmonic mean balancing accuracy.
4. **ROC-AUC & PR-AUC:** Area under Receiver Operating Characteristic and Precision-Recall curves.
5. **Inference Latency:** Per-sample execution time in milliseconds ($ms$).
6. **Welch's t-test:** Two-sample unequal variance test to establish statistical significance ($p < 0.001$).

---

## 4. Reproducibility Protocol

All benchmark scripts are fully automated and use fixed seeds (`random_state=42`):
```bash
# 1. Evaluate Model Generalization
python backend/scripts/evaluate_ml_generalization.py

# 2. Execute Ablation Study
python backend/scripts/run_ablation_study.py

# 3. Run Adaptive Deception Experiments
python backend/scripts/run_deception_experiments.py
```
All outputs are serialized to deterministic JSON and CSV files in [experiments/results/](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/).
