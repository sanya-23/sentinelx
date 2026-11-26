# SENTINELX – Independent Experiment Reproduction Guide
**Phase 5 External Independent Validation and Scientific Verification**
**Document Version:** 1.0.0 | **Date:** 2026-11-21 | **Classification:** Reproducibility Package

---

## 1. Reproduction Overview

This document provides explicit, deterministic instructions to independently reproduce all empirical findings, ML benchmarks, and adaptive deception evaluations reported for **SENTINELX v2.6.0**.

All experiments are governed by pinned pseudo-random number generator (PRNG) seeds, deterministic dataset splits, and verified hash manifests to eliminate non-deterministic variance.

---

## 2. Experimental Environment Specifications

The baseline Phase 5 audit was conducted under the following environment:
- **Operating System:** Windows 11 Enterprise (Build 10.0.26300-SP0) / Ubuntu 22.04 LTS (for Linux container manifests)
- **Python Runtime:** Python 3.13.4 (64-bit)
- **Node.js Runtime:** Node.js v20+ / npm v10+
- **Key Python Packages:**
  - `scikit-learn`: 1.6.1
  - `joblib`: 1.4.2
  - `numpy`: 2.2.3
  - `fastapi`: 0.115.8
  - `pydantic`: 2.10.6
  - `uvicorn`: 0.34.0
- **Thread Concurrency Limits:** Single-threaded BLAS/LAPACK enforced to eliminate race conditions:
  - `OPENBLAS_NUM_THREADS=1`
  - `OMP_NUM_THREADS=1`
  - `MKL_NUM_THREADS=1`

---

## 3. Pinned Random Seeds and Reproducibility Parameters

| Experiment Subsystem | Random Seed Variable | Seed Value | Scope |
| :--- | :--- | :--- | :--- |
| **Model Estimator** | `RandomForestClassifier(random_state=42)` | `42` | Tree node split bootstrapping |
| **Grouped Cross-Validation** | `StratifiedGroupKFold(random_state=42)` | `42` | Attack-family partition splitting |
| **TF-IDF Feature Extraction** | `TfidfVectorizer(max_features=250)` | Deterministic | N-gram vocabulary frequency ranking |
| **EADL Monte Carlo Simulation** | `random.Random(1000 + i)` | `1000..1019` | 20 independent simulation trajectories |

---

## 4. Step-by-Step Reproduction Commands

### Step 4.1: Verify Dataset and Artifact Cryptographic Integrity
Execute the automated reproduction and provenance verification script:
```powershell
# Windows PowerShell
$env:PYTHONPATH="backend"
python backend/scripts/reproduce_phase5_experiments.py
```
```bash
# Linux Bash
export PYTHONPATH="backend"
python3 backend/scripts/reproduce_phase5_experiments.py
```
**Expected Output:** All 8 research artifacts must match the SHA-256 checksums recorded in Section 5.

### Step 4.2: Reproduce Grouped Cross-Validation Benchmark
Run the Grouped Cross-Validation script across all 10 attack families:
```powershell
$env:OPENBLAS_NUM_THREADS="1"; $env:OMP_NUM_THREADS="1"; $env:MKL_NUM_THREADS="1"; $env:PYTHONPATH="backend"
python backend/scripts/evaluate_grouped_cv.py
```
**Expected Output:**
- Core Manifest: 103 samples across 10 distinct families.
- Stratified Group CV F1 Score: $67.47\% \pm 29.34\%$ [95% CI: 31.04% - 100.0%].
- Held-Out Novel OOD Evaluation (121 samples): Precision 95.74%, Recall 63.38%, F1 Score 76.27%, ROC-AUC 0.8530.
- Output file written to: `experiments/results/grouped_cv_benchmark.json`.

### Step 4.3: Reproduce Evidence-Driven Adaptive Deception Loop (EADL) Evaluation
Execute the multi-attacker comparative benchmark:
```powershell
$env:OPENBLAS_NUM_THREADS="1"; $env:OMP_NUM_THREADS="1"; $env:MKL_NUM_THREADS="1"; $env:PYTHONPATH="backend"
python backend/scripts/run_eadl_comparative_experiment.py
```
**Expected Output:**
- Attacker Dwell Expansion:
  - Static Honeypot: $6.55s \pm 0.50s$ (1.0x baseline)
  - Fixed Tarpit: $39.89s \pm 0.35s$ (6.09x expansion; $30,000ms$ penalty on benign traffic)
  - Rule-Based Honeypot: $34.74s \pm 1.67s$ (5.30x expansion)
  - Full EADL: $116.29s \pm 5.56s$ (**17.75x expansion**; **0.0ms penalty** on benign traffic)
  - Ablation A (EADL No ML): $85.32s \pm 3.91s$ (13.03x expansion)
  - Ablation B (EADL No Behavior): $70.92s \pm 2.99s$ (10.83x expansion)
- Output files written to:
  - `experiments/results/eadl_comparative_benchmark.json`
  - `experiments/results/eadl_comparative_benchmark.csv`

### Step 4.4: Execute Complete Backend Test Suite
Run the 71-test regression and security suite:
```powershell
$env:OPENBLAS_NUM_THREADS="1"; $env:OMP_NUM_THREADS="1"; $env:MKL_NUM_THREADS="1"; $env:PYTHONPATH="backend"
python -m unittest discover -s "backend/tests" -p "test_*.py"
```
**Expected Output:** `Ran 71 tests in ~1.2s - OK`.

### Step 4.5: Validate Frontend Production Build
Compile and verify the TypeScript React frontend:
```bash
npm --prefix frontend run build
```
**Expected Output:** `tsc -b && vite build` completes with zero errors, outputting bundle in `frontend/dist/`.

---

## 5. Master SHA-256 Hash Manifest

| Artifact Name | Path | SHA-256 Checksum |
| :--- | :--- | :--- |
| `dataset_manifest_core.json` | `experiments/data/dataset_manifest_core.json` | `d227d5104d6923b12361cfc36f2f3f1e9411961168ce0db4148e658a4362b7ae` |
| `dataset_manifest_ood.json` | `experiments/data/dataset_manifest_ood.json` | `2d2f4fd406cb36e147f7d1e0fc2dfecadca84f706d871d37e29cb01b44ec657b` |
| `dataset_manifest_combined.csv` | `experiments/data/dataset_manifest_combined.csv` | `6e220571b7a2b07bbce690a48bfe430eb7d65b704c35b5501fb7c320d7790b41` |
| `rf_threat_detector.joblib` | `backend/app/models/rf_threat_detector.joblib` | `115b2eabfb4168c227f27ee85b19b7d5eeea980998f828a1c97a8927807b5ae1` |
| `model_metadata.json` | `backend/app/models/model_metadata.json` | `5e71dc6df6ca577e77b6a953538ddb22108cf188bfb9794cb1f09c6f2df830c1` |
| `grouped_cv_benchmark.json` | `experiments/results/grouped_cv_benchmark.json` | `15f89a20a1b3ae4ba34b07fb3174ae72bb2feeb80bb43cbf4e5e49c7198bb1f2` |
| `eadl_comparative_benchmark.json`| `experiments/results/eadl_comparative_benchmark.json`| `db41f888a64bf0ca39fb15eb1874251cb81c47087a3294dd0b9e8bbdd7083691` |
| `eadl_comparative_benchmark.csv` | `experiments/results/eadl_comparative_benchmark.csv` | `766b02729c3b93fdc813f269389280d0d883b2fbdbb13ea329aa24e4d5885ee8` |
| `reproducibility_manifest_phase5.json`| `experiments/results/reproducibility_manifest_phase5.json`| `1e3c88083a21696495ee9191d4e0e5616f9f06bf207bf1277a0eb5255462cf1b` |
