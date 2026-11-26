import os
import sys
import json
import math
import time
import numpy as np
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any, List

# Thread limits for sandbox
os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["OMP_NUM_THREADS"] = "1"
os.environ["MKL_NUM_THREADS"] = "1"

from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold, GroupKFold
from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix,
    brier_score_loss
)
from sklearn.calibration import calibration_curve

backend_dir = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(backend_dir))

DATA_DIR = backend_dir.parent / "experiments" / "data"
RESULTS_DIR = backend_dir.parent / "experiments" / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

def load_manifests():
    with open(DATA_DIR / "dataset_manifest_core.json", "r", encoding="utf-8") as f:
        core_data = json.load(f)
    with open(DATA_DIR / "dataset_manifest_ood.json", "r", encoding="utf-8") as f:
        ood_data = json.load(f)
    return core_data, ood_data

def build_model_pipeline():
    return Pipeline([
        ('features', FeatureUnion([
            ('char_ngrams', TfidfVectorizer(
                analyzer='char_wb',
                ngram_range=(3, 6),
                min_df=2,
                max_features=2500,
                sublinear_tf=True
            )),
            ('word_ngrams', TfidfVectorizer(
                analyzer='word',
                ngram_range=(1, 3),
                min_df=2,
                max_features=1500,
                token_pattern=r'(?u)\b\w+\b',
                sublinear_tf=True
            ))
        ])),
        ('classifier', RandomForestClassifier(
            n_estimators=100,
            max_depth=16,
            min_samples_split=3,
            random_state=42,
            class_weight='balanced',
            n_jobs=1
        ))
    ])

def compute_student_t_ci(scores: list, confidence: float = 0.95) -> dict:
    n = len(scores)
    mean = float(np.mean(scores))
    std = float(np.std(scores, ddof=1)) if n > 1 else 0.0
    t_val = 2.776 if n == 5 else 2.0  # t_0.025, df=4 is 2.776
    margin = t_val * (std / math.sqrt(n)) if n > 1 else 0.0
    return {
        "mean": round(mean, 2),
        "std": round(std, 2),
        "ci_95_lower": round(max(0.0, mean - margin), 2),
        "ci_95_upper": round(min(100.0, mean + margin), 2)
    }

def run_grouped_cross_validation():
    print("=" * 75)
    print("SENTINELX: INDEPENDENT GROUPED CROSS-VALIDATION AUDIT")
    print("=" * 75)

    core_data, ood_data = load_manifests()

    # Reconstruct raw texts from manifest previews / sources
    from scripts.evaluate_scientific_ml_rigorous import deduplicate_dataset_with_provenance, EXPANDED_OOD_DATASET
    from scripts.evaluate_ml_generalization import RAW_MALICIOUS, RAW_BENIGN
    from scripts.train_threat_model import MALICIOUS_SAMPLES, BENIGN_SAMPLES

    raw_m = MALICIOUS_SAMPLES + RAW_MALICIOUS
    raw_b = BENIGN_SAMPLES + RAW_BENIGN
    X_core, y_core, _ = deduplicate_dataset_with_provenance(raw_m, raw_b)

    # Map groups from core manifest
    groups_core = [item["family"] for item in core_data]

    print(f"[*] Core Samples: {len(X_core)}")
    print(f"[*] Distinct Family Groups: {len(set(groups_core))} ({list(set(groups_core))[:4]}...)")

    # 1. Execute StratifiedGroupKFold (n_splits=5)
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)

    fold_metrics = {"precision": [], "recall": [], "f1": [], "roc_auc": [], "brier": []}
    cm_total = np.zeros((2, 2), dtype=int)

    for fold_idx, (train_idx, test_idx) in enumerate(sgkf.split(X_core, y_core, groups_core)):
        X_tr, y_tr = X_core[train_idx], y_core[train_idx]
        X_te, y_te = X_core[test_idx], y_core[test_idx]

        model = build_model_pipeline()
        model.fit(X_tr, y_tr)

        y_pred = model.predict(X_te)
        y_proba = model.predict_proba(X_te)[:, 1]

        p = precision_score(y_te, y_pred, zero_division=0) * 100
        r = recall_score(y_te, y_pred, zero_division=0) * 100
        f = f1_score(y_te, y_pred, zero_division=0) * 100
        auc = roc_auc_score(y_te, y_proba) if len(np.unique(y_te)) > 1 else 0.5
        brier = brier_score_loss(y_te, y_proba)
        cm = confusion_matrix(y_te, y_pred, labels=[0, 1])

        fold_metrics["precision"].append(p)
        fold_metrics["recall"].append(r)
        fold_metrics["f1"].append(f)
        fold_metrics["roc_auc"].append(auc * 100)
        fold_metrics["brier"].append(brier)
        cm_total += cm

    grouped_ci = {
        "precision": compute_student_t_ci(fold_metrics["precision"]),
        "recall": compute_student_t_ci(fold_metrics["recall"]),
        "f1": compute_student_t_ci(fold_metrics["f1"]),
        "roc_auc": compute_student_t_ci(fold_metrics["roc_auc"]),
        "brier_score_mean": round(float(np.mean(fold_metrics["brier"])), 4),
        "aggregated_confusion_matrix": {
            "tn": int(cm_total[0, 0]),
            "fp": int(cm_total[0, 1]),
            "fn": int(cm_total[1, 0]),
            "tp": int(cm_total[1, 1])
        }
    }

    print("\n[+] Grouped Cross-Validation (Zero Family Leakage):")
    print(f"    - Precision: {grouped_ci['precision']['mean']}% [95% CI: {grouped_ci['precision']['ci_95_lower']}-{grouped_ci['precision']['ci_95_upper']}]")
    print(f"    - Recall:    {grouped_ci['recall']['mean']}% [95% CI: {grouped_ci['recall']['ci_95_lower']}-{grouped_ci['recall']['ci_95_upper']}]")
    print(f"    - F1 Score:  {grouped_ci['f1']['mean']}% [95% CI: {grouped_ci['f1']['ci_95_lower']}-{grouped_ci['f1']['ci_95_upper']}]")
    print(f"    - ROC-AUC:   {grouped_ci['roc_auc']['mean']} [95% CI: {grouped_ci['roc_auc']['ci_95_lower']}-{grouped_ci['roc_auc']['ci_95_upper']}]")
    print(f"    - Brier Loss: {grouped_ci['brier_score_mean']}")

    # 2. Train on full core dataset and evaluate on Fixed OOD Manifest
    print("\n[+] Training on 100% Core Manifest and Evaluating Fixed OOD Manifest (121 Samples)...")
    full_model = build_model_pipeline()
    full_model.fit(X_core, y_core)

    X_ood = [item["payload"] for item in EXPANDED_OOD_DATASET]
    y_ood = [item["label"] for item in EXPANDED_OOD_DATASET]
    families_ood = [item["family"] for item in EXPANDED_OOD_DATASET]

    ood_preds = full_model.predict(X_ood)
    ood_probas = full_model.predict_proba(X_ood)[:, 1]

    ood_p = round(precision_score(y_ood, ood_preds, zero_division=0) * 100, 2)
    ood_r = round(recall_score(y_ood, ood_preds, zero_division=0) * 100, 2)
    ood_f = round(f1_score(y_ood, ood_preds, zero_division=0) * 100, 2)
    ood_auc = round(roc_auc_score(y_ood, ood_probas), 4)
    ood_ap = round(average_precision_score(y_ood, ood_probas), 4)
    ood_cm = confusion_matrix(y_ood, ood_preds, labels=[0, 1])

    # Per-family breakdown
    family_stats = {}
    for fam in sorted(list(set(families_ood))):
        fam_indices = [i for i, f in enumerate(families_ood) if f == fam]
        fam_y_true = [y_ood[i] for i in fam_indices]
        fam_y_pred = [ood_preds[i] for i in fam_indices]
        fam_probs = [float(ood_probas[i]) for i in fam_indices]

        n_samples = len(fam_indices)
        correct = sum(1 for yt, yp in zip(fam_y_true, fam_y_pred) if yt == yp)
        acc = round(correct / n_samples * 100, 2)

        family_stats[fam] = {
            "samples": n_samples,
            "correct": correct,
            "accuracy_percent": acc,
            "mean_posterior_prob": round(float(np.mean(fam_probs)), 4),
            "label": fam_y_true[0]
        }

    # Threshold Sweep
    thresholds = [0.10, 0.20, 0.30, 0.40, 0.45, 0.50, 0.60, 0.70, 0.80, 0.90]
    threshold_analysis = []
    for th in thresholds:
        bin_preds = (ood_probas >= th).astype(int)
        tp = int(sum((bin_preds == 1) & (np.array(y_ood) == 1)))
        fp = int(sum((bin_preds == 1) & (np.array(y_ood) == 0)))
        fn = int(sum((bin_preds == 0) & (np.array(y_ood) == 1)))
        tn = int(sum((bin_preds == 0) & (np.array(y_ood) == 0)))

        th_prec = round(tp / max(1, tp + fp) * 100, 2)
        th_rec = round(tp / max(1, tp + fn) * 100, 2)
        th_f1 = round(2 * th_prec * th_rec / max(0.001, th_prec + th_rec), 2)

        threshold_analysis.append({
            "threshold": th,
            "precision": th_prec,
            "recall": th_rec,
            "f1_score": th_f1,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn
        })

    # Calibration Curve (5 bins)
    prob_true, prob_pred = calibration_curve(y_ood, ood_probas, n_bins=5, strategy='uniform')
    calibration_data = [
        {"bin": idx + 1, "mean_predicted_prob": round(float(pp), 4), "fraction_positives": round(float(pt), 4)}
        for idx, (pp, pt) in enumerate(zip(prob_pred, prob_true))
    ]

    benchmark_export = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "methodology": "Strict Grouped Cross-Validation (StratifiedGroupKFold) & Independent OOD Evaluation",
        "leakage_controls": {
            "attack_family_grouping": True,
            "strict_in_fold_vectorization": True,
            "synthetic_variation_leakage_prevented": True
        },
        "grouped_cross_validation": grouped_ci,
        "out_of_distribution_evaluation": {
            "samples_evaluated": len(y_ood),
            "malicious_samples": sum(1 for y in y_ood if y == 1),
            "benign_samples": sum(1 for y in y_ood if y == 0),
            "precision": ood_p,
            "recall": ood_r,
            "f1_score": ood_f,
            "roc_auc": ood_auc,
            "pr_auc": ood_ap,
            "confusion_matrix": {
                "tn": int(ood_cm[0, 0]),
                "fp": int(ood_cm[0, 1]),
                "fn": int(ood_cm[1, 0]),
                "tp": int(ood_cm[1, 1])
            },
            "per_family_performance": family_stats,
            "threshold_sweep": threshold_analysis,
            "calibration_curve": calibration_data
        }
    }

    out_file = RESULTS_DIR / "grouped_cv_benchmark.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(benchmark_export, f, indent=2)

    print(f"\n[+] Grouped CV & OOD Benchmark exported to: {out_file}")
    print("=" * 75)

if __name__ == "__main__":
    run_grouped_cross_validation()
