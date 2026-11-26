"""
SENTINELX: Independent Experiment Reproduction and Provenance Verification
Phase 5 External Validation Package
"""

import sys
import os
import hashlib
import json
import platform
import subprocess
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent

def calculate_sha256(filepath: Path) -> str:
    if not filepath.exists():
        return "FILE_NOT_FOUND"
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()

def get_git_commit() -> str:
    try:
        res = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(BASE_DIR), capture_output=True, text=True)
        if res.returncode == 0:
            return res.stdout.strip()
    except Exception:
        pass
    return "UNKNOWN_OR_NOT_GIT_REPO"

def main():
    print("=" * 80)
    print("SENTINELX: REPRODUCIBILITY MANIFEST GENERATION (PHASE 5)")
    print("=" * 80)

    dataset_core = BASE_DIR / "experiments" / "data" / "dataset_manifest_core.json"
    dataset_ood = BASE_DIR / "experiments" / "data" / "dataset_manifest_ood.json"
    dataset_csv = BASE_DIR / "experiments" / "data" / "dataset_manifest_combined.csv"
    model_artifact = BASE_DIR / "backend" / "app" / "models" / "rf_threat_detector.joblib"
    model_meta = BASE_DIR / "backend" / "app" / "models" / "model_metadata.json"
    grouped_cv_json = BASE_DIR / "experiments" / "results" / "grouped_cv_benchmark.json"
    eadl_json = BASE_DIR / "experiments" / "results" / "eadl_comparative_benchmark.json"
    eadl_csv = BASE_DIR / "experiments" / "results" / "eadl_comparative_benchmark.csv"

    artifacts = {
        "dataset_manifest_core": {
            "path": str(dataset_core),
            "sha256": calculate_sha256(dataset_core),
            "size_bytes": dataset_core.stat().st_size if dataset_core.exists() else 0
        },
        "dataset_manifest_ood": {
            "path": str(dataset_ood),
            "sha256": calculate_sha256(dataset_ood),
            "size_bytes": dataset_ood.stat().st_size if dataset_ood.exists() else 0
        },
        "dataset_manifest_combined_csv": {
            "path": str(dataset_csv),
            "sha256": calculate_sha256(dataset_csv),
            "size_bytes": dataset_csv.stat().st_size if dataset_csv.exists() else 0
        },
        "rf_threat_detector_joblib": {
            "path": str(model_artifact),
            "sha256": calculate_sha256(model_artifact),
            "size_bytes": model_artifact.stat().st_size if model_artifact.exists() else 0
        },
        "model_metadata_json": {
            "path": str(model_meta),
            "sha256": calculate_sha256(model_meta),
            "size_bytes": model_meta.stat().st_size if model_meta.exists() else 0
        },
        "grouped_cv_benchmark_json": {
            "path": str(grouped_cv_json),
            "sha256": calculate_sha256(grouped_cv_json),
            "size_bytes": grouped_cv_json.stat().st_size if grouped_cv_json.exists() else 0
        },
        "eadl_comparative_benchmark_json": {
            "path": str(eadl_json),
            "sha256": calculate_sha256(eadl_json),
            "size_bytes": eadl_json.stat().st_size if eadl_json.exists() else 0
        },
        "eadl_comparative_benchmark_csv": {
            "path": str(eadl_csv),
            "sha256": calculate_sha256(eadl_csv),
            "size_bytes": eadl_csv.stat().st_size if eadl_csv.exists() else 0
        }
    }

    env_info = {
        "timestamp_utc": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "os_platform": platform.platform(),
        "python_version": sys.version,
        "git_commit": get_git_commit(),
        "random_seeds_used": {
            "grouped_cv": 42,
            "train_test_split": 42,
            "random_forest_estimator": 42,
            "monte_carlo_eadl_base": 1000
        }
    }

    reproducibility_manifest = {
        "project": "SENTINELX Autonomous Cyber Deception & Threat Intelligence",
        "version": "2.6.0",
        "validation_phase": "Phase 5 External Independent Validation",
        "environment": env_info,
        "reproducible_artifacts": artifacts
    }

    out_file = BASE_DIR / "experiments" / "results" / "reproducibility_manifest_phase5.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(reproducibility_manifest, f, indent=2)

    print(f"[+] System Environment: {env_info['os_platform']} | Python {platform.python_version()}")
    print(f"[+] Git Commit: {env_info['git_commit']}")
    print(f"[+] Artifacts Hashed: {len(artifacts)}")
    for name, item in artifacts.items():
        print(f"    - {name}: {item['sha256'][:16]}... ({item['size_bytes']} bytes)")
    print(f"[+] Reproducibility Manifest exported to: {out_file}")
    print("=" * 80)

if __name__ == "__main__":
    main()
