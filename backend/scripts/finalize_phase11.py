import os
import hashlib
import json
import shutil

results_dir = os.path.join('experiments', 'results', 'phase11')
root_dir = '.'

# Files to mirror from root to results_dir or vice versa
files_to_sync = [
    'PHASE11_MASTER_FINAL_REPORT.md',
    'PHASE11_PUBLICATION_READINESS.md',
    'PHASE11_REMEDIATION_ROADMAP.md',
    'PHASE11_MASTER_RESULTS_LEDGER.csv',
    'PHASE11_SCIENTIFIC_CLAIMS_AUDIT.md',
    'PHASE11_REPRODUCIBILITY_REPORT.md',
    'PHASE11_SECURITY_AUDIT.md',
    'PHASE11_REGRESSION_TEST_REPORT.md',
    'PHASE11_END_TO_END_VALIDATION.md',
    'PHASE11_DEMO_RUNBOOK.md',
    'PHASE11_DEMO_EVIDENCE_INDEX.md',
    'PHASE11_REPOSITORY_INTEGRITY_AUDIT.md',
    'PHASE11_ML_REPRODUCTION_AUDIT.md',
    'PHASE11_DATASET_PROVENANCE_AUDIT.md',
    'PHASE11_ML_LIMITATIONS.md',
    'PHASE11_EADL_RUNTIME_AUDIT.md',
    'PHASE11_ADAPTATION_EVIDENCE.md',
    'PHASE11_SESSION_ISOLATION_REPORT.md',
    'PHASE11_HONEYPOT_DEPLOYMENT_AUDIT.md',
]

for fname in files_to_sync:
    src = os.path.join(root_dir, fname)
    dst = os.path.join(results_dir, fname)
    if os.path.exists(src) and not os.path.exists(dst):
        shutil.copy2(src, dst)
        print(f"Mirrored {fname} -> {results_dir}")
    elif os.path.exists(dst) and not os.path.exists(src):
        shutil.copy2(dst, src)
        print(f"Mirrored {fname} -> root")

# Ensure PHASE11_TEST_RESULTS.json exists in root and results_dir
sec_test_res = os.path.join(results_dir, 'PHASE11_SECURITY_TEST_RESULTS.json')
sec_test_root = os.path.join(root_dir, 'PHASE11_SECURITY_TEST_RESULTS.json')
src_test = sec_test_res if os.path.exists(sec_test_res) else sec_test_root

test_results_target_root = os.path.join(root_dir, 'PHASE11_TEST_RESULTS.json')
test_results_target_res = os.path.join(results_dir, 'PHASE11_TEST_RESULTS.json')

if os.path.exists(src_test):
    shutil.copy2(src_test, test_results_target_root)
    shutil.copy2(src_test, test_results_target_res)
    print("Copied test results to PHASE11_TEST_RESULTS.json in root and results_dir")

# Ensure research paper is in research/ and results_dir
paper_src = os.path.join('research', 'PHASE11_SENTINELX_RESEARCH_PAPER.md')
paper_res = os.path.join(results_dir, 'PHASE11_SENTINELX_RESEARCH_PAPER.md')
if os.path.exists(paper_src) and not os.path.exists(paper_res):
    shutil.copy2(paper_src, paper_res)
    print("Mirrored research paper to results_dir")

# Compute SHA-256 for all artifacts in results_dir
hashes = {}
for root, dirs, files in os.walk(results_dir):
    for f in sorted(files):
        if f in ['PHASE11_FINAL_EVIDENCE_SHA256.json', 'phase11_evidence_sha256.json']:
            continue
        p = os.path.join(root, f)
        rel = os.path.relpath(p, results_dir).replace('\\', '/')
        with open(p, 'rb') as fp:
            h = hashlib.sha256(fp.read()).hexdigest()
        hashes[rel] = {
            'sha256': h,
            'size_bytes': os.path.getsize(p)
        }

manifest = {
    'phase': '11',
    'checkpoint_commit': 'b60352031578590881ef7b49c43c59cc0232567b',
    'final_version': 'v3.0.0-SENTINELX-FINAL',
    'timestamp_iso': '2026-11-26T00:15:00Z',
    'total_artifacts': len(hashes),
    'artifacts': hashes
}

out_res = os.path.join(results_dir, 'PHASE11_FINAL_EVIDENCE_SHA256.json')
out_root = os.path.join(root_dir, 'PHASE11_FINAL_EVIDENCE_SHA256.json')

with open(out_res, 'w', encoding='utf-8') as f:
    json.dump(manifest, f, indent=2)
with open(out_root, 'w', encoding='utf-8') as f:
    json.dump(manifest, f, indent=2)

print(f"Successfully computed SHA-256 for {len(hashes)} artifacts.")
print(f"Saved manifest to {out_res} and {out_root}.")
