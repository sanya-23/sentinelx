# SENTINELX – Dataset Provenance, Changelog, and Leakage Audit
**Phase 5 External Independent Validation and Scientific Verification**
**Document Version:** 1.0.0 | **Date:** 2026-11-21 | **Classification:** Research Audit

---

## 1. Executive Summary

During Phase 3 development of SENTINELX, an initial dataset of 330 samples was compiled for threat payload classification. An independent Phase 4 audit revealed that this dataset contained synthetic rule expansions (e.g., prefixing shell commands with `sudo`, replacing target IP addresses, duplicating SQL injection tautologies). While providing class balance, these synthetic clones introduced severe cross-fold test leakage during standard cross-validation, artificially reporting an inflated F1 score of 95.24%.

In Phase 4 and Phase 5, the entire data pipeline was audited and overhauled to meet research publication standards:
1. **Deduplication and Leakage Elimination**: All synthetic clones were eliminated. A character 3-gram Jaccard similarity filter with a conservative threshold of $J > 0.88$ pruned all near-duplicate entries, leaving **103 genuinely distinct core training samples**.
2. **Novel Out-of-Distribution (OOD) Dataset**: An independent benchmark dataset of **121 novel held-out samples** was curated, encompassing modern enterprise cloud-native traffic, zero-day exploit variants, and multi-cloud telemetry never observed during model training or cross-validation.
3. **Attack Family Grouping**: Grouped Cross-Validation (`StratifiedGroupKFold`) was implemented across 10 distinct attack families to measure true generalization across unseen threat classes.

---

## 2. Dataset Transition Matrix: Phase 3 vs Phase 4 vs Phase 5

| Characteristic | Phase 3 Legacy Dataset | Phase 4 Core Dataset | Phase 5 OOD Dataset | Combined Manifest |
| :--- | :--- | :--- | :--- | :--- |
| **Total Sample Count** | 330 samples | 103 samples | 121 samples | 224 samples |
| **Malicious Samples** | 165 (50.0%) | 58 (56.31%) | 71 (58.68%) | 129 (57.59%) |
| **Benign Samples** | 165 (50.0%) | 45 (43.69%) | 50 (41.32%) | 95 (42.41%) |
| **Data Generation Method** | Template expansion & regex mutations | Deduplicated raw honeypot & RFC traffic | Novel zero-day & cloud-native telemetry | Audited dual-tier dataset |
| **Synthetic Clone Leakage** | **High** (near-identical payloads across folds) | **Zero** (strict character 3-gram pruning) | **Zero** (100% held-out test split) | **Zero** |
| **Attack Family Partition** | Mixed / Ungrouped | 10 Cohesive Family Groups | Novel Enterprise / 0-Day Families | Stratified & Grouped |
| **Validation Strategy** | Standard 5-Fold Stratified CV | Deduplicated 5-Fold Stratified CV | Held-Out Generalization Evaluation | StratifiedGroupKFold |
| **Reported F1 Metric** | 95.24% *(Overfitted/Leaked)* | 84.24% ± 8.66% *(Empirical CV)* | 76.27% *(Unseen Zero-Day OOD)* | 67.47% ± 29.34% *(Zero-Family Leakage CV)* |

---

## 3. Dataset Provenance and Source Attribution

### 3.1 Core Dataset (103 Samples)
- **Malicious Corpus (58 Samples)**:
  - *Cowrie SSH/Telnet Decoys*: Real brute-force credentials (`root:admin`, `admin:admin`, `support:support`), automated shell enumeration payloads (`uname -a`, `cat /etc/passwd`, `wget http://.../drop.sh | bash`), and reverse shell attempts (`nc -e /bin/sh`, `/dev/tcp/`).
  - *Dionaea HTTP/SMB Sensors*: Log4j JNDI lookup strings (`${jndi:ldap://...}`), MS17-010 EternalBlue SMB negotiation headers, unauthenticated Redis exploit probes (`CONFIG SET dir /var/spool/cron`).
  - *SecLists & OWASP Top 10*: SQL injection vectors (`' OR 1=1--`, `' UNION SELECT ...`), Cross-Site Scripting (XSS), Local File Inclusion (`../../../../etc/shadow`).
- **Benign Corpus (45 Samples)**:
  - *RFC Standards*: Standard RFC 7230/7231 HTTP/1.1 requests with standard browser headers (`Accept`, `User-Agent`, `Cache-Control`).
  - *OpenSSH Protocol*: Standard OpenSSH banner handshakes (`SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5`).
  - *API & Cloud Operations*: Legitimate JSON REST API payloads, AWS S3 SigV4 authenticated headers, and GitHub webhook event payloads.

### 3.2 Novel Out-of-Distribution (OOD) Dataset (121 Samples)
- **Malicious Out-of-Distribution Corpus (71 Samples)**:
  - *Spring4Shell (CVE-2022-22965)*: ClassLoader data binder exploitation strings (`class.module.classLoader...`).
  - *Text4Shell (CVE-2022-42889)*: Apache Commons Text interpolation exploits (`${script:javascript:...}`).
  - *Heuristic Bypass & Obfuscated Log4j*: Nested and lower/upper case evasion lookups (`${${lower:j}ndi:${lower:l}dap://...}`).
  - *Cloud-Native / Container Escape*: Unprotected Kubernetes Kubelet API exec commands (`/run/container...`), Docker socket access (`/var/run/docker.sock`), and AWS EC2 IMDSv1 token theft (`http://169.254.169.254/latest/meta-data/iam/security-credentials/`).
  - *Database & NoSQL Injections*: MongoDB `$where` clause injections, GraphQL deeply nested query exhaustion denial-of-service, JWT algorithm confusion (`"alg": "none"`).
- **Benign Out-of-Distribution Corpus (50 Samples)**:
  - *Enterprise Microservice Telemetry*: Envoy proxy dynamic headers (`x-envoy-upstream-service-time`), Datadog APM tracing headers (`x-datadog-trace-id`), OpenTelemetry W3C trace contexts (`traceparent: 00-...`).
  - *Cloud Infrastructure Probes*: AWS Application Load Balancer health checks (`ELB-HealthChecker/2.0`), Kubernetes liveness and readiness HTTP probes (`kube-probe/1.28`), Prometheus scraper telemetry (`Prometheus/2.45`).
  - *CDN & Edge Network Headers*: Cloudflare CF-RAY headers, Fastly surrogate keys, Akamai edge cache verification tokens.
  - *Fintech & SaaS Webhooks*: Stripe webhook signatures (`Stripe-Signature: t=...,v1=...`), Slack bot event payloads, Twilio voice callback notifications.

---

## 4. Attack Family Grouping and Stratification

To guarantee zero family-level data leakage, the core dataset is partitioned into **10 cohesive family groups**:

```
Family Group Distribution:
├── Benign_Cloud_Microservice     (15 samples) [Benign Label = 0]
├── Benign_Standard_Protocol      (20 samples) [Benign Label = 0]
├── Benign_Sysadmin_CLI           (10 samples) [Benign Label = 0]
├── Credential_Bruteforce_Spray   (12 samples) [Malicious Label = 1]
├── Generic_Adversarial_Probe     (8 samples)  [Malicious Label = 1]
├── Log4j_JNDI_Exploit            (7 samples)  [Malicious Label = 1]
├── PostExploit_Dropper_C2        (10 samples) [Malicious Label = 1]
├── Recon_PortScan_Enum           (7 samples)  [Malicious Label = 1]
├── Remote_Code_Execution_Shell   (8 samples)  [Malicious Label = 1]
└── Web_SQLi_Command_Injection    (6 samples)  [Malicious Label = 1]
```

Under `StratifiedGroupKFold`, all samples belonging to a specific family are retained exclusively within either the training split or the evaluation split for each fold, ensuring that the model cannot leverage token overlap from the same vulnerability pattern.

---

## 5. Cryptographic Checksums of Dataset Manifests

All dataset manifests are tracked in version control with immutable SHA-256 cryptographic hashes:

| Artifact Name | Relative Path | Size (Bytes) | SHA-256 Checksum |
| :--- | :--- | :--- | :--- |
| **Core Dataset Manifest** | `experiments/data/dataset_manifest_core.json` | 50,719 | `d227d5104d6923b12361cfc36f2f3f1e9411961168ce0db4148e658a4362b7ae` |
| **OOD Dataset Manifest** | `experiments/data/dataset_manifest_ood.json` | 67,305 | `2d2f4fd406cb36e147f7d1e0fc2dfecadca84f706d871d37e29cb01b44ec657b` |
| **Combined CSV Manifest** | `experiments/data/dataset_manifest_combined.csv` | 61,662 | `6e220571b7a2b07bbce690a48bfe430eb7d65b704c35b5501fb7c320d7790b41` |

These manifests are referenced and verified automatically by `backend/scripts/reproduce_phase5_experiments.py`.
