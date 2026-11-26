# SENTINELX — Autonomous AI-Driven Adaptive Cyber Deception & Threat Intelligence Platform

**Current Certified Version:** `v3.0.0-SENTINELX-FINAL`  
**Git Tag:** `phase11-final` | **Status:** `COMPLETE WITH DISCLOSED LIMITATIONS`  
**License:** Research & Commercial Internal Use

---

## 1. Executive Summary

**SENTINELX** is a research-grade cyber deception and active defense platform designed for enterprise Security Operations Centers (SOCs). Combining real-time telemetry ingestion, genuine machine learning threat classification, and an Evidence-Driven Adaptive Deception Loop (EADL), SENTINELX autonomously manipulates attacker perception, prolongs adversary dwell time, and collects forensic threat intelligence while preventing disruption to legitimate enterprise workflows.

In Phase 11, the entire platform underwent an exhaustive, adversarial independent technical and scientific audit, achieving **100% passing automated tests (83/83 tests)**, bit-for-bit cryptographic reproducibility across all 27 empirical artifacts, and complete peer-review publication readiness.

---

## 2. Platform Architecture

```
+---------------------------------------------------------------------------------+
|                        SENTINELX SOC PLATFORM ARCHITECTURE                     |
+---------------------------------------------------------------------------------+
|                                                                                 |
|   +-------------------------------------------------------------------------+   |
|   |                       REACT + TYPESCRIPT SOC UI                         |   |
|   |  - Executive Overview     - Live Attack Stream     - Threat Intelligence|   |
|   |  - Honeypot Fleet         - Attacker Profiling     - AI Detection Centre|   |
|   |  - Adaptive Deception     - Attack Journey         - Incident Response  |   |
|   |  - Cyber Range Lab        - Skill Builder (17)     - System Health      |   |
|   +-------------------------------------------------------------------------+   |
|                                        | HTTP REST / Authenticated WebSocket    |
|   +-------------------------------------------------------------------------+   |
|   |                       FASTAPI APPLICATION CORE                          |   |
|   |  - RESTful API Routers (18 Modules)                                     |   |
|   |  - Authenticated WebSocket Manager (/ws/events?token=<jwt>)             |   |
|   |  - Sliding-Window Rate Limiter & Trusted Reverse Proxy IP Extraction    |   |
|   |  - Dynamic Canary Risk Scoring (45-95) & Cryptographic Token Revocation |   |
|   |  - Telemetry Ingestion with Provenance Defense & ML Severity Override   |   |
|   +-------------------------------------------------------------------------+   |
|            |                                |                       |           |
|   +-----------------+             +------------------+     +----------------+   |
|   | DECEPTION LOOP  |             |  AI ML DETECTOR  |     | SKILL REGISTRY |   |
|   | - 6-Stage EADL  |             | - Random Forest  |     | - .agent/skills|   |
|   | - Dynamic Delay |             | - Nested CV Eval |     | - Dependencies |   |
|   | - Live Sockets  |             | - Shannon Entropy|     | - 17 Builtin   |   |
|   +-----------------+             +------------------+     +----------------+   |
|            |                                |                       |           |
|            \--------------------------------+-----------------------/           |
|                                             |                                   |
|   +-------------------------------------------------------------------------+   |
|   |             SQLITE DATABASE (sentinelx.db - WAL Mode Active)            |   |
|   |  - events (with collection_tier)       - honeypots                      |   |
|   |  - attacker_profiles                   - deception_history              |   |
|   |  - users & revoked_tokens (PBKDF2/JWT) - canary_tokens & incidents      |   |
|   +-------------------------------------------------------------------------+   |
+---------------------------------------------------------------------------------+
```

---

## 3. Core Capabilities & Research Validations

1. **Empirical Machine Learning Detection (+24.19% F1 Lift):**
   - Benchmarked 8 candidate ML architectures under 5-fold `StratifiedGroupKFold` grouped by attack payload families.
   - The Random Forest classifier achieves **69.87% F1 score** and **73.21% Recall**, delivering a **+24.19% F1 lift** over deterministic substring heuristics (45.68% F1) and substantially outperforming unsupervised anomaly baselines (One-Class SVM: 22.43% F1).
   - Extra Trees achieved top probability calibration (Brier score: 0.2295).

2. **Leakage-Free Nested Cross-Validation & OOD Generalization:**
   - Evaluated under outer 5-fold / inner 3-fold nested CV isolating decision threshold selection ($\tau^*$).
   - On an independent 121-sample Out-of-Distribution benchmark, setting $\tau = 0.25$ catches **92.31% (12/13)** of zero-shot SQL injections. A balanced threshold $\tau = 0.45$ yields **81.79% Macro F1** with only 3 false positives out of 50 benign requests.

3. **Evidence-Driven Adaptive Deception Loop (EADL):**
   - Multi-stage closed loop executing Observe -> Orient -> Decide -> Act with causal rejection logging.
   - Full ML-EADL achieves **100.0% Detection Rate**, **0.0% Benign Disruption Rate**, and **44.8s simulated dwell time** (3.15x over Rule-Based Deception).
   - 20 concurrent threads and 10 shared NAT clients confirmed 100% session isolation with 0 collisions.

4. **Real-Time Latency SLA Compliance (< 10 ms Budget):**
   - Hardware microbenchmarks verify monotonic in-line processing executes in **2.30 ms** (Ingestion: 0.001 ms, ML Inference: 1.85 ms, EADL Decision: 0.45 ms), consuming only 23.0% of the 10.0 ms real-time proxy budget.

5. **Honest Host Grounding:**
   - User-space socket listeners on ports 2222, 8088, 2121 designated as `UserSpaceSocketSensorMesh`.
   - Host environment lacks Docker Engine daemon; containerized honeypots (Cowrie, Dionaea) are honestly designated as `NOT TESTABLE ON CURRENT HOST`.

6. **DevSecOps & Platform Security:**
   - PBKDF2 password hashing (100,000 iterations, 16-byte salt), JWT HMAC-SHA256 signing, JTI revocation list, RBAC role gating, 100% SQL query parameterization (0 raw string queries), and CORS origin protection.
   - **83/83 automated backend unit and security tests passing (100%)**.

---

## 4. Phase 11 Deliverables & Reports

All master audit reports and evidence files are available in the workspace root and archived in `experiments/results/phase11/`:

| Deliverable | File Link | Description |
|---|---|---|
| Master Final Report | [PHASE11_MASTER_FINAL_REPORT.md](file:///C:/Users/Debjit/Desktop/sanya%20project/PHASE11_MASTER_FINAL_REPORT.md) | Grand synthesis of all 11 development phases and final certification |
| Repository Integrity Audit | [PHASE11_REPOSITORY_INTEGRITY_AUDIT.md](file:///C:/Users/Debjit/Desktop/sanya%20project/PHASE11_REPOSITORY_INTEGRITY_AUDIT.md) | Git tree, commit checkpoint, and SHA-256 evidence verification |
| ML Reproduction Audit | [PHASE11_ML_REPRODUCTION_AUDIT.md](file:///C:/Users/Debjit/Desktop/sanya%20project/PHASE11_ML_REPRODUCTION_AUDIT.md) | Multi-model benchmarking, nested CV, and OOD threshold sweep |
| EADL Runtime Audit | [PHASE11_EADL_RUNTIME_AUDIT.md](file:///C:/Users/Debjit/Desktop/sanya%20project/PHASE11_EADL_RUNTIME_AUDIT.md) | Closed-loop decision tracing, causal logging, and concurrency audit |
| Honeypot Deployment Audit | [PHASE11_HONEYPOT_DEPLOYMENT_AUDIT.md](file:///C:/Users/Debjit/Desktop/sanya%20project/PHASE11_HONEYPOT_DEPLOYMENT_AUDIT.md) | Socket mesh verification, Docker environment audit, and CIS controls |
| Security & Concurrency Audit | [PHASE11_SECURITY_AUDIT.md](file:///C:/Users/Debjit/Desktop/sanya%20project/PHASE11_SECURITY_AUDIT.md) | PBKDF2, JWT, RBAC, SQLi parameterization, CORS, and 83/83 tests |
| End-to-End Validation | [PHASE11_END_TO_END_VALIDATION.md](file:///C:/Users/Debjit/Desktop/sanya%20project/PHASE11_END_TO_END_VALIDATION.md) | 14-stage local lifecycle demonstration run and verification |
| Demonstration Runbook | [PHASE11_DEMO_RUNBOOK.md](file:///C:/Users/Debjit/Desktop/sanya%20project/PHASE11_DEMO_RUNBOOK.md) | Step-by-step instructions for live reproduction in under 5 minutes |
| Master Results Ledger | [PHASE11_MASTER_RESULTS_LEDGER.csv](file:///C:/Users/Debjit/Desktop/sanya%20project/PHASE11_MASTER_RESULTS_LEDGER.csv) | Full empirical metrics ledger across Phases 4 through 11 |
| Scientific Claims Audit | [PHASE11_SCIENTIFIC_CLAIMS_AUDIT.md](file:///C:/Users/Debjit/Desktop/sanya%20project/PHASE11_SCIENTIFIC_CLAIMS_AUDIT.md) | Scientific claim reconciliation, metrics defense, and honesty bounds |
| Reproducibility Report | [PHASE11_REPRODUCIBILITY_REPORT.md](file:///C:/Users/Debjit/Desktop/sanya%20project/PHASE11_REPRODUCIBILITY_REPORT.md) | Independent reproduction instructions, seeds, and execution scripts |
| Publication Readiness | [PHASE11_PUBLICATION_READINESS.md](file:///C:/Users/Debjit/Desktop/sanya%20project/PHASE11_PUBLICATION_READINESS.md) | Academic venue targeting (IEEE S&P, ACM CCS), ethics, and review defense |
| Remediation Roadmap | [PHASE11_REMEDIATION_ROADMAP.md](file:///C:/Users/Debjit/Desktop/sanya%20project/PHASE11_REMEDIATION_ROADMAP.md) | Strategic backlog for future v3.1 (cloud honeynet) and v4.0 (RL EADL) |
| Cryptographic Manifest | [PHASE11_FINAL_EVIDENCE_SHA256.json](file:///C:/Users/Debjit/Desktop/sanya%20project/PHASE11_FINAL_EVIDENCE_SHA256.json) | Bit-for-bit SHA-256 hashes of all 27 Phase 11 evidence artifacts |
| Master Test Results | [PHASE11_TEST_RESULTS.json](file:///C:/Users/Debjit/Desktop/sanya%20project/PHASE11_TEST_RESULTS.json) | Automated test execution metrics and security regression records |
| Academic Research Paper | [PHASE11_SENTINELX_RESEARCH_PAPER.md](file:///C:/Users/Debjit/Desktop/sanya%20project/research/PHASE11_SENTINELX_RESEARCH_PAPER.md) | Complete 19-section academic paper formatted for IEEE/ACM submission |

---

## 5. Quick Start & Demonstration

### Prerequisites
- Python 3.10+ (tested on Python 3.13)
- Node.js 18+ and npm
- (Optional) Linux / Docker for containerized sensor stack

### 1. Run Automated Test Suite (83/83 Tests)
```bash
python -m unittest discover -s "backend/tests" -p "test_*.py"
```

### 2. Run End-to-End Local Lifecycle Demonstration (14 Stages)
```bash
python backend/scripts/run_phase11_local_demo.py
```

### 3. Start Backend API Server
```bash
cd backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 4. Start Frontend SOC Dashboard
```bash
cd frontend
npm install
npm run dev
```
Navigate to `http://localhost:5173` to access the SentinelX SOC console.
