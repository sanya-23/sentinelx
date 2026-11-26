# SENTINELX – PHASE 7 REMEDIATION ROADMAP
## Prioritized Engineering, Security Hardening, and Research Roadmap

**Document Version:** 2.7.0-Roadmap  
**Status:** Approved for Autonomous Implementation  
**Target Milestone:** Research Submission & Production V3.0  

---

### 1. Priority Classification Matrix

```
+------------+------------------------------------------+-----------------------+
| Priority   | Focus Area                               | Timeframe / Effort    |
+------------+------------------------------------------+-----------------------+
| P0-Urgent  | Concurrency Safety & Benign Fallthrough  | Immediate (Sprint 1)  |
| P1-High    | ML Corpus Augmentation & SQLi Resolution | Short-term (Sprint 2) |
| P2-Medium  | Linux VM Testbed & Closed-Loop RL Feed   | Mid-term (Sprint 3)   |
| P3-Enhance | Kernel eBPF Tarpit & Live Honeynet Pilot | Long-term (Sprint 4)  |
+------------+------------------------------------------+-----------------------+
```

---

### 2. Prioritized Remediation Tasks

#### P0: Urgent Architectural Defect Fixes

##### Task P0.1: Partition In-Memory State in AdaptiveDeceptionEngine
- **Problem:** `AdaptiveDeceptionEngine` is a global singleton with instance variables `self.current_strategy` and `self.trigger_event`. Concurrent requests from multiple IPs overwrite each other's in-memory status in UI endpoints ([MULTI_ATTACKER_INDEPENDENT_AUDIT.md](file:///C:/Users/Debjit/Desktop/sanya%20project/MULTI_ATTACKER_INDEPENDENT_AUDIT.md)).
- **Action:** Refactor `AdaptiveDeceptionEngine` to maintain a thread-safe `threading.Lock` and a dictionary of active sessions:
  `self.active_sessions: Dict[str, DeceptionSessionState] = {}`.
- **Target File:** [backend/app/services/deception_engine.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/deception_engine.py).

##### Task P0.2: Explicit Benign Handling in Decision Logic
- **Problem:** In `deception_engine.evaluate_and_select_strategy()`, if a low-risk event is passed without matching specific exploit keywords, it falls through to the default branch `strategy = "tarpit_delay"`. While `honeypot_collector.py` only invokes the engine for critical severity, direct API calls or integrations can misclassify benign requests.
- **Action:** Add an explicit threshold check at the beginning of `evaluate_and_select_strategy()`:
  ```python
  if risk_score < 40 and not ml_confidence > 0.6:
      return self.adapt_strategy("transparent_pass", target_ip)
  ```
- **Target File:** [backend/app/services/deception_engine.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/deception_engine.py#L167-L170).

---

#### P1: High-Priority Research & ML Generalization Tasks

##### Task P1.1: Multi-Dialect SQL Injection Corpus Expansion
- **Problem:** In Grouped Cross-Validation Fold 5, the model achieved only 14.29% recall on held-out SQL injection samples because SQL tokens never appeared in other training families ([ML_PHASE7_GENERALIZATION_AUDIT.md](file:///C:/Users/Debjit/Desktop/sanya%20project/ML_PHASE7_GENERALIZATION_AUDIT.md)).
- **Action:**
  1. Ingest 250 curated SQL injection vectors from SecLists and Kaggle SQLi corpus into `dataset_manifest_core.json`.
  2. Retrain [rf_threat_detector.joblib](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/models/rf_threat_detector.joblib) with balanced SQLi representation.
  3. Re-run `evaluate_grouped_cv.py` to verify Fold 5 recall exceeds 85.0%.
- **Target Files:** `backend/scripts/train_threat_model.py`, `experiments/data/dataset_manifest_core.json`.

##### Task P1.2: Direct Closed-Loop Telemetry Readback
- **Problem:** Currently, `deception_history` records historical strategies, but the OODA loop does not query previous dwell outcomes to dynamically adjust strategy weights.
- **Action:** Implement a dynamic reinforcement module in `evaluate_and_select_strategy` that queries the historical yield of previous decoys for the target IP/ASN and selects the strategy with the highest past dwell time.
- **Target File:** [backend/app/services/deception_engine.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/deception_engine.py).

---

#### P2: Medium-Priority Infrastructure & Testing Tasks

##### Task P2.1: Dedicated Linux CI/CD Honeynet Testbed
- **Problem:** Current local Windows host cannot run Docker CLI, leaving the containerized stack tagged as `NOT TESTABLE ON CURRENT HOST`.
- **Action:**
  1. Provision an automated Ubuntu 24.04 GitHub Actions / GitLab CI runner with Docker and Docker Compose.
  2. Execute [deploy/verify_linux_honeynet_acceptance.sh](file:///C:/Users/Debjit/Desktop/sanya%20project/deploy/verify_linux_honeynet_acceptance.sh) in CI on every push.
  3. Capture real container logs and telemetry artifacts automatically.
- **Target File:** `.github/workflows/honeynet_ci.yml` (to be created).

##### Task P2.2: Automated JWT Key Rotation & JWKS
- **Problem:** `JWT_SECRET` is static. In multi-instance enterprise deployments, secret rotation requires restarting instances.
- **Action:** Implement asynchronous key rotation with key-id (`kid`) tracking and JWKS endpoints.
- **Target File:** [backend/app/services/auth.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/auth.py).

---

#### P3: Long-Term Advanced Enhancements

##### Task P3.1: Kernel-Space eBPF/XDP Software Tarpit
- **Concept:** Replace Python user-space socket throttling with an eBPF TC (Traffic Control) or XDP program that delays TCP ACKs directly inside the Linux kernel network stack.
- **Benefit:** Eliminates Python thread overhead, allowing a single sensor node to maintain 100,000+ concurrent tarpitted attacker sockets simultaneously with near-zero CPU utilization.

##### Task P3.2: Real-World Academic Field Pilot
- **Concept:** Deploy the containerized honeynet on an isolated academic cloud subnet (e.g., Cloudflare / AWS sandbox) for 30 consecutive days to gather wild Internet botnet telemetry and measure actual adversarial dwell time against human operators.
