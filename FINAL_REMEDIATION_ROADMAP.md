# SENTINELX – FINAL REMEDIATION ROADMAP

**Purpose**: Provide an actionable, prioritized engineering roadmap to transition SENTINELX from an in-process simulation and enterprise SOC dashboard into a fully hardened, live-deployed cyber deception platform.

---

## 1. REMEDIATION PRIORITY MATRIX

| Priority | Item ID | Category | Remediation Task | Effort | Target Phase |
|---|---|---|---|---|---|
| **P1 (Urgent)** | `SEC-01` | Security | Replace wildcard CORS (`allow_origins=["*"]`) with explicit trusted origin white-listing. | Low (1h) | Phase 2.1 |
| **P1 (Urgent)** | `SEC-02` | Security | Implement JWT Bearer authentication on all API routes (`OAuth2PasswordBearer`). | Medium (4h) | Phase 2.1 |
| **P2 (High)** | `ML-01` | AI/ML | Integrate trained Scikit-learn Random Forest model (`.joblib` artifact) for real payload inference. | Medium (6h) | Phase 2.2 |
| **P2 (High)** | `ML-02` | AI/ML | Build empirical test evaluation pipeline calculating confusion matrices on CICIDS2017 test split. | Medium (4h) | Phase 2.2 |
| **P2 (High)** | `WS-01` | Real-Time | Wire `ws_manager.broadcast()` into event ingestion so simulation immediately pushes to WebSocket clients. | Low (2h) | Phase 2.2 |
| **P3 (Medium)** | `DEC-01` | Deception | Bridge adaptive deception engine to live host packet throttling (Linux iptables or Python proxy tarpit). | High (8h) | Phase 2.3 |
| **P3 (Medium)** | `HP-01` | Honeynet | Create Docker Compose manifest deploying live Cowrie and Dionaea containers in an isolated network bridge. | High (8h) | Phase 2.3 |
| **P3 (Medium)** | `HP-02` | Ingestion | Implement log-tailing worker (`cowrie.json`) that streams live honeypot captures into SQLite `events`. | Medium (6h) | Phase 2.3 |
| **P4 (Low)** | `DB-01` | Database | Introduce Alembic migration tracking for SQLite relational schema evolution. | Medium (4h) | Phase 2.4 |

---

## 2. DETAILED REMEDIATION SPECIFICATIONS

### Item SEC-01: CORS Hardening
- **Target File**: `backend/app/main.py`
- **Correction**:
  ```python
  origins = [
      "http://localhost:8000",
      "http://127.0.0.1:8000",
      "http://localhost:5173",
      "http://127.0.0.1:5173",
  ]
  app.add_middleware(
      CORSMiddleware,
      allow_origins=origins,
      allow_credentials=True,
      allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
      allow_headers=["*"],
  )
  ```

### Item SEC-02: Cryptographic Admin Authorization for Containment
- **Target File**: `backend/app/routers/incidents.py`
- **Correction**: Verify caller role via session claims or signed HMAC token rather than trusting a client-supplied boolean (`req.admin_approved`).

### Item ML-01: Real Machine Learning Pipeline Integration
- **Target File**: `backend/app/services/ai_detector.py`
- **Correction**:
  - Export a trained TF-IDF + Random Forest model pipeline trained on malicious shell/HTTP payloads (`models/rf_threat_detector.joblib`).
  - In `evaluate_payload()`, vectorize input tokens and execute `model.predict_proba([payload])` to compute dynamic, empirical anomaly and confidence scores.

### Item WS-01: Autonomous WebSocket Telemetry Broadcast
- **Target File**: `backend/app/services/simulator.py` & `backend/app/main.py`
- **Correction**: When events are generated in `simulator.py`, asynchronously invoke `await ws_manager.broadcast(event_dict)` so connected SOC dashboards update in real time without polling.

---

## 3. AUDIT SIGN-OFF & STATUS

- **Audit Completion**: All 8 domain tests completed independently with factual, code-backed evidence.
- **Source Code Status**: **UNTOUCHED during initial audit** as required.
- **Next Step**: Present findings to the user and request authorization to begin executing the prioritized remediation tasks.
