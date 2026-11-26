# SENTINELX – EVIDENCE-DRIVEN ADAPTIVE DECEPTION LOOP (EADL)
## Runtime Execution Trace, Pipeline Coupling, and Grounded Audit

**Document Status:** Grounded Independent Research Verification  
**Evaluation Date:** 2026-11-21  
**Target Architecture:** SENTINELX v2.6.0  
**Artifact Directory:** [phase7/](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/phase7/)  

---

### 1. Executive Summary & Audit Purpose

The Evidence-Driven Adaptive Deception Loop (EADL) is the central architectural claim of SENTINELX. Previous iterations claimed an autonomous, closed-loop cyber deception engine capable of observing attacker actions, performing AI threat inference, dynamically altering deception personas, and shaping adversarial dwell time.

This independent audit traces the execution flow through actual Python source code from ingress telemetry to decoy deployment, evaluating whether each stage is **genuinely executed**, **partially decoupled**, or **simulated in user-space**.

---

### 2. End-to-End 8-Stage Execution Trace

```mermaid
flowchart TD
    A["1. Event Ingestion (Live Sockets / Sidecar)"] --> B["2. Protocol Normalization & UTF-8 Sanitization"]
    B --> C["3. AI/ML Inference (TF-IDF + Random Forest)"]
    C --> D["4. Attacker Behavioral Profiling (SQLite Session Store)"]
    D --> E["5. Policy & Strategy Selection (OODA Decision Engine)"]
    E --> F["6. Decoy Action Deployment (Software Tarpit / Decoy Routing)"]
    F --> G["7. Telemetry & History Commit (SQLite deception_history)"]
    G --> H["8. Dynamic Feedback Loop (Telemetry Readback)"]
```

#### Stage 1: Event Ingestion
- **Implementation:** [live_honeynet_service.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/live_honeynet_service.py#L41-L95), [honeypot_collector.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/honeypot_collector.py#L137-L257), [collector_sidecar.py](file:///C:/Users/Debjit/Desktop/sanya%20project/deploy/collector_sidecar.py).
- **Execution Mechanism:** Physical Python `socket` listeners on `127.0.0.1:2222` (SSH), `:8088` (HTTP), and `:2121` (FTP). Ingestion endpoints receive raw payload bytes or structured log JSON from honeypots.
- **Grounding Status:** `VERIFIED`.

#### Stage 2: Protocol Normalization & Sanitization
- **Implementation:** `sanitize_utf8()` in [honeypot_collector.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/honeypot_collector.py#L18-L23).
- **Execution Mechanism:** Replaces illegal UTF-16 surrogate pairs and corrupted byte sequences (`errors='replace'`). Extracts protocol metadata, MITRE technique tags (`T1046`, `T1110`, `T1190`, `T1059`), and sets provenance tiers.
- **Grounding Status:** `VERIFIED`.

#### Stage 3: Feature Extraction & Threat Inference
- **Implementation:** [ai_detector.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/ai_detector.py#L173-L234).
- **Execution Mechanism:** Real in-process inference utilizing a fitted Scikit-learn pipeline artifact ([rf_threat_detector.joblib](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/models/rf_threat_detector.joblib)). Combines character n-grams (3-6) and word n-grams (1-3) into a 100-tree Random Forest classifier. Physical execution time: ~10.5 ms to 26.3 ms.
- **Grounding Status:** `VERIFIED`.

#### Stage 4: Behavioral Profiling & State Updates
- **Implementation:** [honeypot_collector.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/honeypot_collector.py#L191-L220).
- **Execution Mechanism:** Stateful session and IP tracking in SQLite table `attacker_profiles`. Records `session_count`, incremental `risk_score` (+15 for malicious, +5 for probe), and updates threat levels (`MEDIUM`, `HIGH`, `CRITICAL`).
- **Grounding Status:** `VERIFIED`.

#### Stage 5: Policy & Decision Engine
- **Implementation:** `evaluate_and_select_strategy()` in [deception_engine.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/deception_engine.py#L136-L171).
- **Execution Mechanism:** Multi-parameter rule and threshold correlation taking target IP, MITRE technique, ML confidence, payload content, session count, and risk score. Maps attacker state to one of 5 strategies:
  1. `breadcrumb_decoy_drop` (Canary triggers)
  2. `interactive_sandbox_reroute` (Shell execution / droppers)
  3. `fake_vulnerability_injection` (Web exploits / SQLi / Log4j)
  4. `tarpit_delay` (Brute-force / high risk)
  5. `silent_packet_blackhole` (Severe flood)
- **Grounding Status:** `VERIFIED`.

#### Stage 6: Decoy & Action Deployment
- **Implementation:** [tarpit_service.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/tarpit_service.py#L1-L70), [live_honeynet_service.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/live_honeynet_service.py).
- **Execution Mechanism:**
  - *Software Tarpit:* Physical TCP socket delay injection (3,200ms per banner handshake). Operates purely in Python user-space without kernel firewall dependencies.
  - *Dynamic Decoy Rerouting:* Changes returned payload responses in memory and sets socket delays. Does NOT dynamically alter Linux kernel `iptables` or Docker network bridges during live operation.
- **Grounding Status:** `PARTIALLY VERIFIED` (Software tarpit delay is physical; kernel/container network reconfiguration is simulated via application-level response manipulation).

#### Stage 7: Telemetry & History Commit
- **Implementation:** [deception_engine.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/deception_engine.py#L114-L127).
- **Execution Mechanism:** Writes each strategy transition into SQLite table `deception_history` with record ID (`AD-XXXXXXXX`), timestamp, trigger explanation, selected decoy, and estimated outcome.
- **Grounding Status:** `VERIFIED`.

#### Stage 8: Dynamic Feedback Loop
- **Implementation:** [honeypot_collector.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/honeypot_collector.py#L246-L250) vs [deception_engine.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/deception_engine.py).
- **Execution Mechanism:** In current backend code, when `severity == "critical"` in `ingest_single_event`, it calls `deception_engine.adapt_strategy(strat, source_ip)`. However, `deception_history` records are **not automatically read back** by subsequent iterations of `evaluate_and_select_strategy` to compute closed-loop reinforcement. State persistence is maintained exclusively through the `attacker_profiles` table (`session_count` and `risk_score`).
- **Grounding Status:** `PARTIALLY VERIFIED` (State feedback is mediated through `attacker_profiles`, not direct reinforcement learning or feedback from `deception_history`).

---

### 3. Detailed Architectural Findings

| Stage | Mechanism | Executable vs Abstracted | Grounding Tag |
|---|---|---|---|
| Ingress | Physical Python TCP Sockets | Physical sockets listening on ports 2222, 8088, 2121 | `VERIFIED` |
| Ingestion Filter | `sanitize_utf8` & tier validation | Pure Python sanitization; demotes unverified `LIVE_SENSOR` claims | `VERIFIED` |
| Threat Inference | Scikit-learn RF Pipeline (.joblib) | Real model inference running in ~10.5 ms | `VERIFIED` |
| Attacker State | SQLite `attacker_profiles` table | Atomic SQL commits with WAL journal mode | `VERIFIED` |
| Strategy Engine | OODA Decision Logic | Real deterministic logic evaluating ML & telemetry | `VERIFIED` |
| Action Deployment | TCP Socket Delays & Response Gen | Software delay is real; kernel routing is application-level | `PARTIALLY VERIFIED` |
| History Logging | SQLite `deception_history` | Persistent database audit trail | `VERIFIED` |
| Adaptive Loop | State mediated by `attacker_profiles` | State accumulation is real; RL feedback is decoupled | `PARTIALLY VERIFIED` |

---

### 4. Code Trace Reference Links
- Ingress Sockets: [live_honeynet_service.py#L41-L95](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/live_honeynet_service.py#L41-L95)
- Telemetry Ingestion: [honeypot_collector.py#L137-L257](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/honeypot_collector.py#L137-L257)
- Threat Inference: [ai_detector.py#L173-L234](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/ai_detector.py#L173-L234)
- Decision Logic: [deception_engine.py#L136-L171](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/deception_engine.py#L136-L171)
- Software Tarpit: [tarpit_service.py#L18-L49](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/tarpit_service.py#L18-L49)
