# SENTINELX – Evidence-Driven Adaptive Deception Loop (EADL) Source-Code Audit
**Phase 6 Independent Research Verification and Ground-Truth Architecture Audit**
**Document Version:** 1.0.0 | **Date:** 2026-11-21 | **Classification:** Source-Code Execution Audit

---

## 1. Executive Summary

This audit performs an independent, ground-truth inspection of the actual executable code implementing the **Evidence-Driven Adaptive Deception Loop (EADL)** in SENTINELX v2.6.0.

The audit examined eight core files:
- `backend/app/routers/adaptive_deception.py`
- `backend/app/services/deception_engine.py`
- `backend/app/services/ai_detector.py`
- `backend/app/services/honeypot_collector.py`
- `backend/app/services/canary_service.py`
- `backend/app/services/live_honeynet_service.py`
- `backend/scripts/run_eadl_comparative_experiment.py`
- `backend/scripts/evaluate_grouped_cv.py`

### Key Audit Finding
SENTINELX possesses genuine, operational software components for:
1. Real-time machine learning threat inference (`ai_detector.py` executing a fitted Scikit-learn Random Forest model).
2. Telemetry ingestion, parsing, sanitization, and database persistence (`honeypot_collector.py`).
3. Attacker state tracking and risk profiling (`attacker_profiles` table).
4. Canary tripwire risk scoring and attribution (`canary_service.py`).
5. Live multi-protocol socket listening (`live_honeynet_service.py`).

**However, a critical distinction between actual executable behavior and experimental abstraction was uncovered:**
- In the production backend, `deception_engine.adapt_strategy()` updates in-memory state and writes audit events to SQLite (`deception_history`), but does not dynamically reconfigure the host kernel network routing or live container iptables rules in real time.
- In the Phase 5 experimental evaluation (`run_eadl_comparative_experiment.py`), adversary dwell time was **modeled using random uniform sampling distributions** (`self.rng.uniform()`) rather than physically measured over live TCP sockets.
- The reported "0.0 ms" benign traffic latency penalty in Phase 5 was a **hardcoded mathematical abstraction** (`latency_penalty_ms = 0.0`) rather than an empirical sub-microsecond physical packet measurement.

---

## 2. Detailed Technical Answers to the 8 Execution Questions

### Question 1: What evidence is collected?
**Actual Implementation:**
In `backend/app/services/honeypot_collector.py` (methods `parse_cowrie_event`, `parse_dionaea_event`, `parse_opencanary_event`, and `ingest_single_event`):
1. **Transport Layer:** Source IPv4 address (`source_ip`), source port, destination port, transport protocol (`protocol = 'TCP'`).
2. **Session Context:** Unique session identifier (`session_id`), targeted decoy identifier (`targeted_honeypot`), service type (`service = 'SSH' | 'HTTP' | 'FTP' | 'SMB'`).
3. **Payload Data:** Raw payload stream (`raw_payload`, sanitized via `sanitize_utf8()`, truncated to 2048 chars for HTTP), extracted interactive bash commands (`command`), and authentication pairs (`username`, `password`).
4. **CTI Metadata:** MITRE ATT&CK technique IDs (e.g., `T1110.001` for brute force, `T1059.004` for shell commands, `T1190` for web exploits, `T1078` for credential access).
5. **Provenance Tag:** Verified `collection_tier` (`LIVE_SENSOR`, `LIVE_HONEYPOT`, `REPLAYED_LOG`, `SIMULATED_EVENT`).
6. **Canary Tripwires:** In `canary_service.py`, user-agent string, HTTP request headers, client IP, and specific token IDs (`aws_key`, `db_credential`, `web_beacon`).

### Question 2: How is the attacker profiled?
**Actual Implementation:**
Attacker state is maintained in the SQLite `attacker_profiles` table.
- When an event arrives in `honeypot_collector.py` (lines 191–220):
  - A SQL query selects `attacker_profiles WHERE ip = ?`.
  - If found: `session_count` increments by 1; `risk_score` increases by **+15 points** if the payload is classified as malicious by the ML model, or **+5 points** if non-malicious (capped at 100); `threat_level` is dynamically recalculated (`CRITICAL` if $\ge 85$, `HIGH` if $\ge 65$, `MEDIUM` otherwise).
  - If new: A new record is inserted with `init_risk = 80` (if malicious) or `40` (if benign).
- In `canary_service.py` (lines 240–258):
  - If a canary token is tripped, the client IP profile is retrieved and its risk score is updated to `max(existing_risk, canary_calculated_risk)` (ranging from 45 for search bots to 95 for AWS credentials).

### Question 3: How is ML inference used?
**Actual Implementation:**
In `backend/app/services/ai_detector.py` and `honeypot_collector.py` (lines 142–155):
1. The raw payload is passed to `ai_detector.predict_threat(payload)`.
2. The payload is transformed into character 3–5 gram and word 1–3 gram TF-IDF vectors using the fitted pipeline loaded from `backend/app/models/rf_threat_detector.joblib`.
3. The 100-tree `RandomForestClassifier` outputs posterior class probabilities $P(y=1|x)$.
4. If $P(y=1|x) > 0.5$, `is_threat` is set to `True`.
5. If `is_threat` is `True` and confidence $> 0.85$, event severity is assigned `"critical"`; if confidence $\le 0.85$, severity is `"high"`. If not a threat, severity is assigned `"low"` or `"medium"`.
6. Client-supplied severity values are explicitly overridden by this ML evaluation, neutralizing severity tampering.

### Question 4: How is the deception strategy selected?
**Actual Implementation:**
There are two execution paths in the codebase:
1. **Autonomous Trigger via Ingestion:** In `honeypot_collector.py` (lines 246–250):
   ```python
   if severity == "critical":
       strat = "tarpit_delay" if service == "SSH" else "fake_vulnerability_injection"
       deception_engine.adapt_strategy(strat, source_ip)
   ```
2. **Multi-Factor Decision Method:** In `deception_engine.py` (method `evaluate_and_select_strategy`, lines 136–171):
   - Priority 1: If `canary_tripped` or `"canary"` in payload $\rightarrow$ `breadcrumb_decoy_drop`.
   - Priority 2: If MITRE technique in `['T1059.004', 'T1105']` or payload contains `wget`/`curl`/`uname` $\rightarrow$ `interactive_sandbox_reroute`.
   - Priority 3: If MITRE technique == `'T1190'` or payload contains SQLi/Log4j patterns $\rightarrow$ `fake_vulnerability_injection`.
   - Priority 4: If brute force (`T1110`), `session_count > 3`, or `risk_score >= 80` $\rightarrow$ `tarpit_delay`.
   - Priority 5: If `risk_score >= 95` and `session_count > 10` $\rightarrow$ `silent_packet_blackhole`.

### Question 5: What actual system configuration changes?
**Actual Implementation vs Abstraction:**
- **What ACTUALLY changes:**
  1. `deception_engine.current_strategy` and `previous_strategy` in-memory strings are updated.
  2. A new record is committed to SQLite `deception_history` table (`record_id, timestamp, previous_strategy, new_strategy, trigger, reason, decoy, outcome`).
  3. The API endpoint `GET /api/adaptive-deception` returns the newly active strategy to the frontend SOC UI.
- **What does NOT change automatically:**
  The backend does NOT automatically invoke Linux `iptables`, Docker container network routing, or modify physical host firewall rules upon calling `adapt_strategy()`. The software tarpit service (`SoftwareTarpitService`) has its own configurable delay (`delay_ms`), but in the core backend it operates as a decoupled service.

### Question 6: How is the selected strategy applied?
**Actual Implementation:**
- For manual analyst override: Analysts POST to `/api/adaptive-deception/adapt` with a JWT admin/analyst token.
- In `LiveHoneynetService`: Responds to connections with fixed emulated banners (`time.sleep(0.1)` and static 404 / 530 replies).
- In production Linux container deployments: The container architecture (`docker-compose.honeynet.yml`) routes traffic via Docker networks to Cowrie or Dionaea.

### Question 7: How is the outcome measured?
**Actual Implementation:**
- In `deception_engine.py`: A static template string is assigned to `self.outcome` based on a predefined dictionary mapping (e.g., `"Dwell time expanded from 4.2s to 48.5s; 94 additional passwords harvested"`).
- In the Phase 5 experiment script (`run_eadl_comparative_experiment.py`): Outcome was calculated using bounded pseudo-random distributions (`step_dwell = self.rng.uniform(6.5, 12.0)` for full EADL).
- *Scientific Assessment:* Prior reports relied on simulated outcome calculations. In Phase 6, we must physically measure real execution timing with microsecond clocks.

### Question 8: How is feedback used in the next decision?
**Actual Implementation:**
- The feedback mechanism operates via the persistent database:
  - Each interaction updates `attacker_profiles.session_count` and `attacker_profiles.risk_score`.
  - Subsequent invocations of `evaluate_and_select_strategy()` pass the updated `session_count` and `risk_score`.
  - Once `session_count > 3` or `risk_score >= 80`, the strategy escalates from passive capture to active tarpit or sandbox rerouting.
- *Scientific Limitation:* The loop is a deterministic finite-state machine (FSM) parameterized by heuristic thresholds, rather than an online Reinforcement Learning (RL) agent optimizing a continuous reward function.

---

## 3. Discrepancy Analysis: Executable Code vs Experimental Simulation

| Pipeline Component | Codebase Reality (`backend/app/`) | Experimental Script (`run_eadl_comparative_experiment.py`) | Scientific Classification |
| :--- | :--- | :--- | :--- |
| **ML Inference** | Real Scikit-learn RF Pipeline (`predict_threat`) | Real Scikit-learn RF Pipeline (`predict_threat`) | **`VERIFIED` (Executable)** |
| **State Profiling** | Relational SQLite `attacker_profiles` table | In-memory dictionary `self.actor_states` | **`VERIFIED` (Equivalent Logic)** |
| **Strategy Selection** | Rule-based OODA state machine | Rule-based OODA state machine | **`VERIFIED` (Executable)** |
| **Attacker Dwell Time**| Depends on adversary socket connection behavior | **Modeled via `self.rng.uniform()` random bounds** | **`SIMULATED` (Modeled Proxy)** |
| **Benign Latency Impact**| Actual socket parsing latency (~0.05 - 0.5 ms) | **Hardcoded as `0.0 ms`** | **`SIMULATED` (Abstracted)** |
| **Fixed Tarpit Benign Penalty**| Drops/delays only connections hitting tarpit port | **Assumes 100% of all traffic hits tarpit (30.0s)**| **`SIMULATED` (Worst-Case Bound)** |

---

## 4. Recommendations for Phase 6 Experiments

1. **Replace Synthetic Sampling with Physical Timing:** Measure actual wall-clock execution time (`time.perf_counter_ns()`) for payload processing, ML inference, and strategy decision.
2. **Empirical Benign Latency Profiling:** Send real HTTP/SSH requests through the server and measure p50, p95, and p99 latency distributions with microsecond precision.
3. **Rigorous Separation of Tarpit Delay vs Persona Selection:** Isolate the exact number of seconds attributable to raw socket throttling versus interactive command engagement.
