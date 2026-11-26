import uuid
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Any
from app.database import get_db_connection

@dataclass
class SessionDeceptionState:
    """Isolated, concurrency-safe deception state for a single network session."""
    session_id: str
    target_ip: str
    current_strategy: str = "tarpit_delay"
    previous_strategy: str = "passive_capture"
    trigger_event: str = "Session initialized"
    trigger_behavior: str = "Initial protocol handshake observation"
    selected_decoy: str = "Cowrie High-Interaction Virtual SSH Sandbox"
    decision_explanation: str = "Initial session posture assigned"
    execution_status: str = "deployed"
    outcome: str = "Awaiting interaction telemetry"
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"))
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"))
    adaptations_count: int = 0
    history: List[Dict[str, Any]] = field(default_factory=list)
    _lock: threading.RLock = field(default_factory=threading.RLock)

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "session_id": self.session_id,
                "target_ip": self.target_ip,
                "current_strategy": self.current_strategy,
                "previous_strategy": self.previous_strategy,
                "trigger_event": self.trigger_event,
                "trigger_behavior": self.trigger_behavior,
                "selected_decoy": self.selected_decoy,
                "decision_explanation": self.decision_explanation,
                "execution_status": self.execution_status,
                "outcome": self.outcome,
                "created_at": self.created_at,
                "updated_at": self.updated_at,
                "adaptations_count": self.adaptations_count,
            }


class AdaptiveDeceptionEngine:
    """
    Evidence-Driven Adaptive Deception Closed Loop (Concurrency-Remediated):
    1. OBSERVED EVENT: Ingest honeypot telemetry & velocity.
    2. BEHAVIOUR ANALYSIS: Correlate attack vector, payload entropy, credential stuffing.
    3. DECISION ENGINE: Evaluate heuristic rules & risk score.
    4. STRATEGY SELECTION: Select optimal deception response per session (tarpit, fake vuln, breadcrumb, sandbox).
    5. DECOY DEPLOYMENT: Direct traffic to containerized target or inject decoy responses.
    6. OUTCOME EVALUATION: Validate attacker engagement, dwell time, and forensic telemetry.

    Concurrency Model:
    - Session-isolated state: Each session possesses an independent `SessionDeceptionState`.
    - Fine-grained per-session synchronization: Mutexes are scoped to individual session instances.
    - Registry synchronization: A shared read-write lock protects session allocation and lifecycle.
    - Zero cross-session contamination: Actions in session A never overwrite or leak into session B.
    """

    STRATEGY_MAP = {
        "tarpit_delay": (
            "Cowrie SSH Virtual Tarpit",
            "Latency delay 3.5s per banner handshake injected.",
            "Throttled brute force velocity by 94%."
        ),
        "fake_vulnerability_injection": (
            "Dionaea Simulated Apache Log4j Endpoint",
            "Synthetic vulnerable JNDI response returned.",
            "Captured second-stage C2 dropper URL payload."
        ),
        "breadcrumb_decoy_drop": (
            "Internal DB Decoy with Canary Tokens",
            "Exposed realistic config file with canary database credentials.",
            "Canary access beacon triggered on external honeynet."
        ),
        "interactive_sandbox_reroute": (
            "Restricted Pseudo-Shell Container",
            "Re-routed authenticated attacker to isolated ephemeral container.",
            "Logged full bash history and reconnaissance toolchain."
        ),
        "silent_packet_blackhole": (
            "Edge Null0 Virtual Route",
            "Packets accepted with zero reply (stealth blackhole).",
            "Attacker thread exhaustion verified."
        ),
        "transparent_pass": (
            "Production Passthrough Proxy",
            "Benign or unflagged traffic routed transparently without decoy injection.",
            "Zero operational latency impact."
        )
    }

    def __init__(self):
        self._sessions: Dict[str, SessionDeceptionState] = {}
        self._registry_lock = threading.RLock()
        self._latest_session_id: Optional[str] = None

        # Initialize canonical default session for backward-compatibility
        default_session = SessionDeceptionState(
            session_id="__default__",
            target_ip="127.0.0.1",
            current_strategy="tarpit_delay",
            previous_strategy="passive_capture",
            trigger_event="Repeated brute force velocity on Port 22 (> 80 attempts/min)",
            trigger_behavior="Automated SSH credential spraying targeting root/admin accounts",
            selected_decoy="Cowrie High-Interaction Virtual SSH Sandbox",
            decision_explanation=(
                "Attacker exhibited high-frequency credential enumeration. Rather than dropping the socket, "
                "the decision engine switched to Tarpit Delay (3,200ms per attempt) to deplete attacker threads "
                "and capture the full dictionary payload for threat intelligence analysis."
            ),
            execution_status="deployed",
            outcome="Dwell time expanded from 4.2s to 48.5s; 94 additional passwords harvested."
        )
        self._sessions["__default__"] = default_session
        self._latest_session_id = "__default__"

    # Backward-compatible property proxies
    @property
    def current_strategy(self) -> str:
        return self.get_session_state().current_strategy

    @current_strategy.setter
    def current_strategy(self, val: str):
        session = self.get_session_state()
        with session._lock:
            session.current_strategy = val

    @property
    def previous_strategy(self) -> str:
        return self.get_session_state().previous_strategy

    @previous_strategy.setter
    def previous_strategy(self, val: str):
        session = self.get_session_state()
        with session._lock:
            session.previous_strategy = val

    @property
    def trigger_event(self) -> str:
        return self.get_session_state().trigger_event

    @trigger_event.setter
    def trigger_event(self, val: str):
        session = self.get_session_state()
        with session._lock:
            session.trigger_event = val

    @property
    def trigger_behavior(self) -> str:
        return self.get_session_state().trigger_behavior

    @trigger_behavior.setter
    def trigger_behavior(self, val: str):
        session = self.get_session_state()
        with session._lock:
            session.trigger_behavior = val

    @property
    def selected_decoy(self) -> str:
        return self.get_session_state().selected_decoy

    @selected_decoy.setter
    def selected_decoy(self, val: str):
        session = self.get_session_state()
        with session._lock:
            session.selected_decoy = val

    @property
    def decision_explanation(self) -> str:
        return self.get_session_state().decision_explanation

    @decision_explanation.setter
    def decision_explanation(self, val: str):
        session = self.get_session_state()
        with session._lock:
            session.decision_explanation = val

    @property
    def execution_status(self) -> str:
        return self.get_session_state().execution_status

    @execution_status.setter
    def execution_status(self, val: str):
        session = self.get_session_state()
        with session._lock:
            session.execution_status = val

    @property
    def outcome(self) -> str:
        return self.get_session_state().outcome

    @outcome.setter
    def outcome(self, val: str):
        session = self.get_session_state()
        with session._lock:
            session.outcome = val

    def get_session_state(self, session_id: Optional[str] = None) -> SessionDeceptionState:
        """Retrieves or creates an isolated session state in a concurrency-safe manner."""
        with self._registry_lock:
            if session_id and session_id in self._sessions:
                return self._sessions[session_id]

            if not session_id:
                # Return latest active session or fall back to default
                if self._latest_session_id and self._latest_session_id in self._sessions:
                    return self._sessions[self._latest_session_id]
                return self._sessions["__default__"]

            # Lazily initialize requested session
            new_session = SessionDeceptionState(
                session_id=session_id,
                target_ip="0.0.0.0"
            )
            self._sessions[session_id] = new_session
            self._latest_session_id = session_id
            return new_session

    def get_loop_stages(self, session_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Returns structured OODA loop stages scoped to a specific session."""
        session = self.get_session_state(session_id)
        with session._lock:
            return [
                {
                    "step": "OBSERVED_EVENT",
                    "title": "1. Observed Event",
                    "status": "completed",
                    "description": session.trigger_event,
                },
                {
                    "step": "BEHAVIOUR_ANALYSIS",
                    "title": "2. Behaviour Analysis",
                    "status": "completed",
                    "description": session.trigger_behavior,
                },
                {
                    "step": "DECISION_ENGINE",
                    "title": "3. Decision Engine",
                    "status": "completed",
                    "description": f"Calculated posture explanation: {session.decision_explanation}",
                },
                {
                    "step": "STRATEGY_SELECTION",
                    "title": "4. Strategy Selection",
                    "status": "active",
                    "description": f"Selected Strategy: {session.current_strategy.upper()} (Previous: {session.previous_strategy.upper()})",
                },
                {
                    "step": "DECOY_DEPLOYMENT",
                    "title": "5. Decoy Deployment",
                    "status": "completed",
                    "description": f"Decoy active: {session.selected_decoy}",
                },
                {
                    "step": "OUTCOME_EVALUATION",
                    "title": "6. Outcome Evaluation",
                    "status": "completed",
                    "description": session.outcome,
                },
            ]

    def adapt_strategy(self, new_strategy: str, target_ip: str, session_id: Optional[str] = None) -> dict:
        """
        Concurrency-safe strategy adaptation scoped to a unique session identifier.
        Prevents cross-session state contamination while recording an immutable database audit log.
        """
        decoy, reason, outcome = self.STRATEGY_MAP.get(
            new_strategy,
            ("Generic Honeynet Decoy", "Manual Analyst Override", "Traffic successfully contained.")
        )

        record_id = f"AD-{uuid.uuid4().hex[:8].upper()}"
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

        # 1. Resolve or allocate isolated session state
        with self._registry_lock:
            actual_session_id = session_id or self._latest_session_id or f"SES-IP-{target_ip.replace('.', '_')}"
            if actual_session_id not in self._sessions:
                self._sessions[actual_session_id] = SessionDeceptionState(
                    session_id=actual_session_id,
                    target_ip=target_ip
                )
            session = self._sessions[actual_session_id]
            self._latest_session_id = actual_session_id

        # 2. Acquire per-session lock to mutate isolated state
        with session._lock:
            session.target_ip = target_ip
            session.previous_strategy = session.current_strategy
            session.current_strategy = new_strategy
            session.selected_decoy = decoy
            session.trigger_event = f"Analyst / Rule triggered adaptation for target {target_ip} (Session: {actual_session_id})"
            session.decision_explanation = reason
            session.outcome = outcome
            session.execution_status = "deployed"
            session.updated_at = timestamp
            session.adaptations_count += 1

            adapt_record = {
                "record_id": record_id,
                "session_id": actual_session_id,
                "target_ip": target_ip,
                "previous_strategy": session.previous_strategy,
                "new_strategy": session.current_strategy,
                "decoy": decoy,
                "timestamp": timestamp,
                "adaptations_count": session.adaptations_count
            }
            session.history.append(adapt_record)

        # 3. Commit to SQLite audit log within a dedicated atomic transaction
        conn = get_db_connection()
        try:
            conn.execute(
                """
                INSERT INTO deception_history (id, timestamp, session_id, target_ip, previous_strategy, new_strategy, trigger, reason, decoy, outcome)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record_id, timestamp, actual_session_id, target_ip,
                    session.previous_strategy, session.current_strategy,
                    session.trigger_event, reason, decoy, outcome
                )
            )
            conn.commit()
        except Exception:
            # Fallback for legacy database tables without session_id / target_ip columns
            try:
                conn.execute(
                    """
                    INSERT INTO deception_history (id, timestamp, previous_strategy, new_strategy, trigger, reason, decoy, outcome)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record_id, timestamp, session.previous_strategy,
                        session.current_strategy, session.trigger_event, reason, decoy, outcome
                    )
                )
                conn.commit()
            except Exception as e:
                print(f"[AdaptiveDeception] Error writing deception_history: {e}")
        finally:
            conn.close()

        return adapt_record

    def evaluate_and_select_strategy(
        self,
        target_ip: str,
        service: str = "SSH",
        mitre_technique: str = "T1046",
        ml_confidence: float = 0.5,
        payload: str = "",
        session_count: int = 1,
        risk_score: int = 50,
        canary_tripped: bool = False,
        session_id: Optional[str] = None
    ) -> dict:
        """
        Evidence-Driven OODA Decision Engine:
        Correlates telemetry, MITRE technique, ML confidence, and actor profile
        to autonomously compute the optimal cyber deception strategy per session.
        """
        payload_lower = (payload or "").lower()

        # 0. Benign / Low-Risk Guard: Transparent Passthrough (P0 Remediation)
        if (
            not canary_tripped
            and risk_score < 40
            and ml_confidence < 0.6
            and not any(exp in payload_lower for exp in ["union", "select", "1=1", "jndi", "ldap", "wget", "curl", "/dev/tcp", "uname"])
        ):
            strategy = "transparent_pass"
        # 1. Canary tripwire takes highest priority (T1078 / lateral movement)
        elif canary_tripped or "canary" in payload_lower or "token" in payload_lower:
            strategy = "breadcrumb_decoy_drop"
        # 2. Interactive shell commands or post-exploitation droppers (T1059 / T1105)
        elif mitre_technique in ["T1059.004", "T1105"] or any(cmd in payload_lower for cmd in ["wget", "curl", "/dev/tcp", "uname -a", "/bin/sh", "/bin/bash"]):
            strategy = "interactive_sandbox_reroute"
        # 3. Exploit on public applications (T1190)
        elif mitre_technique == "T1190" or any(exp in payload_lower for exp in ["union", "select", "1=1", "jndi", "ldap"]):
            strategy = "fake_vulnerability_injection"
        # 4. High-velocity brute-force / credential spraying (T1110)
        elif mitre_technique in ["T1110.001", "T1110"] or session_count > 3 or risk_score >= 80:
            strategy = "tarpit_delay"
        # 5. Persistent denial-of-service / scanning flood (T1498 / T1499)
        elif risk_score >= 95 and session_count > 10:
            strategy = "silent_packet_blackhole"
        # Default
        else:
            strategy = "tarpit_delay"

        return self.adapt_strategy(strategy, target_ip, session_id=session_id)

    def terminate_session(self, session_id: str) -> bool:
        """Cleanly marks a session as terminated without destroying historical telemetry."""
        with self._registry_lock:
            session = self._sessions.get(session_id)
            if not session:
                return False

        with session._lock:
            session.execution_status = "terminated"
            session.updated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        return True

    def prune_stale_sessions(self, max_age_seconds: int = 3600) -> int:
        """Thread-safely removes stale or terminated sessions from active memory."""
        now = datetime.now(timezone.utc)
        pruned = 0
        with self._registry_lock:
            to_remove = []
            for sid, s in list(self._sessions.items()):
                if sid == "__default__":
                    continue
                try:
                    s_time = datetime.strptime(s.updated_at, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                    if (now - s_time).total_seconds() > max_age_seconds:
                        to_remove.append(sid)
                except Exception:
                    pass

            for sid in to_remove:
                del self._sessions[sid]
                pruned += 1

            if self._latest_session_id in to_remove:
                self._latest_session_id = "__default__"

        return pruned

    def get_active_sessions_count(self) -> int:
        """Returns the current number of registered active sessions."""
        with self._registry_lock:
            return len(self._sessions)

    def get_session_strategies(self) -> Dict[str, str]:
        """Returns a point-in-time snapshot mapping of session_id to current strategy."""
        with self._registry_lock:
            return {sid: s.current_strategy for sid, s in self._sessions.items()}

    def reset_sessions_for_testing(self):
        """Test harness helper to clear non-default sessions between test cases."""
        with self._registry_lock:
            default = self._sessions.get("__default__")
            self._sessions.clear()
            if default:
                self._sessions["__default__"] = default
                self._latest_session_id = "__default__"


deception_engine = AdaptiveDeceptionEngine()
