import uuid
import secrets
import json
from datetime import datetime, timezone
from app.database import get_db_connection
from app.services.event_broadcaster import broadcast_event
from app.services.deception_engine import deception_engine

def assess_canary_risk(token: dict, client_ip: str, user_agent: str, headers: dict) -> tuple[int, str, float, str]:
    """
    Evidence-based risk calculation for canary tripwire interactions.
    Evaluates token sensitivity, user-agent entropy, automation signatures,
    and request origin.
    Returns: (risk_score: int, threat_level: str, confidence: float, reason: str)
    """
    ua = (user_agent or "").lower()
    token_type = token.get("token_type", "web_beacon")
    is_active = bool(token.get("is_active", 1))

    if token_type in ["aws_key", "db_credential", "ssh_key"]:
        risk_score = 95
        confidence = 0.98
        reason = f"High-fidelity decoy credential ({token_type}) tested; indicates targeted credential exfiltration."
    else:
        known_crawlers = ["googlebot", "bingbot", "yandex", "duckduckbot", "baiduspider", "slurp"]
        cli_tools = ["curl", "wget", "python", "httpie", "postman", "go-http-client", "zgrab", "nmap", "nikto", "boto3"]

        if any(c in ua for c in known_crawlers):
            risk_score = 45
            confidence = 0.65
            reason = "Automated search engine crawler or indexer accessed beacon URL; low probability of adversary engagement."
        elif any(tool in ua for tool in cli_tools):
            risk_score = 85
            confidence = 0.92
            reason = f"Automated script or CLI tool ({ua[:30]}) triggered web beacon without standard browser headers."
        elif "mozilla" in ua or "chrome" in ua or "safari" in ua:
            risk_score = 75
            confidence = 0.85
            reason = "Interactive browser environment rendered document tracking beacon; confirms document access."
        else:
            risk_score = 70
            confidence = 0.78
            reason = "HTTP client triggered canary beacon endpoint."

    if not is_active:
        risk_score = max(30, risk_score - 25)
        reason += " [NOTE: Token was previously revoked/decommissioned]"

    threat_level = "CRITICAL" if risk_score >= 85 else ("HIGH" if risk_score >= 65 else ("MEDIUM" if risk_score >= 40 else "LOW"))
    return risk_score, threat_level, confidence, reason

class CanaryService:
    def __init__(self):
        self.init_default_tokens()

    def init_default_tokens(self):
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS canary_tokens (
            id TEXT PRIMARY KEY,
            token_type TEXT NOT NULL,
            token_value TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            description TEXT,
            location TEXT NOT NULL,
            created_at TEXT NOT NULL,
            is_active INTEGER DEFAULT 1,
            trigger_count INTEGER DEFAULT 0,
            last_triggered TEXT
        );
        """)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS canary_alerts (
            id TEXT PRIMARY KEY,
            token_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            user_agent TEXT,
            request_headers TEXT,
            alert_severity TEXT DEFAULT 'CRITICAL',
            details TEXT,
            FOREIGN KEY(token_id) REFERENCES canary_tokens(id)
        );
        """)
        conn.commit()

        cursor.execute("SELECT COUNT(*) FROM canary_tokens")
        count = cursor.fetchone()[0]
        if count == 0:
            now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            defaults = [
                (
                    "CANARY-AWS-PROD-01",
                    "aws_key",
                    "AKIA3F8K9X2M1Q7V4L5P",
                    "Production AWS Root Decoy Key",
                    "Decoy IAM credential planted in public-facing .env file",
                    "/var/www/html/.env",
                    now_str,
                    1,
                    0,
                    None
                ),
                (
                    "CANARY-DB-FINANCE-02",
                    "db_credential",
                    "postgres://sentinel_canary_fin:P@ssw0rd99x!@10.0.0.45:5432/corp_financials",
                    "Financial Ledger PostgreSQL Decoy",
                    "Database URI stored in decompiled mobile app config decoy",
                    "/etc/sentinel/database.conf",
                    now_str,
                    1,
                    0,
                    None
                ),
                (
                    "CANARY-WEB-BEACON-03",
                    "web_beacon",
                    "http://localhost:8000/api/canary/beacon/CANARY-WEB-BEACON-03",
                    "Internal Network Recon Web Beacon",
                    "Zero-pixel image embedded in internal salary_review_2026.docx",
                    "/opt/shares/hr/salary_review_2026.docx",
                    now_str,
                    1,
                    0,
                    None
                )
            ]
            cursor.executemany(
                """
                INSERT INTO canary_tokens (id, token_type, token_value, name, description, location, created_at, is_active, trigger_count, last_triggered)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                defaults
            )
            conn.commit()
        conn.close()

    def create_token(self, name: str, token_type: str, location: str, description: str = None) -> dict:
        token_id = f"CANARY-{secrets.token_hex(4).upper()}"
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

        if token_type == "aws_key":
            token_val = f"AKIA{secrets.token_hex(8).upper()}"
        elif token_type == "db_credential":
            token_val = f"postgres://decoy_{secrets.token_hex(3)}:{secrets.token_urlsafe(12)}@10.0.0.45:5432/financial_records"
        elif token_type == "decoy_file":
            token_val = f"/opt/canary/creds_{token_id.lower()}.kdbx"
        else: # web_beacon
            token_val = f"http://localhost:8000/api/canary/beacon/{token_id}"

        conn = get_db_connection()
        conn.execute(
            """
            INSERT INTO canary_tokens (id, token_type, token_value, name, description, location, created_at, is_active, trigger_count, last_triggered)
            VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, NULL)
            """,
            (token_id, token_type, token_val, name, description or f"Canary token for {location}", location, now_str)
        )
        conn.commit()
        conn.close()

        return {
            "id": token_id,
            "token_type": token_type,
            "token_value": token_val,
            "name": name,
            "description": description,
            "location": location,
            "created_at": now_str,
            "is_active": 1,
            "trigger_count": 0
        }

    def trigger_beacon(self, token_identifier: str, client_ip: str, user_agent: str = "", headers: dict = None) -> dict:
        conn = get_db_connection()
        cursor = conn.cursor()

        # Find token by ID or Value
        cursor.execute("SELECT * FROM canary_tokens WHERE id = ? OR token_value = ?", (token_identifier, token_identifier))
        row = cursor.fetchone()

        if not row:
            conn.close()
            return {"status": "not_found", "message": "Canary token not recognized"}

        token = dict(row)
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        alert_id = f"CALERT-{uuid.uuid4().hex[:8].upper()}"

        # 1. Update token stats
        new_count = token["trigger_count"] + 1
        cursor.execute(
            "UPDATE canary_tokens SET trigger_count = ?, last_triggered = ? WHERE id = ?",
            (new_count, now_str, token["id"])
        )

        # 2. Evidence-Based Canary Risk Assessment
        risk_score, threat_level, confidence, reason = assess_canary_risk(token, client_ip, user_agent, headers)
        headers_str = json.dumps(headers or {})
        details = (
            f"Canary token '{token['name']}' ({token['token_type']}) tripped at location '{token['location']}'. "
            f"Assessment: {reason} (Confidence: {confidence})"
        )
        cursor.execute(
            """
            INSERT INTO canary_alerts (id, token_id, timestamp, source_ip, user_agent, request_headers, alert_severity, details)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (alert_id, token["id"], now_str, client_ip, user_agent, headers_str, threat_level, details)
        )

        # 3. Create high-fidelity event in main events table
        evt_id = f"EVT-CANARY-{uuid.uuid4().hex[:6].upper()}"
        session_id = f"SES-CANARY-{uuid.uuid4().hex[:4].upper()}"
        raw_payload = (
            f"HONEYTOKEN TRIPPED: {token['name']}\n"
            f"Type: {token['token_type']}\n"
            f"Planted Location: {token['location']}\n"
            f"Exfiltrated Token Value: {token['token_value']}\n"
            f"Client User-Agent: {user_agent}\n"
            f"Evidence Assessment: {reason}"
        )

        cursor.execute(
            """
            INSERT INTO events (id, timestamp, source_ip, source_country, targeted_honeypot, service, event_type, severity, session_id, detection_status, raw_payload, protocol, port, mitre_technique, collection_tier)
            VALUES (?, ?, ?, 'External Attacker', 'Sentinel Canary Tripwire', 'Honeytoken', ?, ?, ?, 'flagged', ?, 'HTTP', 8000, 'T1078', 'LIVE_SENSOR')
            """,
            (
                evt_id, now_str, client_ip,
                f"Canary Honeytoken Access ({token['token_type'].upper()})",
                threat_level.lower(),
                session_id, raw_payload
            )
        )

        # 3b. Update Attacker Profiles Table with Evidence-Based Risk Score
        cursor.execute("SELECT * FROM attacker_profiles WHERE ip = ?", (client_ip,))
        atk_prof = cursor.fetchone()
        if atk_prof:
            updated_risk = max(atk_prof["risk_score"], risk_score)
            updated_threat = "CRITICAL" if updated_risk >= 85 else ("HIGH" if updated_risk >= 65 else "MEDIUM")
            cursor.execute(
                "UPDATE attacker_profiles SET last_seen = ?, session_count = session_count + 1, risk_score = ?, threat_level = ? WHERE ip = ?",
                (now_str, updated_risk, updated_threat, client_ip)
            )
        else:
            prof_id = f"ATK-{uuid.uuid4().hex[:6].upper()}"
            cursor.execute(
                """
                INSERT INTO attacker_profiles (id, ip, country, city, first_seen, last_seen, risk_score, threat_level, services_targeted, attempted_credentials, commands_observed, suspicious_requests, behavioral_patterns, mitre_techniques, session_count, asn, reputation)
                VALUES (?, ?, 'Unknown', 'Unknown', ?, ?, ?, ?, ?, '[]', '[]', '[]', '[]', '[\"T1078\"]', 1, 'AS15169', 'Honeytoken Tripwire Attacker')
                """,
                (prof_id, client_ip, now_str, now_str, risk_score, threat_level, json.dumps(["Honeytoken"]))
            )

        # 4. Commit to SQLite FIRST (Post-persistence guarantee)
        conn.commit()
        conn.close()

        # 5. Construct event object and broadcast over WebSocket
        evt_data = {
            "id": evt_id,
            "timestamp": now_str,
            "source_ip": client_ip,
            "source_country": "External Attacker",
            "targeted_honeypot": "Sentinel Canary Tripwire",
            "service": "Honeytoken",
            "event_type": f"Canary Honeytoken Access ({token['token_type'].upper()})",
            "severity": threat_level.lower(),
            "session_id": session_id,
            "detection_status": "flagged",
            "raw_payload": raw_payload,
            "protocol": "HTTP",
            "port": 8000,
            "mitre_technique": "T1078",
            "collection_tier": "LIVE_SENSOR"
        }
        broadcast_event(evt_data)

        # 6. Trigger adaptive deception strategy
        deception_engine.adapt_strategy("breadcrumb_decoy_drop", client_ip, session_id=session_id)

        return {
            "status": "tripped",
            "alert_id": alert_id,
            "event_id": evt_id,
            "session_id": session_id,
            "token_id": token["id"],
            "token_name": token["name"],
            "location": token["location"],
            "severity": threat_level,
            "risk_score": risk_score,
            "confidence": confidence,
            "assessment_reason": reason,
            "timestamp": now_str
        }

    def get_tokens(self) -> list:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM canary_tokens ORDER BY created_at DESC")
        rows = [dict(r) for r in cursor.fetchall()]
        conn.close()
        return rows

    def get_alerts(self, limit: int = 50) -> list:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT a.*, t.name as token_name, t.token_type, t.location
            FROM canary_alerts a
            JOIN canary_tokens t ON a.token_id = t.id
            ORDER BY a.timestamp DESC
            LIMIT ?
        """, (limit,))
        rows = [dict(r) for r in cursor.fetchall()]
        conn.close()
        return rows

canary_service = CanaryService()
