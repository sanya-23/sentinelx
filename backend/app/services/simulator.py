import uuid
from datetime import datetime, timezone
from app.database import get_db_connection
from app.services.deception_engine import deception_engine
from app.services.event_broadcaster import broadcast_event

class CyberRangeSimulator:
    def simulate_scenario(self, scenario_id: str) -> dict:
        conn = get_db_connection()
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

        adapt_target = None
        adapt_strategy = None
        created_events = []

        if scenario_id == "ssh_bruteforce":
            session_id = f"SES-{uuid.uuid4().hex[:6].upper()}"
            src_ip = "198.51.100.24"
            users = ["root", "admin", "ubuntu", "oracle", "support", "test"]
            passwords = ["123456", "password", "toor", "admin123", "root2026", "letmein"]

            for i in range(12):
                evt_id = f"EVT-{uuid.uuid4().hex[:8].upper()}"
                user = users[i % len(users)]
                pwd = passwords[i % len(passwords)]
                raw_payload = f"SSH-2.0-libssh_0.9.5\nUser: {user}\nAuth: password\nAttempt: {i+1}"
                evt_type = f"Failed SSH Password Attempt ({user}:{pwd})"

                conn.execute(
                    """
                    INSERT INTO events (id, timestamp, source_ip, source_country, targeted_honeypot, service, event_type, severity, session_id, detection_status, raw_payload, protocol, port, mitre_technique)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        evt_id, now_str, src_ip, "Germany", "Cowrie SSH Decoy", "SSH",
                        evt_type, "high", session_id,
                        "flagged", raw_payload,
                        "TCP", 22, "T1110.001"
                    )
                )
                created_events.append({
                    "id": evt_id,
                    "timestamp": now_str,
                    "source_ip": src_ip,
                    "source_country": "Germany",
                    "targeted_honeypot": "Cowrie SSH Decoy",
                    "service": "SSH",
                    "event_type": evt_type,
                    "severity": "high",
                    "session_id": session_id,
                    "detection_status": "flagged",
                    "raw_payload": raw_payload,
                    "protocol": "TCP",
                    "port": 22,
                    "mitre_technique": "T1110.001"
                })

            adapt_strategy = "tarpit_delay"
            adapt_target = src_ip

        elif scenario_id == "log4j_jndi_exploit":
            session_id = f"SES-{uuid.uuid4().hex[:6].upper()}"
            src_ip = "203.0.113.89"
            payloads = [
                "LOG4J-CVE-2021-44228-PROBE-PATTERN",
                "MOCK-JNDI-LOOKUP-LDAP-TRIGGER",
                "MOCK-OBFUSCATED-JNDI-DNS-TOKEN"
            ]
            for p in payloads:
                evt_id = f"EVT-{uuid.uuid4().hex[:8].upper()}"
                raw_payload = f"GET /api/v1/auth HTTP/1.1\nHost: 10.0.0.15\nUser-Agent: {p}\nX-Forwarded-For: {p}"
                evt_type = "Apache Log4Shell Remote JNDI Injection Exploit"

                conn.execute(
                    """
                    INSERT INTO events (id, timestamp, source_ip, source_country, targeted_honeypot, service, event_type, severity, session_id, detection_status, raw_payload, protocol, port, mitre_technique)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        evt_id, now_str, src_ip, "United States", "Dionaea HTTP Decoy", "HTTP",
                        evt_type, "critical", session_id,
                        "mitigated", raw_payload,
                        "TCP", 8080, "T1190"
                    )
                )
                created_events.append({
                    "id": evt_id,
                    "timestamp": now_str,
                    "source_ip": src_ip,
                    "source_country": "United States",
                    "targeted_honeypot": "Dionaea HTTP Decoy",
                    "service": "HTTP",
                    "event_type": evt_type,
                    "severity": "critical",
                    "session_id": session_id,
                    "detection_status": "mitigated",
                    "raw_payload": raw_payload,
                    "protocol": "TCP",
                    "port": 8080,
                    "mitre_technique": "T1190"
                })

            adapt_strategy = "fake_vulnerability_injection"
            adapt_target = src_ip

        elif scenario_id == "recon_nmap_syn":
            session_id = f"SES-{uuid.uuid4().hex[:6].upper()}"
            src_ip = "192.0.2.77"
            ports = [21, 22, 23, 25, 80, 443, 3306, 3389, 5432, 6379, 8080]
            for port in ports:
                evt_id = f"EVT-{uuid.uuid4().hex[:8].upper()}"
                raw_payload = f"TCP [SYN] Seq=0 Win=1024 Len=0 Flags=[S] Dport={port}"
                evt_type = f"SYN Stealth Port Sweep Probe (Port {port})"

                conn.execute(
                    """
                    INSERT INTO events (id, timestamp, source_ip, source_country, targeted_honeypot, service, event_type, severity, session_id, detection_status, raw_payload, protocol, port, mitre_technique)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        evt_id, now_str, src_ip, "Netherlands", "Sentinel Multi-Decoy Mesh", "TCP-SYN",
                        evt_type, "medium", session_id,
                        "observed", raw_payload,
                        "TCP", port, "T1046"
                    )
                )
                created_events.append({
                    "id": evt_id,
                    "timestamp": now_str,
                    "source_ip": src_ip,
                    "source_country": "Netherlands",
                    "targeted_honeypot": "Sentinel Multi-Decoy Mesh",
                    "service": "TCP-SYN",
                    "event_type": evt_type,
                    "severity": "medium",
                    "session_id": session_id,
                    "detection_status": "observed",
                    "raw_payload": raw_payload,
                    "protocol": "TCP",
                    "port": port,
                    "mitre_technique": "T1046"
                })

        elif scenario_id == "multi_stage_apt":
            session_id = f"SES-{uuid.uuid4().hex[:6].upper()}"
            src_ip = "185.220.101.5"
            stages = [
                ("Cowrie SSH Decoy", "SSH", "Initial Shell Access via Compromised Credential", "critical", "T1078", "simulated-reverse-shell-handshake"),
                ("Cowrie SSH Decoy", "SSH", "Internal Host Discovery & Sudo Recon", "high", "T1082", "uname -a; whoami; cat /etc/passwd; id"),
                ("Sentinel DB Decoy", "Database", "PostgreSQL Lateral Enumeration Attempt", "critical", "T1021.002", "SELECT datname FROM pg_database; SELECT * FROM credentials;"),
            ]
            for hp, svc, desc, sev, mitre, cmd in stages:
                evt_id = f"EVT-{uuid.uuid4().hex[:8].upper()}"
                raw_payload = f"Captured command: {cmd}"
                port = 22 if svc == "SSH" else 5432

                conn.execute(
                    """
                    INSERT INTO events (id, timestamp, source_ip, source_country, targeted_honeypot, service, event_type, severity, session_id, detection_status, raw_payload, protocol, port, mitre_technique)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        evt_id, now_str, src_ip, "Russia", hp, svc,
                        desc, sev, session_id,
                        "flagged", raw_payload,
                        "TCP", port, mitre
                    )
                )
                created_events.append({
                    "id": evt_id,
                    "timestamp": now_str,
                    "source_ip": src_ip,
                    "source_country": "Russia",
                    "targeted_honeypot": hp,
                    "service": svc,
                    "event_type": desc,
                    "severity": sev,
                    "session_id": session_id,
                    "detection_status": "flagged",
                    "raw_payload": raw_payload,
                    "protocol": "TCP",
                    "port": port,
                    "mitre_technique": mitre
                })

            adapt_strategy = "interactive_sandbox_reroute"
            adapt_target = src_ip

        elif scenario_id == "ransomware_pre_encryption":
            session_id = f"SES-{uuid.uuid4().hex[:6].upper()}"
            src_ip = "194.26.29.112"
            stages = [
                ("SMB Industrial File Share", "SMB", "Host SMB Share Enumeration & File Discovery", "high", "T1083", "net view \\CORP-FS-01 /all; net share"),
                ("RDP Virtual Workstation", "RDP", "Canary Financial Document Exfiltration Probe", "critical", "T1005", "dir /s /b C:\\Shares\\Financials\\*.xlsx; type C:\\Shares\\canary_trap.kdbx"),
                ("RDP Virtual Workstation", "RDP", "PowerShell Staged Cryptor Execution", "critical", "T1059.001", "powershell -enc JABjAGwAaQBlAG4AdAAgAD0AIABuAGUAdwAtAG8AYgBqAGUAYwB0ACAA..."),
                ("RDP Virtual Workstation", "RDP", "Shadow Copy Invalidation & Recovery Disable", "critical", "T1490", "vssadmin delete shadows /all /quiet; bcdedit /set {default} recoveryenabled No"),
            ]
            for hp, svc, desc, sev, mitre, cmd in stages:
                evt_id = f"EVT-{uuid.uuid4().hex[:8].upper()}"
                raw_payload = f"Payload: {cmd}"
                port = 445 if svc == "SMB" else 3389

                conn.execute(
                    """
                    INSERT INTO events (id, timestamp, source_ip, source_country, targeted_honeypot, service, event_type, severity, session_id, detection_status, raw_payload, protocol, port, mitre_technique)
                    VALUES (?, ?, ?, 'Romania', ?, ?, ?, ?, ?, 'flagged', ?, 'TCP', ?, ?)
                    """,
                    (evt_id, now_str, src_ip, hp, svc, desc, sev, session_id, raw_payload, port, mitre)
                )
                created_events.append({
                    "id": evt_id,
                    "timestamp": now_str,
                    "source_ip": src_ip,
                    "source_country": "Romania",
                    "targeted_honeypot": hp,
                    "service": svc,
                    "event_type": desc,
                    "severity": sev,
                    "session_id": session_id,
                    "detection_status": "flagged",
                    "raw_payload": raw_payload,
                    "protocol": "TCP",
                    "port": port,
                    "mitre_technique": mitre
                })

            adapt_strategy = "silent_packet_blackhole"
            adapt_target = src_ip

        elif scenario_id == "canary_token_tripwire":
            session_id = f"SES-{uuid.uuid4().hex[:6].upper()}"
            src_ip = "198.51.100.177"
            stages = [
                ("Dionaea HTTP Decoy", "HTTP", "Public Directory Traversal Probing .env", "high", "T1083", "GET /var/www/html/.env HTTP/1.1\nHost: target"),
                ("Sentinel Canary Tripwire", "Honeytoken", "Canary Honeytoken Access (AWS Decoy Key)", "critical", "T1078", "HONEYTOKEN TRIPPED: Production AWS Root Decoy Key\nType: aws_key\nToken: AKIA3F8K9X2M1Q7V4L5P\nPlanted: /var/www/html/.env"),
                ("Sentinel Canary Tripwire", "Honeytoken", "Canary STS API Query with Harvested Key", "critical", "T1552", "aws sts get-caller-identity --access-key AKIA3F8K9X2M1Q7V4L5P"),
            ]
            for hp, svc, desc, sev, mitre, cmd in stages:
                evt_id = f"EVT-{uuid.uuid4().hex[:8].upper()}"
                raw_payload = f"Payload: {cmd}"
                port = 8080 if svc == "HTTP" else 8000

                conn.execute(
                    """
                    INSERT INTO events (id, timestamp, source_ip, source_country, targeted_honeypot, service, event_type, severity, session_id, detection_status, raw_payload, protocol, port, mitre_technique)
                    VALUES (?, ?, ?, 'Czechia', ?, ?, ?, ?, ?, 'flagged', ?, 'TCP', ?, ?)
                    """,
                    (evt_id, now_str, src_ip, hp, svc, desc, sev, session_id, raw_payload, port, mitre)
                )
                created_events.append({
                    "id": evt_id,
                    "timestamp": now_str,
                    "source_ip": src_ip,
                    "source_country": "Czechia",
                    "targeted_honeypot": hp,
                    "service": svc,
                    "event_type": desc,
                    "severity": sev,
                    "session_id": session_id,
                    "detection_status": "flagged",
                    "raw_payload": raw_payload,
                    "protocol": "TCP",
                    "port": port,
                    "mitre_technique": mitre
                })

            adapt_strategy = "breadcrumb_decoy_drop"
            adapt_target = src_ip

        # 1. Successful Persistence in SQLite
        conn.commit()
        conn.close()

        # 2. Broadcast events ONLY AFTER SUCCESSFUL COMMIT
        for evt in created_events:
            broadcast_event(evt)

        # 3. Adapt strategy after event commit
        if adapt_strategy and adapt_target:
            deception_engine.adapt_strategy(adapt_strategy, adapt_target)

        return {
            "success": True,
            "message": f"Scenario {scenario_id} executed successfully.",
            "events_generated": len(created_events)
        }

simulator = CyberRangeSimulator()
