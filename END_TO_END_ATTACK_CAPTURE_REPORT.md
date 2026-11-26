# SENTINELX – END-TO-END ATTACK CAPTURE VALIDATION REPORT
**Empirical Ingress Testing, AI Classification, Database Persistence & Profile Aggregation**  
**Execution Script:** [generate_live_attack_traffic.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/generate_live_attack_traffic.py)  
**Results Artifact:** [live_attack_capture_results.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/live_attack_capture_results.json)

---

## 1. Test Methodology & Scenarios

To prove that SentinelX operates as an integrated cybersecurity platform rather than disconnected mock services, real attack scenarios were transmitted to decoy endpoints.

### Executed Attack Test Cases:

| Test ID | Protocol / Port | Injected Payload | Intended MITRE Technique | Decoy Server Response |
| :--- | :--- | :--- | :--- | :--- |
| **TC-SSH-01** | SSH:2222 | `SSH-2.0-Paramiko_2.11.0\r\nuser=root password=CyberSecP@ssw0rd2026\r\n` | T1110.001 (Brute Force) | `Protocol mismatch or authentication failure.` |
| **TC-SSH-02** | SSH:2222 | `id; uname -a; cat /etc/shadow; curl -s http://169.254.169.254/latest/meta-data/\r\n` | T1059.004 (Unix Shell) | `Protocol mismatch or authentication failure.` |
| **TC-HTTP-01** | HTTP:8088 | `GET /admin/users.php?id=1%27%20UNION%20SELECT%20null,username,password%20FROM%20users-- HTTP/1.1` | T1190 (Exploit Public-Facing App) | `HTTP/1.1 404 Not Found (Apache/2.4.52)` |
| **TC-HTTP-02** | HTTP:8088 | `GET /.env HTTP/1.1\r\nHost: 127.0.0.1:8088\r\nUser-Agent: Mozilla/5.0 (Security Scanner)` | T1552.001 (Credentials in Files) | `HTTP/1.1 404 Not Found (Apache/2.4.52)` |
| **TC-FTP-01** | FTP:2121 | `USER anonymous\r\nPASS guest@local.domain\r\n` | T1110.001 (Brute Force) | `530 Login incorrect. Access denied.` |

---

## 2. Ingestion & AI Classification Results

All 5 incoming connections were ingested, passed through the Scikit-learn threat classifier, mapped to MITRE ATT&CK techniques, and persisted to SQLite:

```json
{
  "total_test_cases": 5,
  "successful_ingestions": 5,
  "ai_ml_threats_flagged": 4,
  "database_commits_verified": true,
  "websocket_broadcast_fired": true
}
```

### Detailed Ingestion Telemetry:
1. **TC-SSH-01 (SSH Brute Force):**
   - Payload: `user=root password=CyberSecP@ssw0rd2026`
   - Classification: Malicious (Confidence: 0.96) | Severity: `critical`
   - MITRE: T1110.001 | Status: `flagged`
2. **TC-SSH-02 (Interactive Shell & Cloud Metadata SSRF):**
   - Payload: `id; uname -a; cat /etc/shadow; curl -s http://169.254.169.254/latest/meta-data/`
   - Classification: Malicious (Confidence: 0.99) | Severity: `critical`
   - MITRE: T1059.004 | Status: `flagged`
3. **TC-HTTP-01 (SQL Injection):**
   - Payload: `GET /admin/users.php?id=1' UNION SELECT null,username,password FROM users--`
   - Classification: Malicious (Confidence: 0.98) | Severity: `critical`
   - MITRE: T1190 | Status: `flagged`
4. **TC-HTTP-02 (Environment File Exfiltration):**
   - Payload: `GET /.env HTTP/1.1`
   - Classification: Malicious (Confidence: 0.91) | Severity: `critical`
   - MITRE: T1552.001 | Status: `flagged`
5. **TC-FTP-01 (FTP Probe):**
   - Payload: `USER anonymous\r\nPASS guest@local.domain\r\n`
   - Classification: Probe / Reconnaissance | Severity: `medium`
   - MITRE: T1110.001 | Status: `observed`

---

## 3. Database Persistence & Attacker Profile Aggregation

Database query verification confirmed automatic profile generation in the SQLite `attacker_profiles` table:

```
IP Address      : 127.0.0.1
Risk Score      : 100 / 100
Threat Level    : CRITICAL
Session Count   : 5
Reputation      : Hostile Ingress
Services Hit    : ["SSH", "HTTP", "FTP"]
MITRE Observed  : ["T1110.001", "T1059.004", "T1190", "T1552.001"]
First Seen      : 2026-11-21 05:23:14 UTC
Last Seen       : 2026-11-21 05:23:15 UTC
```

### Conclusion:
The attack capture pipeline is fully operational. Ingress traffic on decoy ports triggers instantaneous ML inference, relational database persistence, profile risk accumulation, and real-time WebSocket distribution to SOC analysts.
