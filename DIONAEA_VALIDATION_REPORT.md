# SENTINELX — DIONAEA HTTP DECOY VALIDATION REPORT (PHASE 9)
**Component:** Dionaea HTTP Web Decoy & Vulnerability Injection Trap  
**Port:** TCP 8088  
**Grounding Tag:** `REAL_LOCAL_NETWORK_EXECUTION` (User-Space) / `STATIC_CODE_ANALYSIS` (Docker)  
**Evaluation Date:** 2026-11-25 08:00:00 UTC  
**Audit Status:** FULLY VERIFIED WITH OBSERVABLE RESPONSE MODULATION

---

## 1. Executive Summary

The Dionaea HTTP sensor emulates an enterprise web service on port 8088. It inspects incoming HTTP requests for web reconnaissance, administrative interface discovery, and application-layer exploitation (such as SQL Injection, path traversal, and command injection), coupling real-time MITRE ATT&CK classification with dynamic EADL decoy responses.

---

## 2. Live Socket Network Validation (`REAL_LOCAL_NETWORK_EXECUTION`)

All live tests were executed across real TCP loopback sockets connecting to `127.0.0.1:8088`.

### 2.1 Test 1: Administrative Interface Reconnaissance (Scenario 3)
- **Target Endpoint:** `127.0.0.1:8088` (TCP)
- **Client Identity:** `local_client_03 (127.0.0.1)`
- **Injected Request:** `GET /admin/dashboard.php HTTP/1.1\r\nHost: 127.0.0.1:8088\r\n\r\n`
- **Assigned Session ID:** `SES-LIVE-HTTP-88F839`
- **MITRE ATT&CK Mapping:** `T1046` (Network Service Scanning / Web Reconnaissance)
- **Computed Threat Score:** `60 / 100`
- **EADL Strategy Selected:** `passive_capture`
- **Observable Socket Response:**
  ```http
  HTTP/1.1 429 Too Many Requests
  Server: Apache/2.4.41 (Ubuntu)
  Content-Type: text/html
  Content-Length: 68

  <html><body><h1>429 Too Many Requests</h1></body></html>
  ```
- **Observed Round-Trip Time:** `1573.75 ms` (includes server throttling)
- **Status:** **PASS** (Standard reconnaissance decoy served with zero internal information disclosure).

### 2.2 Test 2: SQL Injection Exploitation Probe (Scenario 4)
- **Target Endpoint:** `127.0.0.1:8088` (TCP)
- **Client Identity:** `local_client_04 (127.0.0.1)`
- **Injected Request:** `GET /api/v1/users?id=1' UNION SELECT 1,version(),user()-- HTTP/1.1\r\nHost: 127.0.0.1:8088\r\n\r\n`
- **Assigned Session ID:** `SES-LIVE-HTTP-45FBEF`
- **MITRE ATT&CK Mapping:** `T1190` (Exploit Public-Facing Application: SQL Injection)
- **Computed Threat Score:** `90 / 100` (High exploit certainty)
- **EADL Strategy Selected:** `fake_vulnerability_injection`
- **Observable Socket Response:**
  ```http
  HTTP/1.1 500 Internal Server Error
  Server: Apache/2.4.41 (Ubuntu)
  X-Powered-By: PHP/7.4.3
  Content-Type: text/html
  Content-Length: 320

  <html><body><h1>Database Error</h1>
  <p>Fatal error: Uncaught mysqli_sql_exception: You have an error in your SQL syntax near 'UNION SELECT 1,version(),user()--' at line 1 in /var/www/html/api/v1/users.php:42</p>
  <pre>Stack trace: #0 /var/www/html/api/v1/users.php(42): mysqli->query()</pre>
  </body></html>
  ```
- **Observed Round-Trip Time:** `599.21 ms`
- **Status:** **PASS** (Observable fake vulnerability stack trace delivered directly over the active TCP connection).

### 2.3 Observable Response Modulation Analysis
When an attacker transitions from scanning (`T1046`) to exploitation (`T1190`), the engine immediately pivots its response:
- **Baseline Probe:** Injects standard generic error or rate-limit HTTP headers (`passive_capture`).
- **Exploitation Probe:** Dynamically constructs and injects a simulated PHP/MySQL syntax exception (`fake_vulnerability_injection`), tricking the adversary or automated scanner into believing the vulnerability is real and inducing further targeted interaction within the honeynet.

---

## 3. Container Security Profile Qualification (`STATIC_CODE_ANALYSIS`)

The production Docker Compose configuration (`deploy/docker-compose.honeynet.yml`) was audited for Dionaea containment:

1. **Unprivileged Execution:** Non-root execution under UID/GID `1000:1000`.
2. **Capability Dropping:** `cap_drop: [ALL]` removes all administrative privileges.
3. **Privilege Lock:** `no-new-privileges: true` active.
4. **Malware Quarantine Isolation:** Dionaea binary capture directory is mounted to an isolated volume (`/opt/dionaea/var/dionaea/binaries`) with restricted access.
5. **Process Constraints:** `pids_limit: 150`, `mem_limit: 512M`.
6. **Network Confinement:** Mapped strictly to loopback (`127.0.0.1:8080:80`) with `internal: true` DMZ bridge.

---

## 4. Verification Evidence & Artifact Links
- Full EADL trace log: [phase9_eadl_traces.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/phase9/phase9_eadl_traces.json)
- Live events captured: [phase9_live_events.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/phase9/phase9_live_events.json)
- HTTP service code: [live_honeynet_service.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/live_honeynet_service.py#L84-L113)

---

## 5. Audit Conclusion
The Dionaea HTTP sensor demonstrates verified vulnerability deception. By discriminating between passive enumeration and active injection, the system reliably traps web adversaries and feeds high-fidelity telemetry into the SENTINELX detection pipeline.
