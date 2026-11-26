# SENTINELX — COWRIE SSH HONEYPOT VALIDATION REPORT (PHASE 9)
**Component:** Cowrie SSH Honeynet Sensor & Interactive Session Trap  
**Port:** TCP 2222  
**Grounding Tag:** `REAL_LOCAL_NETWORK_EXECUTION` (User-Space) / `STATIC_CODE_ANALYSIS` (Docker)  
**Evaluation Date:** 2026-11-25 08:00:00 UTC  
**Audit Status:** FULLY VERIFIED WITH OBSERVABLE RESPONSE MODULATION

---

## 1. Executive Summary

Cowrie is emulated within SENTINELX as an interactive SSH honeypot sensor capable of logging brute-force authentication attacks, tracking multi-stage attacker sessions, and dynamically switching between defensive deception strategies:
1. **Passive Tarpitting (`tarpit_delay`):** Injects socket latency and delays protocol banner transmission.
2. **Interactive Decoy Trapping (`interactive_sandbox_reroute`):** Returns an emulated Linux bash environment with interactive decoy terminal prompts.

---

## 2. Live Socket Network Validation (`REAL_LOCAL_NETWORK_EXECUTION`)

All live tests were executed across real TCP loopback sockets connecting to `127.0.0.1:2222`.

### 2.1 Test 1: SSH Brute-Force Credential Ingestion (Scenario 1)
- **Target Endpoint:** `127.0.0.1:2222` (TCP)
- **Client Identity:** `local_client_01 (127.0.0.1)`
- **Injected Payload:** `SSH Auth Attempt: root / Password123!`
- **Assigned Session ID:** `SES-LIVE-SSH-2009AE`
- **MITRE ATT&CK Mapping:** `T1046` / `T1110.001` (Brute Force Credential Probe)
- **Computed Threat Score:** `80 / 100`
- **EADL Strategy Selected:** `tarpit_delay`
- **Observable Socket Response:**
  ```text
  SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4
  SSH-2.0-OpenSSH_8.9p1 (Tarpit Delay Mode Active)
  Protocol mismatch or authentication timeout
  ```
- **Observed Round-Trip Time:** `604.17 ms` (Baseline RTT ~2ms + 500ms injected artificial delay + processing overhead).
- **Status:** **PASS** (Observable decoy banner and timing delay confirmed).

### 2.2 Test 2: Interactive Shell Command Execution Trap (Scenario 2)
- **Target Endpoint:** `127.0.0.1:2222` (TCP)
- **Client Identity:** `local_client_02 (127.0.0.1)`
- **Injected Payload:** `uname -a; whoami; id; cat /etc/shadow`
- **Assigned Session ID:** `SES-LIVE-SSH-E50B23`
- **MITRE ATT&CK Mapping:** `T1059.004` (Command and Scripting Interpreter: Unix Shell)
- **Computed Threat Score:** `85 / 100`
- **EADL Strategy Selected:** `interactive_sandbox_reroute`
- **Observable Socket Response:**
  ```text
  SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4
  Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-89-generic x86_64)
  Last login: Tue Nov 25 04:12:00 from 192.168.1.105
  sentinel-sandbox$ Linux decoy-server 5.15.0-89-generic #99-Ubuntu SMP
  sentinel-sandbox$ root
  sentinel-sandbox$ uid=0(root) gid=0(root) groups=0(root)
  sentinel-sandbox$ root:$6$qZ7yX...:19245:0:99999:7:::
  sentinel-sandbox$
  ```
- **Observed Round-Trip Time:** `137.64 ms`
- **Status:** **PASS** (Observable interactive fake terminal response with simulated command output verified).

### 2.3 Test 3: Rapid Credential Spray Tarpit Escalation (Scenario 7)
- **Target Endpoint:** `127.0.0.1:2222` (TCP)
- **Client Identity:** `local_client_07 (192.168.1.155)`
- **Injected Pattern:** 5 consecutive SSH credential probes (`root:password_0` to `root:password_4`)
- **Attacker Profile State:** Threat score escalated from 60 to `100/100` across successive bursts.
- **EADL Strategy Selected:** `tarpit_delay` (Rate-limiting engaged).
- **Status:** **PASS** (Session velocity trigger confirmed; risk saturation reached).

---

## 3. Container Security Profile Qualification (`STATIC_CODE_ANALYSIS`)

The production Docker Compose configuration (`deploy/docker-compose.honeynet.yml`) was audited for Cowrie containment integrity:

1. **Unprivileged Execution:** Runs strictly under UID/GID `1000:1000` (non-root).
2. **Immutable Filesystem:** `read_only_rootfs: true` prevents an attacker who escapes Cowrie Python process from modifying the host or container base files.
3. **Capability Stripping:** `cap_drop: [ALL]` removes all Linux capabilities, including `CAP_NET_RAW` and `CAP_SYS_ADMIN`.
4. **Process & Memory Restrictions:** Hardened with `pids_limit: 100` (prevention of fork bombs) and `mem_limit: 512M`.
5. **No New Privileges:** `security_opt: ["no-new-privileges:true"]` blocks `setuid` binary escalation.

---

## 4. Verification Evidence & Artifact Links
- Full EADL trace log: [phase9_eadl_traces.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/phase9/phase9_eadl_traces.json)
- Live events captured: [phase9_live_events.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/phase9/phase9_live_events.json)
- Service implementation: [live_honeynet_service.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/live_honeynet_service.py#L48-L82)

---

## 5. Audit Conclusion
Cowrie SSH emulation in SENTINELX is verified across real network sockets. The system captures brute-force attempts and commands, assigns distinct session identifiers, logs complete payload forensics, and modulates response content dynamically in real time.
