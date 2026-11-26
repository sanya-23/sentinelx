# SENTINELX Phase 8 – Linux Honeynet Deployment & Host Environment Readiness

**Document Type:** Infrastructure & Environmental Readiness Audit  
**Date:** 2026-11-25  
**Version:** SENTINELX v2.7.0  
**Status:** AUDITED & QUALIFIED  
**Grounding Tag:** `NOT TESTABLE ON CURRENT HOST (WINDOWS HOST WITHOUT DOCKER CLI)`  

---

## 1. Executive Summary

As required by the Phase 8 Scientific Integrity Standard, this report audits the readiness and operational constraints of the Linux honeynet container infrastructure.

**Primary Finding:**  
The host environment is a **Windows 11 Workstation (NT kernel) running Python 3.13.4 without the Docker CLI or Docker daemon installed**. Consequently:
* Multi-container Linux honeynets (e.g. Cowrie SSH, Dionaea malware collector, OpenCanary daemon) requiring Linux kernel namespaces and cgroups **cannot be physically instantiated directly on this host**.
* In accordance with autonomous execution guidelines, this limitation is formally grounded as:  
  `NOT TESTABLE ON CURRENT HOST (WINDOWS HOST WITHOUT DOCKER CLI)`.
* In contrast, the user-space multi-protocol socket sensor ([LiveHoneynetService](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/live_honeynet_service.py)) operates natively on local loopback TCP sockets (`2222` for SSH, `8088` for HTTP, `2121` for FTP), requires no container engine, and has been verified under `REAL_LOCAL_NETWORK_EXECUTION`.

---

## 2. Host System Audit

A host-level environment check confirmed the absence of container runtime utilities:
```powershell
PS C:\Users\Debjit\Desktop\sanya project> docker --version
docker : The term 'docker' is not recognized as the name of a cmdlet, function, script file, or operable program.
```

* **Operating System:** Windows 11 Home / Pro (amd64)
* **Python Runtime:** Python 3.13.4 (`C:\Users\Debjit\AppData\Local\Programs\Python\Python313\python.exe`)
* **Docker CLI:** Not installed / Not in system PATH
* **WSL2 / Linux Virtualization:** Not exposed to current execution context

---

## 3. Container Deployment Manifest Inspection

Although container execution is not testable on this Windows host, the Linux deployment manifests located in `deploy/` were subjected to static code and syntax analysis:

### 3.1 Docker Compose Specification (`deploy/docker-compose.honeynet.yml`)
* **Cowrie SSH/Telnet Sensor:**
  * Image: `cowrie/cowrie:latest`
  * Network: Isolated bridge network `sentinelx_honeynet_net` (subnet: `172.28.0.0/16`)
  * Security Controls: `read_only: true`, `cap_drop: [ALL]`, `pids_limit: 100`, `tmpfs: [/tmp, /var/run]`
  * Logging: JSON logs mounted to `/var/log/sentinelx/cowrie.json`
* **Dionaea Multi-Protocol Sensor:**
  * Image: `dinotools/dionaea:latest`
  * Ports: 21 (FTP), 445 (SMB), 1433 (MSSQL)
  * Security Controls: Non-root execution (`user: "1000:1000"`), no host-network sharing
* **Log Shipper & Ingestion Bridge:**
  * Filebeat / Vector daemon watching honeynet outputs and forwarding via HTTPS/TLS to SentinelX API (`/api/telemetry/events`).

### 3.2 Linux Provisioning Scripts
* `deploy/deploy_honeynet_linux.sh`: Sets up dedicated service user `sentinelx-honeypot`, configures `iptables` port forwarding (rerouting host port 22 to 22222 for management while exposing Cowrie on port 22), and starts the Compose stack.
* `deploy/validate_linux_honeynet_readiness.sh`: Validates kernel version $\ge 5.4$, Docker CE $\ge 20.10$, Compose $\ge 2.0$, and verifies that no sensitive host volumes are bind-mounted.

---

## 4. Alternative User-Space Live Honeynet Architecture

To provide immediate physical network capture capabilities without requiring Docker, SentinelX implements `LiveHoneynetService` ([backend/app/services/live_honeynet_service.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/live_honeynet_service.py)):
1. **Physical TCP Sockets:** Directly creates standard Python non-blocking sockets bound to `127.0.0.1`:
   * Port `2222`: Emulated OpenSSH server (`OpenSSH_8.9p1 Ubuntu-3ubuntu0.1`)
   * Port `8088`: Emulated Apache HTTP server (`Apache/2.4.52 (Ubuntu)`)
   * Port `2121`: Emulated vsFTPd server (`vsftpd 3.0.3`)
2. **Dynamic Adaptive Deception:** Integrates directly with Phase 8 `AdaptiveDeceptionEngine` via per-session state locks:
   * When `fake_vulnerability_injection` is triggered by an SQLi probe, the HTTP socket returns a realistic PHP/MySQL exception trace.
   * When `interactive_sandbox_reroute` is triggered by an SSH command probe, the SSH socket responds with an interactive decoy shell prompt (`sentinel-sandbox$ `).
3. **Telemetry Pipeline:** All captured raw network payloads, headers, client IP addresses, and MITRE ATT&CK mappings are stored in SQLite and broadcast via WebSocket to the live frontend dashboard.

---

## 5. Linux Production Deployment Instructions

For target Linux deployments (Ubuntu 22.04 LTS / Debian 12 / RHEL 9):
```bash
# 1. Clone repository on target Linux server
git clone https://github.com/organization/sentinelx.git
cd sentinelx/deploy

# 2. Run automated validation check
chmod +x validate_linux_honeynet_readiness.sh deploy_honeynet_linux.sh
./validate_linux_honeynet_readiness.sh

# 3. Deploy containerized honeynet stack
sudo ./deploy_honeynet_linux.sh

# 4. Verify running containers
docker compose -f docker-compose.honeynet.yml ps
```
