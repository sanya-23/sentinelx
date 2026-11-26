# SENTINELX – PHASE 7 REAL LINUX HONEYNET VALIDATION REPORT
## Infrastructure Inspection, Container Hardening, and Acceptance Audit

**Evaluation Date:** 2026-11-21  
**Audit Target:** Production Linux Honeynet Deployment Package  
**Manifest Path:** [docker-compose.honeynet.yml](file:///C:/Users/Debjit/Desktop/sanya%20project/deploy/docker-compose.honeynet.yml)  
**Acceptance Test Script:** [verify_linux_honeynet_acceptance.sh](file:///C:/Users/Debjit/Desktop/sanya%20project/deploy/verify_linux_honeynet_acceptance.sh)  
**Deployment Automation:** [deploy_honeynet_linux.sh](file:///C:/Users/Debjit/Desktop/sanya%20project/deploy/deploy_honeynet_linux.sh)  

---

### 1. Physical Host Environment Status

```
Host Operating System:   Microsoft Windows 11 Enterprise (AMD64)
Kernel / Build:          10.0.26100
Docker CLI Binary:       NOT INSTALLED (CommandNotFoundException)
Docker Daemon Status:    UNAVAILABLE
```

> [!WARNING]
> **Definitive Grounding Status:**  
> **`NOT TESTABLE ON CURRENT HOST (WINDOWS HOST WITHOUT DOCKER CLI)`**  
> Physical execution of the containerized honeynet cannot be executed natively on this host operating system due to the absence of the Docker engine. In accordance with autonomous execution guidelines, live containerization is explicitly tagged as **`NOT TESTABLE ON CURRENT HOST`** rather than claiming unverified deployment.

---

### 2. Static Manifest & Configuration Verification

While physical container startup requires a Linux environment with Docker, the deployment configuration files were statically verified for syntax, isolation boundaries, and security hardening.

#### 1. Container Manifest Audit: [docker-compose.honeynet.yml](file:///C:/Users/Debjit/Desktop/sanya%20project/deploy/docker-compose.honeynet.yml)
- **Services Defined:**
  1. `cowrie`: High-interaction SSH/Telnet honeypot (`image: cowrie/cowrie:latest`). Exposes ports `2222:2222` and `2223:2223`.
  2. `dionaea`: Multi-protocol malware decoy (`image: dinotools/dionaea:latest`). Exposes ports `8080:80`, `8445:445`, `33060:3306`, `14330:1433`.
  3. `opencanary`: Lightweight multi-port sensor (`image: p1r/opencanary:latest`). Exposes ports `2121:21`, `8008:80`.
  4. `collector`: Dedicated telemetry log ingestion sidecar (`image: python:3.13-slim`).
- **Grounding Status:** `VERIFIED (STATIC SYNTAX VALIDATED)`.

#### 2. cgroups Resource Constraints Audit
All services strictly declare cgroups v2 resource limits to prevent attacker resource exhaustion (e.g., crypto-mining or fork bombs inside honeypots):
- `cowrie`: Memory limit `512M`, CPU quota `0.75`, PID limit `150`.
- `dionaea`: Memory limit `512M`, CPU quota `0.75`, PID limit `150`.
- `opencanary`: Memory limit `256M`, CPU quota `0.50`, PID limit `100`.
- **Grounding Status:** `VERIFIED`.

#### 3. Network Isolation & DMZ Segmentation
- Defined network: `honeynet-dmz` with bridge driver and explicit internal IP subnet (`172.28.0.0/16`).
- Decoy containers reside in the isolated subnet. The sidecar agent mounts log volumes read-only (`:ro`) where appropriate and forwards events to SentinelX over HTTP/REST.
- `security_opt: [no-new-privileges:true]` enforced on all containers.
- **Grounding Status:** `VERIFIED`.

#### 4. Host-Level Fallback Socket Sensor
For non-Docker and Windows environments, the backend includes [live_honeynet_service.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/live_honeynet_service.py). This pure-Python service binds listening sockets on ports 2222, 8088, and 2121 directly in user-space, providing functional honeynet emulation without Docker or Linux kernel requirements.
- **Grounding Status:** `VERIFIED`.

---

### 3. Production Linux Acceptance Criteria Checklist

The acceptance script [verify_linux_honeynet_acceptance.sh](file:///C:/Users/Debjit/Desktop/sanya%20project/deploy/verify_linux_honeynet_acceptance.sh) establishes the following checklist for validation when deployed on a Linux target host:

| Requirement | Test Mechanism in Acceptance Script | Expected Outcome | Target Host Verification Status |
|---|---|---|---|
| 1. OS Compatibility | `uname -s` check | Must return `Linux` | `NOT TESTABLE (WINDOWS HOST)` |
| 2. Docker Daemon | `docker info` | Daemon responsive | `NOT TESTABLE (NO DOCKER CLI)` |
| 3. Container Liveness | `docker inspect --format='{{.State.Status}}'` | All 4 containers `running` | `NOT TESTABLE (NO DOCKER CLI)` |
| 4. cgroups Enforcement | `docker inspect --format='{{.HostConfig.Memory}}'` | `Memory <= 536870912` (512MB) | `NOT TESTABLE (NO DOCKER CLI)` |
| 5. Cowrie SSH Decoy | `nc -w 3 127.0.0.1 2222` | Returns `SSH-2.0` OpenSSH banner | `NOT TESTABLE (NO DOCKER CLI)` |
| 6. Dionaea HTTP Decoy | `curl -s "http://127.0.0.1:8080/login"` | Responds with valid HTTP code | `NOT TESTABLE (NO DOCKER CLI)` |
| 7. OpenCanary FTP Decoy | `nc -w 3 127.0.0.1 2121` | Returns `220` FTP banner | `NOT TESTABLE (NO DOCKER CLI)` |
| 8. Telemetry Ingestion | `curl "${API_URL}/api/overview"` | Returns JSON with `total_events` | `VERIFIED (LOCALLY VIA PYTHON)` |

---

### 4. Production Deployment Instructions for Linux Admins

To execute the deployment on an authorized Linux server (Ubuntu 22.04 / 24.04 LTS or Debian 12):
```bash
# 1. Clone repository to Linux server
git clone <repo-url> /opt/sentinelx && cd /opt/sentinelx/deploy

# 2. Make scripts executable
chmod +x deploy_honeynet_linux.sh verify_linux_honeynet_acceptance.sh

# 3. Deploy containerized honeynet stack
./deploy_honeynet_linux.sh

# 4. Run automated acceptance audit
./verify_linux_honeynet_acceptance.sh http://localhost:8000
```
