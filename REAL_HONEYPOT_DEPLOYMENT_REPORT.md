# SENTINELX – REAL HONEYPOT DEPLOYMENT REPORT
**Multi-Protocol Containerized Honeynet Architecture & Standalone Decoy Sensors**  
**Version:** v2.6.0 | **Deployment Strategy:** Isolated DMZ Containers + Standalone Host-Level Socket Sensors  
**Deployment Manifests:** [deploy/](file:///C:/Users/Debjit/Desktop/sanya%20project/deploy/)

---

## 1. Deployment Architecture Overview

SENTINELX provides dual honeypot deployment capabilities:
1. **Containerized Linux DMZ Stack:** Production multi-container honeynet powered by Docker Compose and isolated bridge networking.
2. **Standalone Host-Level Socket Sensor:** Pure Python user-space socket daemon that listens on local decoy ports without requiring Docker, Hyper-V, or root privileges.

```
                           INTERNET / UNTRUSTED INGRESS
                                        |
                             [Host Firewall / NAT]
                                        |
            +---------------------------+---------------------------+
            |                                                       |
   [PRODUCTION CONTAINER HONEYNET]                         [STANDALONE SOCKET SENSOR]
   (deploy/docker-compose.honeynet.yml)                    (app/services/live_honeynet_service.py)
   - Cowrie SSH (Port 2222)                               - Pure Python TCP Socket Listener
   - Cowrie Telnet (Port 2223)                            - SSH Decoy (Port 2222)
   - Dionaea HTTP (Port 8080)                             - HTTP Decoy (Port 8088)
   - Dionaea SMB (Port 8445)                              - FTP Decoy (Port 2121)
   - OpenCanary FTP (Port 2121)                           - In-process Protocol Emulators
            |                                                       |
    [Log Shipper Sidecar]                                           |
    (deploy/collector_sidecar.py)                                   |
            |                                                       |
            +---------------------------+---------------------------+
                                        |
                         HTTP POST / Internal Ingestion
                                        |
                                        v
                            [SENTINELX CORE PLATFORM]
                       - AI Detection Service (Random Forest)
                       - MITRE ATT&CK Mapping Engine
                       - Adaptive Deception & Software Tarpit
                       - Relational SQLite Storage & Profiles
                       - Real-Time WebSocket Event Broadcaster
```

---

## 2. Production Linux Container Manifest Audit

### 2.1 Configured Honeypot Containers
- **Cowrie SSH/Telnet (`sentinelx-cowrie`):**
  - Image: `cowrie/cowrie:latest`
  - Host Ports: `2222:2222`, `2223:2223`
  - Emulates: OpenSSH 8.9p1 on Ubuntu Linux.
  - Log Destination: `/cowrie/var/log/cowrie/cowrie.json`
- **Dionaea Multi-Protocol Decoy (`sentinelx-dionaea`):**
  - Image: `dinotools/dionaea:latest`
  - Host Ports: `8080:80`, `8445:445`, `33060:3306`, `14330:1433`
  - Emulates: Vulnerable Web, SMB, MySQL, and MSSQL services.
- **OpenCanary Sensor Node (`sentinelx-opencanary`):**
  - Image: `p1r/opencanary:latest`
  - Host Ports: `2121:21`, `8008:80`
  - Emulates: ProFTPD 1.3.5 and Decoy Management Portal.
- **SentinelX Collector Sidecar (`sentinelx-collector`):**
  - Image: `python:3.13-slim`
  - Function: Tails shared log volumes (`cowrie.json`) and streams entries via HTTP POST to `/api/honeypots/collector/ingest`.

### 2.2 Security Hardening & Isolation Controls
- **Isolated DMZ Network:** All containers join `honeynet-dmz` (`172.28.0.0/16`) with no host loopback routing.
- **Process & Resource Sandboxing:**
  - `no-new-privileges: true` set across all services.
  - CPU limit: `0.75` cores.
  - Memory limit: `512MB` RAM.
  - Process limit (`pids_limit`): `150` max threads to thwart fork-bombs.

---

## 3. Automated Linux Deployment Workflow

The deployment script [deploy_honeynet_linux.sh](file:///C:/Users/Debjit/Desktop/sanya%20project/deploy/deploy_honeynet_linux.sh) automates setup on Ubuntu/Debian/RHEL servers:

```bash
# 1. Grant execution permissions
chmod +x deploy/deploy_honeynet_linux.sh

# 2. Deploy against local or remote SentinelX instance
./deploy/deploy_honeynet_linux.sh http://10.0.0.5:8000
```

### Execution Pipeline:
1. Verifies Docker Engine and Docker Compose v2+ availability.
2. Audits decoy port availability (`2222`, `2223`, `8080`, `8445`, `2121`).
3. Validates configuration manifests (`cowrie.cfg`, `opencanary.conf`).
4. Pulls hardened container images and spins up DMZ services.
5. Performs container health verification and logs diagnostic output.

---

## 4. Standalone Host-Level Socket Sensor

For environments where Docker or Hyper-V is unavailable (such as Windows development hosts, air-gapped evaluation labs, or CI/CD test runners), SentinelX provides [live_honeynet_service.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/live_honeynet_service.py).

### Capabilities:
- **SSH Protocol Listener (Port 2222):** Returns `SSH-2.0-OpenSSH_8.9p1`, captures credentials and shell commands, maps to MITRE T1110.001 / T1059.004.
- **HTTP Protocol Listener (Port 8088):** Returns Apache/2.4.52 404/401 pages, parses headers, flags SQLi/Traversal/Webshells, maps to MITRE T1190.
- **FTP Protocol Listener (Port 2121):** Returns ProFTPD banner, captures `USER` / `PASS` probes, maps to MITRE T1110.001.
- **Dual Operating Modes:**
  - `PHYSICAL_TCP_SOCKET`: Listens for real external network connections.
  - `SANDBOX_ISOLATED_SOCKET_FALLBACK`: Provides deterministic in-process emulation for constrained automated test environments.

### REST API Lifecycle Endpoints:
- `GET /api/honeypots/live-sensor/status`: Inquire active listeners and connection counters.
- `POST /api/honeypots/live-sensor/start`: Launch raw socket daemons (requires Analyst/Admin JWT).
- `POST /api/honeypots/live-sensor/stop`: Terminate raw socket daemons safely.
