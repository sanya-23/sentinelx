# SentinelX Production Honeynet Deployment Guide

This directory provides the production deployment manifests for hosting real Cowrie, Dionaea, and OpenCanary honeypot containers on a dedicated Linux host.

---

## Architecture Overview

```
                      INTERNET / INGRESS
                              |
                     [Host Firewall / NAT]
                              |
             +----------------+----------------+
             |                                 |
      Host Port 2222                    Host Port 8080/8445
             |                                 |
             v                                 v
   [sentinelx-cowrie]                 [sentinelx-dionaea]
   (SSH/Telnet Decoy)                 (Multi-protocol Decoy)
             |                                 |
             +----------------+----------------+
                              |
                     [Shared Log Volumes]
                      (/cowrie.json, etc.)
                              |
                              v
                  [sentinelx-collector]
                   (Log Tailer Sidecar)
                              |
                HTTP POST /api/honeypots/collector/ingest
                              |
                              v
                  [SENTINELX SOC PLATFORM]
              (FastAPI Backend + ML Classifier +
               WebSocket Broadcast + SOC Dashboards)
```

---

## Deployment Instructions

### Prerequisites
- Linux OS (Ubuntu 22.04 LTS / Debian 12 / RHEL 9 recommended)
- Docker Engine v24+ & Docker Compose v2+
- Open ports on host network interface:
  - `2222` (Cowrie SSH Decoy)
  - `2223` (Cowrie Telnet Decoy)
  - `8080` (Dionaea HTTP Decoy)
  - `8445` (Dionaea SMB Decoy)
  - `2121` (OpenCanary FTP Decoy)

### Step 1: Start the Honeynet Stack
```bash
cd deploy/
docker compose -f docker-compose.honeynet.yml up -d
```

### Step 2: Verify Running Containers
```bash
docker compose -f docker-compose.honeynet.yml ps
```

### Step 3: Verify Log Shipper Output
```bash
docker compose -f docker-compose.honeynet.yml logs -f collector
```

---

## Security Boundaries & Hardening
- **Bridge Network Isolation**: Containers run inside `honeynet-dmz` (`172.28.0.0/16`) without access to host loopback interfaces.
- **Resource Constraints**: CPU limits (`0.75`), Memory limits (`512MB`), and process limit (`pids_limit: 150`) prevent container runaway or fork-bomb attacks.
- **Privilege Separation**: `no-new-privileges: true` is enforced across all honeypot containers.
