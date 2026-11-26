# SENTINELX – REAL HONEYPOT VALIDATION REPORT

**Audit Objective**: Verify whether Cowrie, Dionaea, Conpot, and other configured honeypots are genuinely installed and listening on host interfaces, or whether they operate as simulated abstractions.

---

## 1. INFRASTRUCTURE & CONTAINER STATUS

### Host Environment Inspection
- **Host Operating System**: Microsoft Windows (AMD64).
- **Docker CLI / Engine Status**: **NOT INSTALLED / NOT PRESENT IN SYSTEM PATH**.
  ```powershell
  docker : The term 'docker' is not recognized as the name of a cmdlet, function, script file, or operable program.
  ```
- **Process & Port Inspection**: No active honeypot daemons or listening sockets detected on ports `22`, `2222`, `8080`, `3389`, `5432`, or `445`.

### Database Inventory vs Physical Reality

| Honeypot Identifier | Configured Name | Service Type | DB Port | Container Status (DB) | Physical Process / Port | True Status |
|---|---|---|---|---|---|---|
| `hp-cowrie-ssh` | Cowrie SSH Decoy | `SSH` | 22 | `running` | None listening | **SIMULATED** |
| `hp-dionaea-http` | Dionaea HTTP Decoy | `HTTP` | 8080 | `running` | None listening | **SIMULATED** |
| `hp-conpot-rdp` | RDP Virtual Workstation | `RDP` | 3389 | `running` | None listening | **SIMULATED** |
| `hp-db-decoy` | PostgreSQL Corporate DB Decoy | `Database` | 5432 | `running` | None listening | **SIMULATED** |
| `hp-smb-conpot` | SMB Industrial File Share | `SMB` | 445 | `degraded` | None listening | **SIMULATED** |

---

## 2. HONEYPOT LIFECYCLE MANAGEMENT ANALYSIS

Inspection of `backend/app/routers/honeypots.py` reveals how container management is implemented:

```python
@router.post("/{honeypot_id}/control")
def control_honeypot(honeypot_id: str, req: HoneypotControlRequest):
    conn = get_db_connection()
    cursor = conn.cursor()

    action = req.action.lower()
    new_status = "running" if action in ["start", "restart"] else "stopped"
    health_status = "healthy" if action in ["start", "restart"] else "warning"

    cursor.execute(
        "UPDATE honeypots SET container_status = ?, health_status = ? WHERE id = ?",
        (new_status, health_status, honeypot_id)
    )
    conn.commit()
    conn.close()
```

### Finding
The Start, Stop, and Restart controls in the Honeypot Management view update the `container_status` column in the SQLite `honeypots` table. They do not invoke Docker API sockets (`/var/run/docker.sock` or `npipe:////./pipe/docker_engine`), nor do they spawn native background processes.

---

## 3. EVENT INGESTION MECHANISM

In a live honeypot environment:
1. An attacker opens a TCP connection to port `2222`.
2. The Cowrie daemon emulates an SSH handshake and logs keystrokes to `cowrie.json`.
3. A log shipper (Filebeat / Fluentbit) or Python worker ingests `cowrie.json` into the SOC database.

In SENTINELX's current architecture:
1. Events are injected by calling `/api/cyber-range/simulate` with scenario identifiers (`ssh_bruteforce`, `log4j_jndi_exploit`, `recon_nmap_syn`, `multi_stage_apt`).
2. `backend/app/services/simulator.py` directly executes SQL `INSERT INTO events (...)` with pre-defined adversary payloads, usernames, and MITRE ATT&CK technique IDs.
3. These events persist in SQLite and are served to `/api/events` and the Live Attack Monitoring view.

---

## 4. VERDICT & DISTINCTION

- **Architectural Classification**: **HIGH-FIDELITY EMBEDDED HONEYPOT EMULATOR**.
- **Real Honeypot Daemons**: **SIMULATED**.
- **Assessment**: The system provides an accurate, reproducible simulation of honeypot behavior, telemetry generation, and incident creation without requiring Linux kernel capabilities, Docker installation, or exposing vulnerable network ports on the host. However, it cannot currently capture genuine inbound adversarial traffic from external networks without bridging to live honeypot daemons.
