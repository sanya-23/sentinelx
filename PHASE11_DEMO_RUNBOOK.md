# SENTINELX Phase 11: Production Demonstration Runbook
**Document ID:** `SENTINELX-PHASE11-RUNBOOK-001`  
**Execution Date:** `2026-11-26`  
**Audience:** Technical Auditors, Peer Reviewers, SOC Evaluators  
**Platform Version:** `v2.8.0-ENTERPRISE-PHASE10-VERIFIED`

---

## 1. Prerequisites & Environment Setup

- **Python Runtime:** Python 3.11+ (Evaluated on Python 3.13)
- **Node.js Runtime:** Node.js v18+ (Evaluated with npm)
- **Target OS:** Windows 10/11 or Ubuntu Linux 22.04/24.04 LTS
- **Network Boundaries:** Local loopback (`127.0.0.1` / `localhost`)

---

## 2. Step-by-Step Live Demonstration Execution

### Terminal 1: Backend API & Deception Mesh Startup
```powershell
# Navigate to backend directory
cd "C:\Users\Debjit\Desktop\sanya project\backend"

# Launch FastAPI ASGI server on port 8000
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
*Expected Output:*
```
INFO:     Started server process [PID]
INFO:     Waiting for application startup.
INFO:     Application startup complete.
INFO:     Uvicorn running on http://127.0.0.1:8000 (Press CTRL+C to quit)
```

### Terminal 2: Frontend SOC Dashboard Startup
```powershell
# Navigate to frontend directory
cd "C:\Users\Debjit\Desktop\sanya project\frontend"

# Launch Vite development server
npm run dev
```
*Expected Output:*
```
  VITE v5.4.19  ready in 320 ms
  ➜  Local:   http://localhost:5173/
  ➜  Network: use --host to expose
```

### Terminal 3: Deterministic Demonstration Script
```powershell
# Execute automated end-to-end simulation
cd "C:\Users\Debjit\Desktop\sanya project"
python backend/scripts/run_phase11_local_demo.py
```

---

## 3. Web UI Verification Points

1. Open `http://localhost:5173/` in a web browser.
2. Log in using demo credentials (`admin` / `admin`).
3. Navigate to **Adaptive Deception Centre** (`/adaptive-deception`) to view live closed-loop OODA stages.
4. Navigate to **Live Attack Monitoring** (`/events`) to view the newly ingested Log4Shell event.
5. Navigate to **Attack Journey** (`/attack-journey`) to inspect the MITRE kill-chain progression.

---

## 4. Fallback Demonstration (Recorded Evidence)

If live execution is unavailable, technical evaluators can inspect pre-recorded cryptographic evidence:
- **EADL Decision Traces:** `experiments/results/phase10/phase10_eadl_decisions.json`
- **End-to-End Run Log:** `experiments/results/phase11/demo_run_log.json`
- **Recorded Attack Scenarios:** `backend/app/routers/attack_journey.py`

---

## 5. Teardown & Cleanup

```powershell
# Stop backend and frontend processes using CTRL+C in Terminals 1 and 2
# Clean up temporary SQLite test state if needed
```

**Auditor Sign-off:** Lead Software Architect & DevSecOps Lead
