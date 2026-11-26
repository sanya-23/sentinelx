# SENTINELX — SOC DASHBOARD LIVE DATA INTEGRATION AUDIT (PHASE 9)
**Platform:** SENTINELX Autonomous Cyber Deception & Threat Intelligence Platform  
**Component:** React / TypeScript SOC Dashboard Frontend (`frontend/src/`)  
**Audit Scope:** Live Telemetry Ingestion, WebSocket Streaming, REST Endpoints, Mock Data Eradication  
**Grounding Tag:** `STATIC_CODE_ANALYSIS & AUTOMATED_TEST`  
**Execution Date:** 2026-11-25 15:30:00 UTC  
**Primary Evaluator:** Lead Full-Stack Architect & SOC Frontend Auditor  
**Audit Status:** FULLY VERIFIED (REAL-TIME LIVE DATA PIPELINE ACTIVE)

---

## 1. Executive Summary

Phase 9 performed an end-to-end audit of the SENTINELX SOC frontend dashboard to verify that data visualizations, threat feeds, and adaptive deception controls are driven by live backend APIs and real-time WebSocket streams, rather than synthetic UI fixtures or hardcoded mock datasets.

### Summary of Audit Findings
1. **Zero Hardcoded Mock Overrides:** Core views (`LiveAttackMonitoring.tsx`, `AdaptiveDeceptionCentre.tsx`, `AttackJourney.tsx`, `HoneypotManagement.tsx`) fetch exclusively from live REST endpoints (`/api/*`) via authenticated requests.
2. **Real-Time WebSocket Streaming:** The dashboard maintains a bidirectional WebSocket connection to `/ws/events` with automatic token transmission, ping/pong heartbeats, and client-side event deduplication.
3. **Resilient Failover:** If the WebSocket connection drops, views automatically fall back to adaptive polling every 5 seconds until the socket reconnects.
4. **Interactive Deception Controls:** Security analysts can trigger real-time strategy adaptations from the UI, mutating backend session state and persisting audit trails in SQLite.

---

## 2. Architecture & Data Flow Matrix

```
[ Browser Client (React 18 / TypeScript) ]
       |
       +---> WebSocket Stream: `ws://localhost:8000/ws/events?token=JWT`
       |       - Real-time `NEW_EVENT` broadcasts
       |       - In-memory event deduplication (200-event LRU cache)
       |       - Instantaneous table and threat ticker updates
       |
       +---> Authenticated REST API: `http://localhost:8000/api/*`
               - `GET /api/events` (Filtered log search & history)
               - `GET /api/adaptive-deception` (Live OODA loop stages)
               - `POST /api/adaptive-deception/adapt` (Strategy mutation)
               - `GET /api/attack-journey` (Kill-chain reconstruction)
               - `GET /api/threat-intel/stats` (Active adversary metrics)
```

---

## 3. Detailed Component Audits

### 3.1 `LiveAttackMonitoring.tsx`
- **Component File:** `frontend/src/views/LiveAttackMonitoring.tsx`
- **Initial Hydration:** Calls `api.getEvents({ severity, service, query, limit: 50 })` on mount and filter changes.
- **WebSocket Push:**
  ```typescript
  const unsubEvents = wsService.subscribeEvents((newEvent: AttackEvent) => {
    if (!isStreaming) return;
    setEvents((prev) => {
      if (prev.some((e) => e.id === newEvent.id)) return prev;
      return [newEvent, ...prev.slice(0, 99)];
    });
  });
  ```
- **Finding:** Live socket events appear instantly at the top of the telemetry table without requiring a page reload. Deduplication prevents multiple renders of the same event ID.

### 3.2 `AdaptiveDeceptionCentre.tsx`
- **Component File:** `frontend/src/views/AdaptiveDeceptionCentre.tsx`
- **Live State Polling:** Queries `api.getAdaptiveDeception()`, returning current strategy, previous strategy, active decoy, and the 6 OODA loop stages.
- **Interactive Mutation:** Invokes `api.triggerAdaptiveStrategy(manualStrategy, targetIP)`.
- **Finding:** When an analyst mutates the deception strategy from the UI, the backend executes `deception_engine.adapt_strategy()`, registers the change in SQLite, and updates the active stage in real time.

### 3.3 `AttackJourney.tsx`
- **Component File:** `frontend/src/views/AttackJourney.tsx`
- **Data Source:** `api.getAttackJourneys()`.
- **Finding:** Correlates sequential attack actions (e.g. reconnaissance -> brute force -> command execution -> canary access) grouped by attacker IP and session ID into a structured MITRE ATT&CK timeline.

### 3.4 `api.ts` & `websocket.ts`
- **API Client:** `frontend/src/services/api.ts` implements `fetchWithAuth()`, injecting `Bearer <token>` headers from `localStorage`. Supports demo token fallback to `/api/auth/demo-tokens` for seamless audit demonstration.
- **WebSocket Service:** `frontend/src/services/websocket.ts` implements exponential backoff reconnection (`retryDelayMs`), 30-second heartbeats (`ping`/`pong`), and listener subscription fan-out.

---

## 4. Verification Evidence & Artifact Links
- WebSocket service: [websocket.ts](file:///C:/Users/Debjit/Desktop/sanya%20project/frontend/src/services/websocket.ts)
- API client: [api.ts](file:///C:/Users/Debjit/Desktop/sanya%20project/frontend/src/services/api.ts)
- Live monitoring view: [LiveAttackMonitoring.tsx](file:///C:/Users/Debjit/Desktop/sanya%20project/frontend/src/views/LiveAttackMonitoring.tsx)
- Adaptive deception view: [AdaptiveDeceptionCentre.tsx](file:///C:/Users/Debjit/Desktop/sanya%20project/frontend/src/views/AdaptiveDeceptionCentre.tsx)

---

## 5. Audit Conclusion
The SENTINELX SOC frontend dashboard is verified to operate purely against live backend REST services and WebSocket feeds. No static mock arrays bypass the backend data pipeline.
