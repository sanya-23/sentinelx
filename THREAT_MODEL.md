# SENTINELX v2.6.0 – FORMAL STRIDE THREAT MODEL

**Target System:** SENTINELX (Autonomous Cyber Deception & SOC Platform)  
**Methodology:** Microsoft STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)  
**Architectural Baseline:** Version 2.6.0 Hardened Release  
**Status:** `ACTIVE_DEFENSIVE_SPECIFICATION`

---

## 1. System Architecture and Trust Boundaries

SentinelX operates across 4 distinct trust zones separated by defined security perimeters:

```
┌────────────────────────────────────────────────────────────────────────┐
│ ZONE 0: UNTRUSTED EXTERNAL INTERNET                                    │
│ - Adversarial Botnets, Automated Scanners, Red-Team Operators          │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ [Trust Boundary 1: Perimeter Firewall]
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│ ZONE 1: HONEYNET DMZ (SEMI-TRUSTED / EXPOSED)                          │
│ - Standalone Physical Decoy Sockets (SSH 2222, HTTP 8088, FTP 2121)    │
│ - Docker Decoy Containers (Cowrie, Dionaea - Non-root, Read-only)      │
│ - Canary Honeytokens & Web Beacon Endpoints                            │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ [Trust Boundary 2: Backend API Gateway]
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│ ZONE 2: SENTINELX CORE BACKEND (TRUSTED)                               │
│ - FastAPI REST Application & JWT/RBAC Verification                     │
│ - Rate Limiting & Proxy IP Extraction Middleware                       │
│ - Scikit-Learn TF-IDF + Random Forest Pipeline (.joblib)               │
│ - Adaptive Deception OODA Engine & STIX 2.1 Exporter                   │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ [Trust Boundary 3: Local Storage / UI]
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│ ZONE 3: SOC OPERATIONS & PERSISTENCE (RESTRICTED)                      │
│ - SQLite Database (WAL Mode, Parameterized Queries)                    │
│ - Authenticated SOC Frontend Console (React 19, Strict CORS)           │
│ - Authenticated WebSocket Live Stream (/ws/events?token=<jwt>)         │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 2. STRIDE Threat Assessment & Mitigation Matrix

### S – Spoofing (Identity & Attribution)
| Threat ID | Threat Scenario | Impact | Implemented Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- |
| **S-01** | Attacker spoofs `X-Forwarded-For` header to bypass rate limits or attribute attacks to innocent third parties. | High | In `rate_limiter.py`, `get_client_ip()` strictly ignores `X-Forwarded-For` unless direct request origin is in `TRUSTED_PROXIES` (`127.0.0.1`, `::1`). | [test_rate_limit.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/tests/test_rate_limit.py) |
| **S-02** | Unauthenticated actor crafts counterfeit JWT tokens to impersonate SOC Administrator. | Critical | Tokens signed using HMAC-SHA256 with strong server secret (`JWT_SECRET`). Signature and expiration validated on every protected API call. | [test_security.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/tests/test_security.py) |

### T – Tampering (Data & Integrity)
| Threat ID | Threat Scenario | Impact | Implemented Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- |
| **T-01** | Attacker injects SQL syntax into honeypot payloads to drop or corrupt `events` table (CWE-89). | Critical | 100% of SQLite database queries in `backend/app` use parameterized queries (`?`). Zero unescaped string formatting. | [test_reliability_degradation.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/test_reliability_degradation.py) |
| **T-02** | Malicious actor modifies ML `.joblib` model artifact to force threat misclassification. | High | Model loaded from restricted directory; checksum validation; fallback to deterministic heuristic baseline if artifact is altered. | [test_ml_model.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/tests/test_ml_model.py) |

### R – Repudiation (Audit & Traceability)
| Threat ID | Threat Scenario | Impact | Implemented Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- |
| **R-01** | Compromised admin denies executing unauthorized host containment action. | Medium | Containment actions log username, timestamp, targeted IP, and containment status to persistent database tables. | [test_security.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/tests/test_security.py) |
| **R-02** | Telemetry source ambiguity (cannot distinguish real from simulated events). | Medium | Every event row carries immutable `collection_tier` tag (`LIVE_SENSOR`, `LIVE_HONEYPOT`, `SIMULATED_EVENT`, etc.). | [LiveAttackMonitoring.tsx](file:///C:/Users/Debjit/Desktop/sanya%20project/frontend/src/views/LiveAttackMonitoring.tsx) |

### I – Information Disclosure (Confidentiality)
| Threat ID | Threat Scenario | Impact | Implemented Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- |
| **I-01** | Unauthorized local client connects to WebSocket `/ws/events` to eavesdrop on live SOC alerts. | High | Endpoint `/ws/events` validates JWT token. Connections with missing or invalid tokens are closed with code `1008`. | [test_websocket.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/tests/test_websocket.py) |
| **I-02** | Cross-Origin resource theft via malicious web page in analyst browser. | Medium | CORS configured with explicit allowed origins list; wildcard `*` disallowed. | [test_security.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/tests/test_security.py) |

### D – Denial of Service (Availability)
| Threat ID | Threat Scenario | Impact | Implemented Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- |
| **D-01** | Attacker floods login endpoint with automated password guesses. | High | Sliding-window `InMemoryRateLimiter` restricts IP to 10 attempts per minute. Excess requests rejected with HTTP 429. | [test_rate_limit.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/tests/test_rate_limit.py) |
| **D-02** | Attacker sends malformed UTF-8 surrogates to crash collector sidecar. | Medium | Added `sanitize_utf8()` to clean invalid surrogates and lone bytes without crashing. | [test_reliability_degradation.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/test_reliability_degradation.py) |

### E – Elevation of Privilege (Authorization)
| Threat ID | Threat Scenario | Impact | Implemented Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- |
| **E-01** | Tier-1 Viewer or Tier-2 Analyst executes containment action by passing `admin_approved: true`. | Critical | Server enforces `current_user["role"] == "admin"`. Client-supplied boolean is never trusted without admin token. | [test_security.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/tests/test_security.py) |
| **E-02** | Honeypot container breakout onto host operating system. | Critical | Honeynet container manifest drops all capabilities (`cap_drop: ALL`), enforces `no-new-privileges`, and uses read-only filesystem. | [deploy/docker-compose.honeynet.yml](file:///C:/Users/Debjit/Desktop/sanya%20project/deploy/docker-compose.honeynet.yml) |
