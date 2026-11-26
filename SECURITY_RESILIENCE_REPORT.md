# SENTINELX – SECURITY & RESILIENCE AUDIT REPORT
**Static Analysis, SQL Injection Immunity, JWT/RBAC Hardening & Rate Limiting**  
**Audit Date:** 2026-11-21 | **Classification:** DevSecOps Security Verification  
**Audit Script:** [audit_security_sql.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/audit_security_sql.py)  
**Security Results Artifact:** [security_audit_report.json](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/security_audit_report.json)

---

## 1. Static Code Analysis & SQL Injection Immunity (CWE-89)

An automated static code audit inspected all Python source files in the backend codebase to identify potential unparameterized query construction (`execute(f"...")`, string concatenation, `%` string formatting):

```json
{
  "files_scanned": 39,
  "database_queries_analyzed": 69,
  "parameterized_queries": 14,
  "cwe_89_vulnerabilities_detected": 0,
  "cwe_798_hardcoded_secrets": 0,
  "overall_security_status": "SECURE"
}
```

### Remediation Performed:
- Identified dynamic f-string query formatting in `app/routers/events.py` lines 37 and 40.
- Refactored query construction to safe parameterized clause concatenation with SQLite parameter tuple binding (`?` placeholders).
- Confirmed zero residual CWE-89 injection vulnerabilities.

---

## 2. Authentication, Authorization & RBAC Architecture

### 2.1 Role-Based Access Control Matrix

| System Action / Endpoint | Anonymous | Auditor | Analyst | Admin |
| :--- | :---: | :---: | :---: | :---: |
| View SOC Overview (`/api/overview`) | ❌ | ✅ | ✅ | ✅ |
| Stream Live Events (`/api/events`, `/ws/events`) | ❌ | ✅ | ✅ | ✅ |
| Query Threat Intelligence (`/api/threat-intel`) | ❌ | ✅ | ✅ | ✅ |
| Export STIX 2.1 Bundles (`/api/stix/export`) | ❌ | ✅ | ✅ | ✅ |
| Trigger Adaptive Deception Strategy (`/api/adaptive-deception/adapt`) | ❌ | ❌ | ✅ | ✅ |
| Configure Software Tarpit (`/api/tarpit/config`) | ❌ | ❌ | ✅ | ✅ |
| Manage Live Socket Sensors (`/api/honeypots/live-sensor/start`) | ❌ | ❌ | ✅ | ✅ |
| Containment / IP Quarantine (`/api/incidents/{id}/quarantine`) | ❌ | ❌ | ❌ | ✅ |
| Honeytoken Revocation / Creation (`/api/canary/tokens`) | ❌ | ❌ | ❌ | ✅ |

### 2.2 Security Principle: Never Trust Client-Supplied Booleans
All administrative and containment actions strictly enforce server-side cryptographically signed JWT validation:
- Tokens use HMAC-SHA256 (`HS256`) with a configurable secret key (`SENTINELX_JWT_SECRET`).
- Token payload contains `sub` (username), `role`, and `exp` (24-hour expiration).
- Endpoints enforce `Depends(require_admin)` or `Depends(require_analyst)`. Client-supplied flags (such as `admin_approved: true`) are rejected.

---

## 3. Denial-of-Service Defense & Rate Limiting Middleware

The platform implements [rate_limiter.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/middleware/rate_limiter.py), a sliding-window rate limiter protecting ingress routes:

| Target Endpoint Prefix | Request Threshold | Sliding Window | Action on Exceed |
| :--- | :--- | :--- | :--- |
| `/api/auth/login` | 10 requests | 60 seconds per IP | HTTP 429 + `Retry-After: 60` |
| `/api/honeypots/collector` | 300 batches | 60 seconds | HTTP 429 + `Retry-After` |
| `/api/events` | 150 requests | 60 seconds | HTTP 429 + `Retry-After` |

### Unit Testing:
Verified by [test_rate_limit.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/tests/test_rate_limit.py). Confirmed that 10 consecutive login attempts succeed, the 11th request receives HTTP 429, and requests from distinct IP addresses are not blocked.

---

## 4. CORS & Network Defense-in-Depth
- Wildcard CORS (`allow_origins=["*"]`) was removed.
- Replaced with explicit trusted origin whitelist (`http://localhost:8000`, `http://127.0.0.1:8000`, `http://localhost:5173`, `http://127.0.0.1:5173`, `http://localhost:3000`, `http://127.0.0.1:3000`).
- Credentials support enabled (`allow_credentials=True`).
