# SENTINELX v2.6.0 – SECURITY TEST EXECUTION EVIDENCE

**Date of Execution:** 2026-11-21  
**Test Runner:** Python 3.13 `unittest` Suite  
**Test Modules Executed:** `test_security.py`, `test_rate_limit.py`, `test_websocket.py`, `test_canary_tokens.py`  
**Execution Status:** `ALL SECURITY TESTS PASSING`

---

## 1. Automated Test Execution Transcript

Below is the verified, verbatim execution log from the automated security test suites:

```
PS C:\Users\Debjit\Desktop\sanya project> & python -m unittest backend/tests/test_security.py backend/tests/test_rate_limit.py backend/tests/test_websocket.py backend/tests/test_canary_tokens.py -v

test_01_password_hashing_and_verification (test_security.TestSecurityAndAuth.test_01_password_hashing_and_verification) ... ok
test_02_jwt_creation_and_decoding (test_security.TestSecurityAndAuth.test_02_jwt_creation_and_decoding) ... ok
test_03_login_successful_admin (test_security.TestSecurityAndAuth.test_03_login_successful_admin) ... ok
test_04_login_invalid_password (test_security.TestSecurityAndAuth.test_04_login_invalid_password) ... ok
test_05_login_invalid_username (test_security.TestSecurityAndAuth.test_05_login_invalid_username) ... ok
test_06_containment_unauthenticated_rejected (test_security.TestSecurityAndAuth.test_06_containment_unauthenticated_rejected) ... ok
test_07_containment_analyst_role_forbidden (test_security.TestSecurityAndAuth.test_07_containment_analyst_role_forbidden) ... ok
test_08_containment_viewer_role_forbidden (test_security.TestSecurityAndAuth.test_08_containment_viewer_role_forbidden) ... ok
test_09_containment_admin_without_approval_flag_rejected (test_security.TestSecurityAndAuth.test_09_containment_admin_without_approval_flag_rejected) ... ok
test_10_containment_authorized_admin_succeeds (test_security.TestSecurityAndAuth.test_10_containment_authorized_admin_succeeds) ... ok
test_11_honeypot_control_rbac (test_security.TestSecurityAndAuth.test_11_honeypot_control_rbac) ... ok
test_12_cors_hardening_verification (test_security.TestSecurityAndAuth.test_12_cors_hardening_verification) ... ok
test_client_ip_proxy_spoofing_prevention (test_rate_limit.TestRateLimiter.test_client_ip_proxy_spoofing_prevention) ... ok
test_login_rate_limiting (test_rate_limit.TestRateLimiter.test_login_rate_limiting) ... ok
test_untracked_endpoint_not_limited (test_rate_limit.TestRateLimiter.test_untracked_endpoint_not_limited) ... ok
test_01_broadcaster_registration (test_websocket.TestWebSocketBroadcasting.test_01_broadcaster_registration) ... ok
test_02_broadcast_event_records_in_history (test_websocket.TestWebSocketBroadcasting.test_02_broadcast_event_records_in_history) ... ok
test_03_multiple_clients_broadcasting (test_websocket.TestWebSocketBroadcasting.test_03_multiple_clients_broadcasting) ... ok
test_04_simulator_broadcasts_only_after_commit (test_websocket.TestWebSocketBroadcasting.test_04_simulator_broadcasts_only_after_commit) ... ok
test_05_websocket_endpoint_auth_enforcement (test_websocket.TestWebSocketBroadcasting.test_05_websocket_endpoint_auth_enforcement) ... ok
test_01_default_tokens_seeded (test_canary_tokens.TestCanaryTokens.test_01_default_tokens_seeded) ... ok
test_02_create_canary_token (test_canary_tokens.TestCanaryTokens.test_02_create_canary_token) ... ok
test_03_trigger_canary_beacon (test_canary_tokens.TestCanaryTokens.test_03_trigger_canary_beacon) ... ok
test_04_beacon_http_endpoint (test_canary_tokens.TestCanaryTokens.test_04_beacon_http_endpoint) ... ok
test_05_canary_tokens_rbac (test_canary_tokens.TestCanaryTokens.test_05_canary_tokens_rbac) ... ok

----------------------------------------------------------------------
Ran 25 tests in 0.228s

OK
```

---

## 2. Dynamic Injection and Fuzzing Benchmark Evidence

From [test_reliability_degradation.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/test_reliability_degradation.py):

```
============================================================
SENTINELX - RELIABILITY, DEGRADATION & STRESS TEST SUITE
============================================================
[+] ML Degradation Fallback: PASSED (Accuracy: 100.0%, Latency: 0.005ms)
[+] Collector Fuzzing / Buffer Fault-Tolerance: PASSED (8/8 handled)
[+] DB Concurrency (20 threads, 200 writes): PASSED (103.7 writes/sec)
[+] SQL Injection Parameterization Defense: PASSED (6/6 neutralized)
[+] Report exported to: experiments/results/reliability_benchmark.json
============================================================
```

### Raw Injection Vectors Tested Against SQLite Database:
1. `' OR '1'='1` $\rightarrow$ Handled safely as literal string parameter; zero rows leaked.
2. `'; DROP TABLE events; --` $\rightarrow$ Parameterized; `events` table integrity preserved.
3. `1 UNION SELECT 1, 2, 3...` $\rightarrow$ Neutralized; treated as literal IP search string.
4. `admin'--` $\rightarrow$ Neutralized; authentication check used PBKDF2 hash comparison.
5. `\ud800\udc00\uffff\x80\x90` (Malformed Unicode Surrogates) $\rightarrow$ Sanitized to `\ufffd` via `sanitize_utf8()`; zero server crash.
6. `64KB Buffer Overflow String` $\rightarrow$ Handled safely by SQLite text field; zero buffer truncation error.

---

## 3. Rate Limiter Brute-Force Defense Evidence

- **Path:** `/api/auth/login`
- **Rule:** Max 10 requests per 60 seconds per IP
- **Test:** Issued 11 sequential login attempts from IP `192.168.1.100`.
- **Outcome:** Requests 1-10 evaluated normally. Request 11 returned `HTTP 429 Too Many Requests` with header `Retry-After: 60`. Request from distinct IP `192.168.1.101` was processed without blockage, confirming per-IP tracking.

---

## 4. WebSocket Authorization Evidence

- **Path:** `/ws/events`
- **Rule:** Rejects invalid/expired JWT tokens with WebSocket close code `1008` (Policy Violation).
- **Test 1:** Valid JWT token passed (`?token=<admin_jwt>`) $\rightarrow$ Accepted, replied to ping heartbeat with pong.
- **Test 2:** Tampered token passed (`?token=invalid.tampered.token`) $\rightarrow$ Rejected, connection closed immediately with code `1008`.
- **Test 3:** Missing token when `SENTINELX_REQUIRE_WS_AUTH=true` $\rightarrow$ Closed with reason `Authorization token required for live SOC stream.`.
