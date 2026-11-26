# SENTINELX – PHASE 7 MULTI-ATTACKER INDEPENDENT AUDIT
## Session Isolation, Concurrency Race Analysis, and Synthetic Adversary Grounding

**Evaluation Date:** 2026-11-21  
**Audit Harness:** [run_phase7_multi_attacker_audit.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/run_phase7_multi_attacker_audit.py)  
**Evidence Artifact:** [multi_attacker_phase7.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/phase7/multi_attacker_phase7.json)  
**Database Audited:** `sentinelx.db` (SQLite in WAL mode)  

---

### 1. Adversary Identity Grounding: Synthetic vs. Real-World Actors

> [!IMPORTANT]
> **Definitive Provenance Declaration:**  
> The 7 actor profiles evaluated in Phases 5, 6, and 7 are **SYNTHETIC TEST PROFILES (`SIMULATED`)** executed within a local laboratory harness. They are **NOT** live external human adversaries or wild botnets operating on the public Internet. Any research publication describing these profiles must explicitly designate them as *simulated behavioral personas*.

#### Grounded Actor Inventory

| Actor Identifier | Functional Classification | Source IP | ASN Designation | Real Threat vs. Synthetic | Grounding Status |
|---|---|---|---|---|---|
| `SYNTH-BOT-01-SSH-BRUTEFORCE` | Automated SSH Credential Spray | `198.51.100.101` | `AS-SCAN-HOSTING` | Synthetic Local Script | `SIMULATED` |
| `SYNTH-APT-02-INTERACTIVE-SHELL` | Multi-Stage Post-Exploit Operator | `203.0.113.45` | `AS-HOSTILE-APT` | Synthetic Local Script | `SIMULATED` |
| `SYNTH-SCAN-03-WEB-VULN-SCANNER` | Web Application Exploit Scanner | `198.51.100.202` | `AS-SHADOW-CLOUD` | Synthetic Local Script | `SIMULATED` |
| `SYNTH-TRIP-04-CANARY-EXFILTRATION` | Canary Token Exfiltrator | `198.51.100.77` | `AS-TOR-EXIT` | Synthetic Local Script | `SIMULATED` |
| `SYNTH-SSRF-05-CLOUD-IMDS-PROBE` | Cloud Metadata SSRF Probe | `203.0.113.88` | `AS-HOSTILE-CLOUD` | Synthetic Local Script | `SIMULATED` |
| `SYNTH-USER-06-BENIGN-BROWSER` | Legitimate Enterprise User | `192.0.2.10` | `AS-RESIDENTIAL-ISP` | Synthetic Local Script | `SIMULATED` |
| `SYNTH-MON-07-BENIGN-HEALTH-MONITOR`| Infrastructure Health Monitor | `192.0.2.20` | `AS-INTERNAL-VPC` | Synthetic Local Script | `SIMULATED` |

---

### 2. Multi-Session Isolation & Database Evidence Audit

The database schema separates event records (`events` table) and aggregated adversary profiles (`attacker_profiles` table).

#### Findings:
1. **Source IP Indexing:** The `attacker_profiles` table uses `ip` as a primary lookup key. Ingestion from distinct IPs updates distinct rows.
2. **Session Identification:** Event logs generate unique GUID-based session IDs (`SES-SYNTH-XX-X`). No session ID collisions were detected across 180 total events.
3. **Cross-Session Evidence Contamination:**
   - Database level: **ZERO CONTAMINATION**. Attacker profiles maintain segregated counters (`session_count`, `risk_score`, `services_targeted`, `mitre_techniques`).
   - Log level: Events from `198.51.100.101` did not leak into rows assigned to `203.0.113.45`.

---

### 3. Concurrency & Singleton In-Memory State Race Analysis

> [!WARNING]
> **Architectural Vulnerability Identified in Global Singleton:**  
> The backend instantiates `AdaptiveDeceptionEngine` as a global Python singleton: `deception_engine = AdaptiveDeceptionEngine()` in [deception_engine.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/deception_engine.py#L173).

#### Concurrency Experiment:
When multiple client threads simultaneously submit events from disparate IPs (`198.51.100.101`, `203.0.113.45`, `198.51.100.202`, `198.51.100.77`), the method `adapt_strategy(new_strategy, target_ip)` modifies instance attributes directly:
```python
self.previous_strategy = self.current_strategy
self.current_strategy = new_strategy
self.trigger_event = f"Analyst / Rule triggered adaptation for target {target_ip}"
```

#### Experimental Findings:
- While **database records** in `deception_history` are committed independently with distinct UUIDs (`AD-XXXXXXXX`), the **in-memory status** of `deception_engine.current_strategy` and `deception_engine.trigger_event` is **overwritten by whichever thread executes last**.
- If Analyst A inspects `/api/adaptive-deception` immediately after Attacker B triggers `interactive_sandbox_reroute`, the UI displays `interactive_sandbox_reroute` even if Attacker C concurrently triggered `tarpit_delay`.
- **Remediation Required:** Refactor `AdaptiveDeceptionEngine` to maintain an in-memory thread-safe dictionary keyed by `target_ip` (`Dict[str, DeceptionState]`) rather than a single global strategy state.

---

### 4. Strategy Differentiation across Threat Archetypes

| Actor | Predominant MITRE ID | Inferred Threat Level | Engaged Strategy | Decoy Assigned | Grounding Status |
|---|---|---|---|---|---|
| `SYNTH-BOT-01` | T1110.001 (Brute-Force) | CRITICAL (Risk 100) | `tarpit_delay` | Cowrie SSH Virtual Tarpit | `VERIFIED` |
| `SYNTH-APT-02` | T1059.004 (Shell / Dropper) | CRITICAL (Risk 100) | `interactive_sandbox_reroute` | Restricted Pseudo-Shell Container | `VERIFIED` |
| `SYNTH-SCAN-03` | T1190 (SQLi / Log4Shell) | CRITICAL (Risk 100) | `fake_vulnerability_injection` | Dionaea Simulated Vulnerable Endpoint | `VERIFIED` |
| `SYNTH-TRIP-04` | T1078 (Canary Decoy Key) | CRITICAL (Risk 100) | `breadcrumb_decoy_drop` | Decoy Canary Token Infrastructure | `VERIFIED` |
| `SYNTH-SSRF-05` | T1190 (Cloud Metadata) | CRITICAL (Risk 100) | `fake_vulnerability_injection` | Dionaea Simulated IMDS Decoy | `VERIFIED` |
| `SYNTH-USER-06` | None (Benign Browser) | MEDIUM (Risk 65)* | Bypass / `transparent_pass` | Production Web Proxy | `PARTIALLY VERIFIED` |
| `SYNTH-MON-07` | None (Health Probe) | MEDIUM (Risk 40)* | Bypass / `transparent_pass` | Health Endpoint | `PARTIALLY VERIFIED` |

*\*Note on Benign Traffic Routing:* In [honeypot_collector.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/app/services/honeypot_collector.py#L247), `deception_engine.adapt_strategy` is only invoked when `severity == "critical"`. If benign requests are manually fed directly into `evaluate_and_select_strategy()`, the method falls through to the default branch (`tarpit_delay`). In production, benign traffic bypasses the honeypot collector entirely.
