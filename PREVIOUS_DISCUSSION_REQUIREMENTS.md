# SentinelX – Previous Discussion Requirements & Project Continuity

This document tracks and preserves the foundational specifications and technical agreements established during earlier SentinelX architectural planning sessions.

> [!NOTE]
> **Continuity Notice**: This document summarizes the agreed technical requirements established prior to the current implementation cycle. No assumptions are made regarding automatic access to external chat threads, and all requirements are recorded explicitly below.

---

## 1. Original Core Requirements

1. **Multi-Layer Honeypot Architecture**:
   - Deployment of diverse decoy services spanning SSH (Cowrie emulation), HTTP (Dionaea / Tomcat web decoys), RDP (Virtual Workstations), Database (PostgreSQL / Redis canary instances), and Industrial/SMB file shares.
   - Decoys must isolate adversarial traffic and emulate believable application responses.

2. **AI-Based Attacker Profiling**:
   - Heuristic behavioral tracking mapping IP infrastructure, session volume, credential spray attempts, and executed command toolchains.
   - Risk scoring algorithm (0-100) based on attack velocity and target sensitivity.
   - Strict adherence to infrastructure-only attribution (no unwarranted claims of personal human identity).

3. **Explainable ML Threat Detection**:
   - Application of statistical and machine learning models (Random Forest, Isolation Forest) to detect zero-day anomalies and classify attack payloads.
   - Transparent Explainable AI (XAI) feature attribution (entropy, burst velocity, TCP window characteristics) to prevent black-box alert fatigue.

4. **Evidence-Driven Adaptive Deception Loop**:
   - Closed-loop autonomous control cycle:
     `OBSERVED EVENT -> BEHAVIOUR ANALYSIS -> DECISION ENGINE -> STRATEGY SELECTION -> DECOY DEPLOYMENT -> OUTCOME EVALUATION`.
   - Strategies including Tarpit Delay, Fake Vulnerability Injection, Breadcrumb Decoy Drops, and Interactive Sandbox Rerouting.

5. **Attack Journey Reconstruction**:
   - Chronological visualization correlating multi-stage attacker actions into an end-to-end tactical kill-chain.
   - Every journey milestone must provide direct drill-down into underlying raw evidence payloads.

6. **MITRE ATT&CK Mapping**:
   - Direct tagging of observed exploits, probes, and terminal inputs with standard ATT&CK Technique IDs (e.g. T1110.001, T1190, T1059.004).

7. **Threat Intelligence Integration**:
   - Cross-feed enrichment against external CTI databases (AlienVault OTX, AbuseIPDB, VirusTotal).
   - Geographic origin distribution and reputation tracking.

8. **Automated Forensic Investigation**:
   - Immutable packet capture preservation, payload carving, and cryptographic SHA-256 hashing.

9. **Safe Containment**:
   - Disruptive response capabilities (IP isolation, subnet drop, token revocation) gated by mandatory Administrator Approval to prevent accidental denial-of-service.

10. **Controlled Cyber-Range Simulation**:
    - Safe, in-memory synthetic attack generator to test honeypots, models, and deception loops on-demand.

---

## 2. Newly Added Requirements (Current Phase)

11. **Enterprise-Grade Cybersecurity SOC UI/UX**:
    - Dark-first operations palette (`#080D18`, `#101827`, `#141F30`, `#1A273A`, `#38BDF8`, `#8B5CF6`).
    - Persistent application shell with a 13-item collapsible sidebar.
    - Top navigation bar featuring real vs demonstration data indicators and environment switching (Production SOC vs Cyber Range Lab).
    - 6 Top KPI cards with trend sparklines and comparison deltas.

12. **Project Skill Builder & Skill Access System**:
    - 17 Antigravity agent skills in `.agent/skills/` with valid YAML frontmatter and standard schemas.
    - Interactive SOC Skill Builder view with category filters, dependency hierarchy visualizer, Markdown export, and AI assistant skill query interface.

13. **Persistent Markdown Project Memory**:
    - Dedicated `project_memory/` directory maintaining: `PROJECT_MEMORY.md`, `DEVELOPMENT_HISTORY.md`, `CHANGELOG.md`, `ARCHITECTURE_DECISIONS.md`, `FEATURE_STATUS.md`, `KNOWN_ISSUES.md`, `NEXT_STEPS.md`, and `TEST_HISTORY.md`.
    - Continuous operational handover log in `process_memory.md`.

---

## 3. Implementation Status Summary

### Implemented & Verified Requirements:
- [x] Multi-layer honeypot fleet models and lifecycle management endpoints (`/api/honeypots`).
- [x] AI attacker profiling with risk scoring and credential capture (`/api/attackers`).
- [x] Explainable ML detection with confusion matrix and SHAP feature weights (`/api/detection`).
- [x] Evidence-Driven Adaptive Deception 6-stage loop and audit history (`/api/adaptive-deception`).
- [x] Interactive Attack Journey reconstruction with MITRE ATT&CK mapping (`/api/attack-journey`).
- [x] Threat intelligence aggregation and CTI enrichment status (`/api/threat-intel`).
- [x] Incident investigation workspace with admin-approved containment and JSON/PDF export (`/api/incidents`).
- [x] Controlled Cyber Range simulation launcher (`/api/cyber-range`).
- [x] Enterprise SOC UI/UX with dark-first theme, responsive shell, and 12 connected views.
- [x] Project Skill Builder web interface and 17 Antigravity skills in `.agent/skills/`.
- [x] Persistent Markdown project memory files in `project_memory/` and `process_memory.md`.

### Pending / Future Backlog Requirements:
- [ ] Direct kernel namespace container binding via live Docker daemon socket.
- [ ] Rollup manual chunk code-splitting for vendor frontend bundles.
- [ ] Streaming MISP/TAXII 2.1 protocol connector.
