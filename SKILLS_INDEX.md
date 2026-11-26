# SentinelX Agent Skills Library Index

This directory documents the 17 standardized Antigravity agent skills developed for SentinelX. Each skill is located in `.agent/skills/<skill-name>/SKILL.md` and features standard YAML frontmatter for automatic discovery and invocation by the Antigravity agent environment.

---

## Skills Catalogue Matrix

| # | Skill Identifier | Category | Purpose | Status |
|---|---|---|---|---|
| 01 | [`cybersecurity-architecture`](file:///.agent/skills/cybersecurity-architecture/SKILL.md) | Cybersecurity Architecture | Multi-layer defense, network boundaries & honeynet topology | Verified |
| 02 | [`honeypot-engineering`](file:///.agent/skills/honeypot-engineering/SKILL.md) | Honeypot Engineering | Protocol emulators (Cowrie, Dionaea, Conpot) & session recording | Verified |
| 03 | [`python-backend`](file:///.agent/skills/python-backend/SKILL.md) | Python Backend | Concurrency, async loops, typing & clean service architecture | Verified |
| 04 | [`fastapi-development`](file:///.agent/skills/fastapi-development/SKILL.md) | FastAPI | REST APIs, WebSockets, Starlette streaming & Pydantic v2 schemas | Verified |
| 05 | [`react-typescript`](file:///.agent/skills/react-typescript/SKILL.md) | React and TypeScript | Type-safe components, custom hooks & Vite bundling | Verified |
| 06 | [`soc-dashboard-ux`](file:///.agent/skills/soc-dashboard-ux/SKILL.md) | UI/UX Design | Dark-first SOC palette, information density & drawer workflows | Verified |
| 07 | [`ai-ml-threat-detection`](file:///.agent/skills/ai-ml-threat-detection/SKILL.md) | AI/ML Engineering | Anomaly scoring, confusion matrices & Explainable AI (XAI) | Verified |
| 08 | [`threat-intelligence`](file:///.agent/skills/threat-intelligence/SKILL.md) | Threat Intelligence | CTI enrichment (AbuseIPDB, OTX, VT) & objective IOC attribution | Verified |
| 09 | [`mitre-attack-mapping`](file:///.agent/skills/mitre-attack-mapping/SKILL.md) | MITRE ATT&CK | Kill-chain sequencing & technique tagging with underlying evidence | Verified |
| 10 | [`adaptive-deception`](file:///.agent/skills/adaptive-deception/SKILL.md) | Adaptive Deception | 6-stage closed loop, tarpit delay & decoy deployment | Verified |
| 11 | [`digital-forensics`](file:///.agent/skills/digital-forensics/SKILL.md) | Digital Forensics | PCAP extraction, cryptographic hashing & evidence chain of custody | Verified |
| 12 | [`incident-response`](file:///.agent/skills/incident-response/SKILL.md) | Incident Response | Severity classification, containment approvals & JSON/PDF export | Verified |
| 13 | [`docker-security`](file:///.agent/skills/docker-security/SKILL.md) | Docker & DevSecOps | Hardened honeypot containers, read-only FS & capability drops | Verified |
| 14 | [`database-engineering`](file:///.agent/skills/database-engineering/SKILL.md) | Database Engineering | SQLite WAL mode, schema integrity, indexing & retention policies | Verified |
| 15 | [`api-security`](file:///.agent/skills/api-security/SKILL.md) | API Security | OWASP API Top 10 defenses, input validation & admin gates | Verified |
| 16 | [`software-testing`](file:///.agent/skills/software-testing/SKILL.md) | Software Testing | Automated pytest/TestClient suites & regression test harnesses | Verified |
| 17 | [`research-documentation`](file:///.agent/skills/research-documentation/SKILL.md) | Research & Documentation | Architecture Decision Records (ADRs) & project memory maintenance | Verified |

---

## Antigravity Discovery & Loading Behavior

The Antigravity agent runtime discovers workspace skills automatically by inspecting `.agent/skills/*/SKILL.md` or `.agents/skills/*/SKILL.md` from the project repository root.

When an AI development assistant works on a task:
1. It identifies the required skills from the table above or via the SentinelX Skill Builder AI endpoint (`/api/skills/ai-access`).
2. It retrieves the specific `SKILL.md` file using `read_file`.
3. It executes the procedural technical workflow and verifies its changes against the completion checklist before marking the task complete.
