# SENTINELX – Scientific and Operational Research Limitations
**Phase 5 External Independent Validation and Critical Academic Review**
**Document Version:** 1.0.0 | **Date:** 2026-11-21 | **Classification:** Academic Audit & Limitations

---

## 1. Introduction

Scientific integrity demands candid disclosure of research boundaries, experimental constraints, and architectural trade-offs. This document outlines the technical and methodological limitations of **SENTINELX v2.6.0**, framing areas where experimental assumptions apply and delineating requirements for subsequent production iterations.

---

## 2. Dataset Scale and Representation Limitations

1. **Modest Sample Volume (224 Samples Total):**
   - The verified dataset consists of 103 core samples and 121 out-of-distribution (OOD) samples. While strict deduplication (character 3-gram Jaccard filtering at $J \le 0.88$) was enforced to eliminate synthetic clone leakage, the overall volume is smaller than massive network intrusion datasets (such as CIC-IDS2017 or UNSW-NB15).
   - *Implication:* While sufficient for evaluating Random Forest text feature extraction on targeted protocol payloads, deep neural network architectures would require thousands of additional samples to prevent overfitting.
2. **Protocol Scope:**
   - Evaluated telemetry is concentrated across SSH, Telnet, HTTP/HTTPS, SMB, MySQL, and generic TCP payloads. Non-standard industrial control systems (Modbus, DNP3) and complex binary protocols (RPC over SMB, Kerberos tickets) are not yet represented in the dataset.
3. **Synthetic Attack Sequence Generation:**
   - Multi-attacker evaluation was conducted using Monte Carlo simulated interaction sequences based on real honeypot logs rather than unconstrained live human red-team campaigns. Consequently, highly unpredictable human adversary behaviors (such as out-of-band social engineering or side-channel reconnaissance) are outside the model's empirical validation scope.

---

## 3. Machine Learning and Feature Engineering Limitations

1. **TF-IDF Vocabulary Bounding:**
   - The feature extraction pipeline projects text into a 250-dimensional TF-IDF space. While this provides exceptionally low inference latency ($< 0.5 ms$) and resilience against high-frequency keywords, it is susceptible to adversarial evasion techniques such as whitespace insertion, variable obfuscation, or high-entropy base64 encoding that dilute n-gram frequencies.
2. **Absence of Sequence-Aware Deep Learning:**
   - The current threat detector uses an ensemble of decision trees (`RandomForestClassifier`) rather than sequence-aware models (e.g., Transformer, Bi-LSTM, or Temporal Graph Networks). Consequently, the ML classifier evaluates payload instances without endogenous temporal attention to multi-step request sequences. Sequential context is handled externally by the rule-driven state engine rather than within the ML model itself.
3. **Zero-Day Generalization Drop:**
   - As documented in the Grouped Cross-Validation audit, when evaluated on completely novel attack families using `StratifiedGroupKFold`, cross-family generalization drops to $67.47\% \pm 29.34\%$ F1 score. This reflects the fundamental reality that novel exploits introducing entirely unseen syntax cannot be reliably identified by vocabulary-based models without continuous retraining.

---

## 4. Architectural and Infrastructure Limitations

1. **Host Execution Context (Windows Sandbox):**
   - The current validation host operates under Windows 11 without a native Docker CLI engine. As a result, live Docker Compose honeynet containers were validated via manifest syntax auditing, network topology verification, and simulated sidecar streaming rather than live container runtime execution on the development host. Live container execution is classified as:
     - `VERIFIED ON LINUX MANIFEST SPECIFICATION`
     - `NOT TESTABLE ON CURRENT HOST (WINDOWS SANDBOX WITHOUT DOCKER CLI)`
2. **Single-Node Database Concurrency:**
   - Telemetry and incident states are persisted to an embedded SQLite database using WAL mode and write-retry locks. While adequate for lab simulations and throughputs up to $\approx 350$ transactions/second, enterprise production deployments handling thousands of events/second will encounter database lock contention and require migration to a distributed database (e.g., PostgreSQL, TimescaleDB, or ClickHouse).
3. **Encrypted Ingress Traffic Inspection:**
   - SENTINELX assumes that TLS traffic is decrypted at the edge reverse proxy or load balancer prior to payload ingestion. It does not perform inline hardware-assisted TLS decryption or encrypted traffic fingerprinting beyond standard JA3/JA4 hash matching.

---

## 5. Threats to Validity

### 5.1 Internal Validity
- *Threat:* Simulation fidelity in the EADL comparative benchmark could introduce systematic bias favoring adaptive loops over static honeypots.
- *Mitigation:* Interaction sequences were derived from real-world Cowrie and Dionaea logs. Indiscriminate fixed tarpit delays were modeled with identical socket timeouts as observed in Linux kernel TCP implementations.

### 5.2 External Validity
- *Threat:* The 17.75x dwell time expansion observed in the benchmark may not translate identically to all real-world adversary groups.
- *Mitigation:* While automated bots reliably succumb to tarpit delays and simulated vulnerability responses, sophisticated human threat actors may employ out-of-band correlation to detect honeynet indicators faster than automated scripts.

### 5.3 Construct Validity
- *Threat:* Dwell time and Indicator of Compromise (IoC) volume were used as primary proxies for deception system efficacy.
- *Mitigation:* While dwell time directly measures adversary time exhaustion and intelligence yield measures defensive forensic gain, other organizational metrics (such as time-to-breach containment and analyst cognitive load) were not directly quantified in this benchmark.
