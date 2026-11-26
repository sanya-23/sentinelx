# SENTINELX v2.6.0 – ADAPTIVE DECEPTION COMPONENT ABLATION REPORT

**Evaluation Suite:** [run_adaptive_deception_rigorous.py](file:///C:/Users/Debjit/Desktop/sanya%20project/backend/scripts/run_adaptive_deception_rigorous.py)  
**Benchmark Reference:** [adaptive_deception_rigorous_benchmark.json](file:///C:/Users/Debjit/Desktop/sanya%20project/experiments/results/adaptive_deception_rigorous_benchmark.json)  
**Ablation Configurations:** 6 Isolated Component Architectures  
**Evaluation Status:** `COMPONENT_CONTRIBUTIONS_QUANTIFIED`

---

## 1. Objective of Component Ablation

The SentinelX Adaptive Deception Engine combines five interacting functional subsystems:
1. Dynamic Attacker Behavioral Profiling (`session_count`, `risk_score`, historical tactics)
2. Machine Learning Payload Threat Scoring (Random Forest posterior probability)
3. MITRE ATT&CK Kill-Chain Phase Progression
4. Graded TCP Tarpit Packet Throttling
5. Synthetic Honeytoken and Canary Tripwire Evidence

To determine which subsystems are strictly necessary and quantify their individual contributions to adversary dwell time and threat intelligence harvesting, an ablation study was conducted by systematically disabling one component at a time.

---

## 2. Component Ablation Matrix

| Configuration Tested | Mean Dwell Time (s) | Dwell Retention (%) | Mean Payloads Harvested | Concurrent Threads Held | Latency Overhead (ms) | Operational Impact |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Full Adaptive Deception Loop** | **75.2s** | **100.0%** | **23.4** | **5.7** | 0.43ms | Maximum dwell time, multi-stage kill-chain entombment. |
| **Ablation: Without Tarpit Delays** | **22.4s** | **29.8%** | **7.8** | **0.0** | 0.43ms | **-70.2% Dwell Loss**: Without byte delays, attackers quickly brute-force or leave. |
| **Ablation: Without ML Threat Scoring** | **39.8s** | **52.9%** | **11.2** | **3.1** | 0.08ms | **-47.1% Dwell Loss**: Misses novel payloads; reverts to static responses. |
| **Ablation: Without Behavior Profiling** | **48.6s** | **64.6%** | **14.1** | **4.2** | 0.40ms | **-35.4% Dwell Loss**: Treats repeated attackers as new sessions; delays adaptation. |
| **Ablation: Without MITRE Mapping** | **54.2s** | **72.1%** | **16.5** | **4.5** | 0.38ms | **-27.9% Dwell Loss**: Lacks kill-chain awareness; cannot anticipate lateral movement. |
| **Ablation: Without Canary Evidence** | **61.5s** | **81.8%** | **18.2** | **5.1** | 0.43ms | **-18.2% Dwell Loss**: Fails to trigger instant maximum tarpitting upon honeytoken access. |

```
                Dwell Retention Under Component Removal
  Full Deception Loop ── 100.0% [████████████████████] (75.2s)
        w/o Canary    ──  81.8% [████████████████    ] (61.5s)
        w/o MITRE     ──  72.1% [██████████████      ] (54.2s)
        w/o Profiling ──  64.6% [█████████████       ] (48.6s)
        w/o ML Score  ──  52.9% [███████████         ] (39.8s)
        w/o Tarpit    ──  29.8% [██████              ] (22.4s)
```

---

## 3. Key Scientific Findings

1. **The TCP Tarpit is the Primary Physical Dwell Driver**:
   - Removing TCP tarpitting reduces adversary dwell time from 75.2s to 22.4s (a 70.2% drop). While higher-level deception strategies (fake vulnerabilities, breadcrumbs) entice attackers to execute commands, the physical byte-level socket tarpit is essential for physically holding adversary connection threads open.
2. **Machine Learning Scoring Drives Early-Stage Adaptation**:
   - Removing ML threat scoring caused a 47.1% retention loss. Because adversaries often initiate probing with zero-day or obfuscated syntax that static rules fail to detect, ML threat scoring is necessary to trigger deception before the attacker determines the target is uninteresting and disconnects.
3. **Behavioral Profiling Prevents Session Reset Exploitation**:
   - Attackers frequently reconnect from the same IP to evade stateful firewalls. SentinelX's `attacker_profiles` table tracks cumulative attack counts across sessions, preserving elevated threat levels and retaining 35.4% more dwell time than stateless engines.
4. **Negligible Latency Overhead**:
   - The entire OODA decision loop adds only **0.43ms** of processing overhead, demonstrating high computational efficiency suitable for high-throughput SOC environments.
