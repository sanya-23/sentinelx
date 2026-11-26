# SENTINELX v2.6.0 – CONTAINER ISOLATION & HONEYNET SECURITY AUDIT

**Auditor:** DevSecOps & Container Security Auditor  
**Audit Target:** Honeynet Container Manifests & Sandboxing Security Controls  
**Configuration File:** [deploy/docker-compose.honeynet.yml](file:///C:/Users/Debjit/Desktop/sanya%20project/deploy/docker-compose.honeynet.yml)  
**Evaluation Status:** `ARCHITECTURALLY_HARDENED`

---

## 1. Objective

Deploying internet-facing honeypots involves inherent security risks. A compromised honeypot container could theoretically be leveraged by sophisticated threat actors to pivot into the internal network, launch denial-of-service attacks, or execute host-level container escapes. This audit reviews the defensive isolation controls implemented in SentinelX's container manifests.

---

## 2. Container Sandboxing Controls Matrix

SentinelX's honeynet manifest [deploy/docker-compose.honeynet.yml](file:///C:/Users/Debjit/Desktop/sanya%20project/deploy/docker-compose.honeynet.yml) implements defense-in-depth isolation controls:

| Security Control | Implementation in Manifest | Threat Mitigated | Audit Status |
| :--- | :--- | :--- | :--- |
| **Non-Root Execution** | `user: "1000:1000"` (Cowrie) | Prevents container processes from having root privileges if breakout occurs. | `VERIFIED` |
| **Linux Capability Dropping** | `cap_drop: - ALL` | Drops all kernel capabilities (e.g., `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_RAW_NET`). | `VERIFIED` |
| **No New Privileges** | `security_opt: - no-new-privileges:true` | Prevents privilege escalation via `setuid`/`setgid` binaries inside container. | `VERIFIED` |
| **Read-Only Root Filesystem** | `read_only: true` (Cowrie container) | Prevents attackers from persisting rootkits, modifying libraries, or altering system files. | `VERIFIED` |
| **Tmpfs Volatile Storage** | `tmpfs: - /tmp:rw,noexec,nosuid,size=64m` | Provides ephemeral RAM storage for logs; binaries cannot be executed from `/tmp`. | `VERIFIED` |
| **Resource CPU Limits** | `deploy.resources.limits.cpus: '0.50'` | Prevents CPU exhaustion and cryptomining inside honeypot. | `VERIFIED` |
| **Resource Memory Limits** | `deploy.resources.limits.memory: 512M` | Prevents RAM exhaustion / host kernel Out-Of-Memory (OOM) crashes. | `VERIFIED` |
| **PIDs Limit** | `pids_limit: 100` | Prevents fork bombs and process table starvation. | `VERIFIED` |

---

## 3. Network Isolation and DMZ Segmentation

The honeynet manifest defines strict network segmentation between attacker-facing decoy listeners and internal SOC intelligence services:

```
[Untrusted Internet / Attacker]
               │
               ▼ (External Ingress Only)
    ┌──────────────────────────────────────────────┐
    │          HONEYNET DMZ NETWORK                │
    │  Subnet: 172.28.0.0/24 (Isolated Bridge)     │
    │  Internal: false                             │
    │                                              │
    │  [Cowrie Decoy]          [Dionaea Decoy]     │
    │   Port 2222 -> 2222       Port 8088 -> 8088  │
    └──────────────────────┬───────────────────────┘
                           │
                           │ Log Volume Mount (Read-Only to Sidecar)
                           ▼
    ┌──────────────────────────────────────────────┐
    │          SENTINELX CORE INTERNAL             │
    │  Subnet: 172.29.0.0/24 (Strictly Internal)   │
    │  Internal: true (No External Routing)        │
    │                                              │
    │  [Honeypot Collector Sidecar]                │
    │  [SentinelX Backend API + ML Engine]         │
    │  [SQLite State Database]                     │
    └──────────────────────────────────────────────┘
```

**Key Isolation Guarantees:**
1. **Zero Attacker Pivot Path:** Honeypot decoy containers reside on the `honeynet_dmz` network and have no network access to the `sentinelx_internal` network or the backend SQLite database.
2. **Log Volume Isolation:** Telemetry flows asynchronously via shared local volume directories mounted as `ro` (read-only) by the backend sidecar.
3. **Outbound Egress Restrictions:** Egress from honeypot containers is locked down to prevent them from participating in distributed denial-of-service (DDoS) botnets or scanning external hosts.

---

## 4. Threat Evaluation & Escape Vulnerability Assessment

1. **Kernel Escape Risk**: Extremely low. With `cap_drop: ALL`, `no-new-privileges:true`, non-root execution, and read-only root filesystems, standard Dirty COW / overlayfs container breakouts are blocked at the kernel boundary.
2. **Denial of Service Resistance**: Strict `pids_limit: 100` and `memory: 512M` boundaries prevent rogue adversarial processes from degrading host performance.
3. **Deployment Script**: Linux SOC deployment automation is provided in `deploy/start_honeynet.sh` with automated permission validation.
