import React, { useState } from 'react';
import {
  Flame,
  Play,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Terminal,
  Activity,
  Zap,
} from 'lucide-react';
import { api } from '../services/api';

export const CyberRange: React.FC = () => {
  const [runningScenario, setRunningScenario] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const scenarios = [
    {
      id: 'ssh_bruteforce',
      title: 'SSH Distributed Hydra Brute-Force',
      target: 'Cowrie Honeypot (Port 22)',
      vector: 'Credential Stuffing / Password Spraying',
      mitre: 'T1110.001',
      description: 'Simulates 120 credential attempts per minute with dictionary usernames to test anomaly detection and adaptive tarpit latency.',
      severity: 'high',
    },
    {
      id: 'log4j_jndi_exploit',
      title: 'Apache Log4Shell (CVE-2021-44228) Injection',
      target: 'HTTP Dionaea Decoy (Port 80/8080)',
      vector: 'Remote Code Execution / JNDI Exploit',
      mitre: 'T1190',
      description: 'Sends obfuscated JNDI payload strings in HTTP headers to test payload deep-inspection and canary token breadcrumb responses.',
      severity: 'critical',
    },
    {
      id: 'recon_nmap_syn',
      title: 'Stealth SYN Port Sweep & Fingerprinting',
      target: 'All Honeypot Network Decoys',
      vector: 'Network Reconnaissance',
      mitre: 'T1046',
      description: 'Conducts TCP SYN scanning across all active listening honeypots to verify event correlation and source reputation scoring.',
      severity: 'medium',
    },
    {
      id: 'multi_stage_apt',
      title: 'Multi-Stage APT Lateral Movement Campaign',
      target: 'SSH + SMB + Database Honeypots',
      vector: 'Full Kill-Chain Emulation',
      mitre: 'T1078, T1059, T1021',
      description: 'Executes initial access, followed by privilege discovery commands and lateral database connection attempts to reconstruct the Attack Journey.',
      severity: 'critical',
    },
    {
      id: 'ransomware_pre_encryption',
      title: 'Ransomware Pre-Encryption & Volume Shadow Invalidation',
      target: 'SMB Industrial File Share & RDP Decoy',
      vector: 'Lateral Movement / Ransomware Staging',
      mitre: 'T1486, T1490, T1059.001',
      description: 'Simulates SMB share discovery, encrypted canary staging, PowerShell dropper execution, and attempts to invalidate shadow copies via vssadmin.',
      severity: 'critical',
    },
    {
      id: 'canary_token_tripwire',
      title: 'Canary Honeytoken Discovery & Decoy AWS STS Query',
      target: 'Web Decoy .env & Sentinel Canary Tripwire',
      vector: 'Decoy Credential Exfiltration / Honeytoken Trap',
      mitre: 'T1078, T1552, T1083',
      description: 'Simulates public directory traversal finding an exposed .env file with planted canary AWS root credentials, triggering immediate high-fidelity canary beacons.',
      severity: 'critical',
    },
  ];

  const handleRunSimulation = async (id: string) => {
    try {
      setRunningScenario(id);
      setStatusMessage(`Firing cyber-range simulation payload for ${id}...`);
      const res = await api.runCyberRangeScenario(id);
      setStatusMessage(`Simulation complete: ${res.events_generated} attack events ingested into SentinelX telemetry stream!`);
      setTimeout(() => setStatusMessage(null), 5000);
    } catch (err: any) {
      setStatusMessage(`Simulation failed: ${err.message}`);
    } finally {
      setRunningScenario(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-soc-border pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-wide text-soc-text flex items-center gap-2">
            <Flame className="w-5 h-5 text-amber-400" />
            CONTROLLED CYBER RANGE & ATTACK SIMULATION ENGINE
          </h1>
          <p className="text-xs text-soc-muted mt-0.5">
            Safe In-Memory Attack Generation, Adversary Emulation & Deception Verification
          </p>
        </div>

        <span className="text-xs font-mono px-2.5 py-1 rounded bg-amber-950/40 text-amber-400 border border-amber-500/30 flex items-center gap-1.5">
          <span className="w-1.5 h-1.5 rounded-full bg-amber-400 animate-pulse" />
          SANDBOX SIMULATION ISOLATED
        </span>
      </div>

      {statusMessage && (
        <div className="p-3 bg-soc-card border border-soc-accent/40 rounded text-xs font-mono text-soc-accent flex items-center gap-2">
          <Zap className="w-4 h-4 text-soc-accent" />
          <span>{statusMessage}</span>
        </div>
      )}

      {/* Scenarios Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        {scenarios.map((sc) => {
          const isRunning = runningScenario === sc.id;
          return (
            <div
              key={sc.id}
              className="bg-soc-card border border-soc-border rounded-lg p-5 flex flex-col justify-between hover:border-soc-border/80 transition-all"
            >
              <div>
                <div className="flex items-center justify-between mb-2">
                  <span className={`text-[10px] font-mono px-2 py-0.5 rounded uppercase font-bold tracking-wider ${
                    sc.severity === 'critical' ? 'bg-rose-950/60 text-rose-400 border border-rose-500/30' :
                    sc.severity === 'high' ? 'bg-amber-950/60 text-amber-400 border border-amber-500/30' :
                    'bg-sky-950/60 text-sky-400 border border-sky-500/30'
                  }`}>
                    {sc.severity} IMPACT
                  </span>
                  <span className="text-xs font-mono text-amber-400 font-bold bg-amber-950/30 px-1.5 py-0.5 rounded border border-amber-500/20">
                    MITRE {sc.mitre}
                  </span>
                </div>

                <h3 className="text-sm font-bold font-mono text-soc-text mb-1">{sc.title}</h3>
                <p className="text-xs text-soc-muted font-sans leading-relaxed mb-4">{sc.description}</p>

                <div className="bg-soc-secondary p-3 rounded border border-soc-border text-xs font-mono space-y-1 mb-4">
                  <div className="flex justify-between">
                    <span className="text-soc-dim">TARGET HONEYPOT:</span>
                    <span className="text-soc-accent font-medium">{sc.target}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-soc-dim">ATTACK VECTOR:</span>
                    <span className="text-soc-text">{sc.vector}</span>
                  </div>
                </div>
              </div>

              <button
                onClick={() => handleRunSimulation(sc.id)}
                disabled={isRunning}
                className={`w-full py-2 px-4 rounded font-mono text-xs flex items-center justify-center gap-2 transition-colors ${
                  isRunning
                    ? 'bg-soc-secondary border border-soc-border text-soc-dim cursor-not-allowed'
                    : 'bg-amber-500/10 border border-amber-500/40 text-amber-400 hover:bg-amber-500/20'
                }`}
              >
                {isRunning ? (
                  <>
                    <RefreshCw className="w-3.5 h-3.5 animate-spin" /> Simulating Attack...
                  </>
                ) : (
                  <>
                    <Play className="w-3.5 h-3.5 fill-current" /> Execute Simulation Scenario
                  </>
                )}
              </button>
            </div>
          );
        })}
      </div>
    </div>
  );
};
