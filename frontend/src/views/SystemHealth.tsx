import React, { useState, useEffect } from 'react';
import {
  Activity,
  HardDrive,
  Cpu,
  Database,
  Server,
  ShieldCheck,
  RefreshCw,
  Terminal,
  Settings,
  Sliders,
  CheckCircle2,
} from 'lucide-react';
import { StatusIndicator } from '../components/common/StatusIndicator';
import { api } from '../services/api';
import { SystemHealthData } from '../types';

export const SystemHealth: React.FC = () => {
  const [health, setHealth] = useState<SystemHealthData | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<'health' | 'settings'>('health');

  const fetchHealth = async () => {
    try {
      setLoading(true);
      const res = await api.getSystemHealth();
      setHealth(res);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchHealth();
    const interval = setInterval(fetchHealth, 5000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-soc-border pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-wide text-soc-text flex items-center gap-2">
            <Activity className="w-5 h-5 text-emerald-400" />
            SENTINELX SYSTEM HEALTH & INFRASTRUCTURE CONFIGURATION
          </h1>
          <p className="text-xs text-soc-muted mt-0.5">
            Resource Utilization, Telemetry Ingestion Pipeline, SQLite WAL DB & Engine Daemon Metrics
          </p>
        </div>

        <button
          onClick={fetchHealth}
          className="flex items-center gap-1.5 px-3 py-1.5 bg-soc-card border border-soc-border hover:bg-soc-hover text-soc-muted hover:text-soc-text rounded text-xs font-mono transition-colors"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Refresh Telemetry
        </button>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-2 border-b border-soc-border pb-2 text-xs font-mono">
        <button
          onClick={() => setActiveTab('health')}
          className={`flex items-center gap-1.5 px-3 py-1.5 rounded transition-colors ${
            activeTab === 'health' ? 'bg-soc-elevated text-emerald-400 border border-emerald-500/40 font-bold' : 'text-soc-muted hover:text-soc-text'
          }`}
        >
          <Activity className="w-3.5 h-3.5" /> Engine Health
        </button>
        <button
          onClick={() => setActiveTab('settings')}
          className={`flex items-center gap-1.5 px-3 py-1.5 rounded transition-colors ${
            activeTab === 'settings' ? 'bg-soc-elevated text-soc-accent border border-soc-accent/40 font-bold' : 'text-soc-muted hover:text-soc-text'
          }`}
        >
          <Settings className="w-3.5 h-3.5" /> SOC Configuration
        </button>
      </div>

      {activeTab === 'health' && (
        <div className="space-y-6">
          {/* Hardware Gauges */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="bg-soc-card border border-soc-border rounded-lg p-4">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-bold font-mono text-soc-muted uppercase flex items-center gap-1.5">
                  <Cpu className="w-3.5 h-3.5 text-soc-accent" /> CPU Core Load
                </span>
                <span className="text-sm font-bold font-mono text-soc-text">{health?.cpu_percent || 24}%</span>
              </div>
              <div className="w-full bg-soc-secondary h-2 rounded-full overflow-hidden mb-2">
                <div className="bg-soc-accent h-full rounded-full" style={{ width: `${health?.cpu_percent || 24}%` }} />
              </div>
              <StatusIndicator status="healthy" text="6 Cores Active" />
            </div>

            <div className="bg-soc-card border border-soc-border rounded-lg p-4">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-bold font-mono text-soc-muted uppercase flex items-center gap-1.5">
                  <HardDrive className="w-3.5 h-3.5 text-emerald-400" /> RAM Memory
                </span>
                <span className="text-sm font-bold font-mono text-soc-text">{health?.memory_percent || 42}%</span>
              </div>
              <div className="w-full bg-soc-secondary h-2 rounded-full overflow-hidden mb-2">
                <div className="bg-emerald-400 h-full rounded-full" style={{ width: `${health?.memory_percent || 42}%` }} />
              </div>
              <StatusIndicator status="healthy" text="7.8 GB / 16.0 GB" />
            </div>

            <div className="bg-soc-card border border-soc-border rounded-lg p-4">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-bold font-mono text-soc-muted uppercase flex items-center gap-1.5">
                  <Database className="w-3.5 h-3.5 text-amber-400" /> Database Engine
                </span>
                <span className="text-sm font-bold font-mono text-emerald-400 uppercase">ONLINE</span>
              </div>
              <div className="w-full bg-soc-secondary h-2 rounded-full overflow-hidden mb-2">
                <div className="bg-amber-400 h-full rounded-full" style={{ width: '36%' }} />
              </div>
              <StatusIndicator status="optimal" text="SQLite WAL Mode" />
            </div>

            <div className="bg-soc-card border border-soc-border rounded-lg p-4">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-bold font-mono text-soc-muted uppercase flex items-center gap-1.5">
                  <Server className="w-3.5 h-3.5 text-soc-accent2" /> Ingestion Rate
                </span>
                <span className="text-sm font-bold font-mono text-soc-accent2">
                  {health?.ingestion_rate_eps || 145} EPS
                </span>
              </div>
              <div className="w-full bg-soc-secondary h-2 rounded-full overflow-hidden mb-2">
                <div className="bg-soc-accent2 h-full rounded-full" style={{ width: '60%' }} />
              </div>
              <StatusIndicator status="active" text="Zero Backlog" />
            </div>
          </div>

          {/* Subsystem Health Table */}
          <div className="bg-soc-card border border-soc-border rounded-lg p-5">
            <h3 className="text-sm font-bold font-mono tracking-wide text-soc-text mb-3">
              SUBSYSTEM DAEMON STATUS MATRIX
            </h3>

            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead className="bg-soc-secondary text-soc-dim text-[11px] uppercase tracking-wider">
                  <tr>
                    <th className="py-2.5 px-3">Service Name</th>
                    <th className="py-2.5 px-3">Type</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3">Latency</th>
                    <th className="py-2.5 px-3">Notes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-border/50">
                  <tr className="hover:bg-soc-hover">
                    <td className="py-2.5 px-3 text-soc-text font-bold">sentinel-core-api</td>
                    <td className="py-2.5 px-3 text-soc-muted">FastAPI HTTP/WS Daemon</td>
                    <td className="py-2.5 px-3"><StatusIndicator status="healthy" text="Running" /></td>
                    <td className="py-2.5 px-3 text-emerald-400">1.2ms</td>
                    <td className="py-2.5 px-3 text-soc-dim">Port 8000 listening on 0.0.0.0</td>
                  </tr>
                  <tr className="hover:bg-soc-hover">
                    <td className="py-2.5 px-3 text-soc-text font-bold">sentinel-deception-engine</td>
                    <td className="py-2.5 px-3 text-soc-muted">Adaptive Feedback Loop Worker</td>
                    <td className="py-2.5 px-3"><StatusIndicator status="healthy" text="Engaged" /></td>
                    <td className="py-2.5 px-3 text-emerald-400">4.8ms</td>
                    <td className="py-2.5 px-3 text-soc-dim">Tarpit + Decoy rules loaded</td>
                  </tr>
                  <tr className="hover:bg-soc-hover">
                    <td className="py-2.5 px-3 text-soc-text font-bold">sentinel-ai-detector</td>
                    <td className="py-2.5 px-3 text-soc-muted">Scikit-Learn Inference Engine</td>
                    <td className="py-2.5 px-3"><StatusIndicator status="healthy" text="Loaded" /></td>
                    <td className="py-2.5 px-3 text-emerald-400">12.4ms</td>
                    <td className="py-2.5 px-3 text-soc-dim">Isolation Forest + Random Forest</td>
                  </tr>
                  <tr className="hover:bg-soc-hover">
                    <td className="py-2.5 px-3 text-soc-text font-bold">sentinel-threat-sync</td>
                    <td className="py-2.5 px-3 text-soc-muted">Threat Intel Enrichment Feed</td>
                    <td className="py-2.5 px-3"><StatusIndicator status="healthy" text="Synchronized" /></td>
                    <td className="py-2.5 px-3 text-emerald-400">45ms</td>
                    <td className="py-2.5 px-3 text-soc-dim">AbuseIPDB, OTX, VirusTotal active</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {activeTab === 'settings' && (
        <div className="bg-soc-card border border-soc-border rounded-lg p-6 space-y-6 font-mono text-xs">
          <h3 className="text-sm font-bold tracking-wide text-soc-text font-sans">
            ENTERPRISE SOC GLOBAL PARAMETERS
          </h3>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="bg-soc-secondary p-4 rounded border border-soc-border space-y-2">
              <span className="text-[10px] text-soc-dim uppercase block">Telemetry Retention Policy</span>
              <select className="w-full bg-soc-card border border-soc-border rounded p-2 text-soc-text focus:outline-none focus:border-soc-accent">
                <option value="90">90 Days (Compliance Recommended)</option>
                <option value="180">180 Days (PCI-DSS Standard)</option>
                <option value="365">1 Year (Forensic Deep Archive)</option>
              </select>
            </div>

            <div className="bg-soc-secondary p-4 rounded border border-soc-border space-y-2">
              <span className="text-[10px] text-soc-dim uppercase block">Deception Engine Autonomy</span>
              <select className="w-full bg-soc-card border border-soc-border rounded p-2 text-soc-text focus:outline-none focus:border-soc-accent">
                <option value="autonomous">Fully Autonomous (Auto-adapt on heuristic thresholds)</option>
                <option value="semi-autonomous">Semi-Autonomous (Alert analyst, prompt for approval)</option>
                <option value="passive">Passive Telemetry Only (No dynamic deception)</option>
              </select>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
