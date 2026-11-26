import React, { useState, useEffect } from 'react';
import {
  Server,
  Play,
  Square,
  RotateCcw,
  FileText,
  Settings,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  RefreshCw,
  Terminal,
  Activity,
  X,
  Zap,
} from 'lucide-react';
import { HoneypotService } from '../types';
import { StatusIndicator } from '../components/common/StatusIndicator';
import { api } from '../services/api';

export const HoneypotManagement: React.FC = () => {
  const [honeypots, setHoneypots] = useState<HoneypotService[]>([]);
  const [loading, setLoading] = useState(true);
  const [actionStatus, setActionStatus] = useState<string | null>(null);
  const [activeModal, setActiveModal] = useState<{ type: 'logs' | 'config' | 'sessions'; honeypot: HoneypotService } | null>(null);
  const [replaying, setReplaying] = useState(false);

  const handleReplaySample = async () => {
    try {
      setReplaying(true);
      setActionStatus('Replaying live honeypot captures (Cowrie SSH + Reverse Shell + Dionaea Log4Shell)...');
      const res = await api.replayHoneypotSample();
      setActionStatus(`Success: ${res.replayed_events} live honeypot captures ingested, ML-classified, and pushed to WebSocket stream!`);
      await fetchHoneypots();
    } catch (err: any) {
      setActionStatus(`Replay failed: ${err.message}`);
    } finally {
      setReplaying(false);
    }
  };

  const fetchHoneypots = async () => {
    try {
      const res = await api.getHoneypots();
      setHoneypots(res.honeypots || []);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchHoneypots();
  }, []);

  const handleControl = async (id: string, action: 'start' | 'stop' | 'restart') => {
    try {
      setActionStatus(`Executing ${action.toUpperCase()} on honeypot ${id}...`);
      await api.controlHoneypot(id, action);
      await fetchHoneypots();
      setActionStatus(`Honeypot ${id} successfully updated.`);
      setTimeout(() => setActionStatus(null), 3000);
    } catch (err: any) {
      setActionStatus(`Error executing ${action}: ${err.message}`);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-soc-border pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-wide text-soc-text flex items-center gap-2">
            <Server className="w-5 h-5 text-soc-accent" />
            HONEYPOT DECEPTION FLEET OPERATIONS
          </h1>
          <p className="text-xs text-soc-muted mt-0.5">
            Decoy Services, Containerized Daemons, Real-Time Capture & Lifecycle Controls
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleReplaySample}
            disabled={replaying}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-soc-card border border-amber-500/40 hover:bg-soc-hover text-amber-400 rounded text-xs font-mono transition-colors disabled:opacity-50"
            title="Replay authentic Cowrie and Dionaea honeypot logs into SentinelX"
          >
            <Zap className="w-3.5 h-3.5 text-amber-400" /> {replaying ? 'Ingesting...' : 'Replay Honeynet Capture'}
          </button>
          <button
            onClick={fetchHoneypots}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-soc-card border border-soc-border hover:bg-soc-hover text-soc-muted hover:text-soc-text rounded text-xs font-mono transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh Fleet Status
          </button>
        </div>
      </div>

      {actionStatus && (
        <div className="p-3 bg-soc-card border border-soc-accent/40 rounded text-xs font-mono text-soc-accent flex items-center justify-between">
          <span>{actionStatus}</span>
          <button onClick={() => setActionStatus(null)}>
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Grid of Honeypot Service Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
        {honeypots.map((hp) => {
          const isHealthy = hp.health_status === 'healthy';
          const isStopped = hp.container_status === 'stopped';
          const isDegraded = hp.health_status === 'warning' || hp.health_status === 'error';

          return (
            <div
              key={hp.id}
              className={`bg-soc-card border rounded-lg p-5 flex flex-col justify-between transition-all duration-200 ${
                isDegraded
                  ? 'border-amber-500/50 shadow-sm shadow-amber-950'
                  : isStopped
                  ? 'border-soc-border opacity-70'
                  : 'border-soc-border hover:border-soc-accent/50'
              }`}
            >
              <div>
                {/* Card Header */}
                <div className="flex items-center justify-between mb-3">
                  <div className="flex items-center gap-2">
                    <div className="p-2 rounded bg-soc-secondary text-soc-accent border border-soc-border">
                      <Server className="w-4 h-4" />
                    </div>
                    <div>
                      <h3 className="text-sm font-bold font-mono text-soc-text">{hp.name}</h3>
                      <span className="text-[11px] font-mono text-soc-dim">{hp.service_type}</span>
                    </div>
                  </div>

                  <StatusIndicator
                    status={hp.container_status === 'running' ? 'running' : isDegraded ? 'warning' : 'stopped'}
                    text={hp.container_status}
                  />
                </div>

                {/* Configuration / Port Specs */}
                <div className="bg-soc-secondary/60 rounded p-3 mb-4 space-y-1.5 font-mono text-xs border border-soc-border/60">
                  <div className="flex justify-between">
                    <span className="text-soc-dim">LISTENING PORT:</span>
                    <span className="text-soc-text font-bold">TCP {hp.port}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-soc-dim">ACTIVE SESSIONS:</span>
                    <span className="text-soc-accent font-bold">{hp.active_sessions}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-soc-dim">CAPTURED PACKETS:</span>
                    <span className="text-emerald-400 font-bold">{hp.total_events.toLocaleString()}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-soc-dim">LAST ATTACK:</span>
                    <span className="text-soc-muted">{hp.last_activity}</span>
                  </div>
                </div>

                {isDegraded && (
                  <div className="mb-4 p-2.5 rounded bg-amber-950/30 border border-amber-500/40 text-amber-300 text-xs flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 shrink-0" />
                    <span>Warning: High connection latency observed on port {hp.port}.</span>
                  </div>
                )}
              </div>

              {/* Action Buttons */}
              <div className="pt-3 border-t border-soc-border/60 flex items-center justify-between gap-1 text-xs font-mono">
                {/* Control Actions */}
                <div className="flex items-center gap-1">
                  {hp.container_status === 'stopped' ? (
                    <button
                      onClick={() => handleControl(hp.id, 'start')}
                      className="p-1.5 rounded bg-emerald-950/40 border border-emerald-500/40 text-emerald-400 hover:bg-emerald-900/40"
                      title="Start Honeypot"
                    >
                      <Play className="w-3.5 h-3.5 fill-current" />
                    </button>
                  ) : (
                    <button
                      onClick={() => handleControl(hp.id, 'stop')}
                      className="p-1.5 rounded bg-rose-950/40 border border-rose-500/40 text-rose-400 hover:bg-rose-900/40"
                      title="Stop Honeypot"
                    >
                      <Square className="w-3.5 h-3.5 fill-current" />
                    </button>
                  )}

                  <button
                    onClick={() => handleControl(hp.id, 'restart')}
                    className="p-1.5 rounded bg-soc-secondary border border-soc-border text-soc-muted hover:text-soc-text hover:bg-soc-hover"
                    title="Restart Container"
                  >
                    <RotateCcw className="w-3.5 h-3.5" />
                  </button>
                </div>

                {/* Inspect Modals */}
                <div className="flex items-center gap-1.5">
                  <button
                    onClick={() => setActiveModal({ type: 'logs', honeypot: hp })}
                    className="px-2 py-1 bg-soc-secondary border border-soc-border hover:bg-soc-hover text-soc-muted hover:text-soc-text rounded text-[11px] flex items-center gap-1"
                  >
                    <FileText className="w-3 h-3" /> Logs
                  </button>
                  <button
                    onClick={() => setActiveModal({ type: 'config', honeypot: hp })}
                    className="px-2 py-1 bg-soc-secondary border border-soc-border hover:bg-soc-hover text-soc-muted hover:text-soc-text rounded text-[11px] flex items-center gap-1"
                  >
                    <Settings className="w-3 h-3" /> Config
                  </button>
                  <button
                    onClick={() => setActiveModal({ type: 'sessions', honeypot: hp })}
                    className="px-2 py-1 bg-soc-accent/10 border border-soc-accent/30 text-soc-accent hover:bg-soc-accent/20 rounded text-[11px] flex items-center gap-1"
                  >
                    <Activity className="w-3 h-3" /> Sessions
                  </button>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Inspect Modal Drawer */}
      {activeModal && (
        <div className="fixed inset-0 bg-black/70 z-50 flex items-center justify-center p-4 backdrop-blur-sm">
          <div className="bg-soc-card border border-soc-border rounded-lg w-full max-w-2xl max-h-[80vh] flex flex-col shadow-2xl font-sans">
            <div className="p-4 border-b border-soc-border flex items-center justify-between bg-soc-secondary">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-soc-accent" />
                <h3 className="text-sm font-bold font-mono uppercase tracking-wide text-soc-text">
                  {activeModal.type.toUpperCase()}: {activeModal.honeypot.name} (Port {activeModal.honeypot.port})
                </h3>
              </div>
              <button
                onClick={() => setActiveModal(null)}
                className="p-1 rounded text-soc-muted hover:text-soc-text hover:bg-soc-hover"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-4 overflow-y-auto flex-1 font-mono text-xs">
              {activeModal.type === 'logs' && (
                <div className="bg-black/90 p-3 rounded border border-soc-border text-emerald-400 space-y-1 max-h-96 overflow-y-auto">
                  {activeModal.honeypot.recent_logs && activeModal.honeypot.recent_logs.length > 0 ? (
                    activeModal.honeypot.recent_logs.map((log, i) => (
                      <div key={i} className="leading-relaxed">{log}</div>
                    ))
                  ) : (
                    <div>[system] Honeypot daemon running. Awaiting incoming connections on port {activeModal.honeypot.port}.</div>
                  )}
                </div>
              )}

              {activeModal.type === 'config' && (
                <pre className="bg-soc-secondary p-3.5 rounded border border-soc-border text-soc-text overflow-x-auto text-[11px] leading-relaxed">
                  {JSON.stringify(activeModal.honeypot.configuration || {
                    container_id: `sentinel-${activeModal.honeypot.id}-node`,
                    listen_address: '0.0.0.0',
                    port: activeModal.honeypot.port,
                    emulation_mode: 'high-interaction-virtualized',
                    tarpit_delay_max_ms: 4500,
                    logging_format: 'JSONL_SIEM_COMPATIBLE',
                    containment_sandbox: 'chroot_isolated_container'
                  }, null, 2)}
                </pre>
              )}

              {activeModal.type === 'sessions' && (
                <div className="space-y-2">
                  <div className="p-3 bg-soc-secondary rounded border border-soc-border flex justify-between items-center">
                    <div>
                      <span className="font-bold text-soc-text">Active Decoy Session #SES-8821</span>
                      <span className="block text-[11px] text-soc-dim">Attacker IP: 198.51.100.24 (Origin: DE)</span>
                    </div>
                    <span className="px-2 py-0.5 rounded text-[10px] bg-emerald-950 text-emerald-400 border border-emerald-500/30 font-bold">
                      TARPIT ACTIVE (3.2s DELAY)
                    </span>
                  </div>
                  <div className="p-3 bg-soc-secondary rounded border border-soc-border flex justify-between items-center">
                    <div>
                      <span className="font-bold text-soc-text">Active Decoy Session #SES-7734</span>
                      <span className="block text-[11px] text-soc-dim">Attacker IP: 203.0.113.89 (Origin: US)</span>
                    </div>
                    <span className="px-2 py-0.5 rounded text-[10px] bg-soc-elevated text-soc-accent border border-soc-border font-bold">
                      COMMAND SHELL CAPTURE
                    </span>
                  </div>
                </div>
              )}
            </div>

            <div className="p-3 border-t border-soc-border flex justify-end bg-soc-secondary">
              <button
                onClick={() => setActiveModal(null)}
                className="px-3 py-1 bg-soc-card border border-soc-border text-xs text-soc-muted hover:text-soc-text rounded"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
