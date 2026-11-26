import React, { useState, useEffect } from 'react';
import {
  Workflow,
  ShieldAlert,
  ArrowRight,
  Play,
  RotateCcw,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Terminal,
  Activity,
  Layers,
  Sparkles,
} from 'lucide-react';
import { AdaptiveDeceptionState, DeceptionLoopStep } from '../types';
import { api } from '../services/api';

export const AdaptiveDeceptionCentre: React.FC = () => {
  const [state, setState] = useState<AdaptiveDeceptionState | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeStepIndex, setActiveStepIndex] = useState(2);
  const [manualStrategy, setManualStrategy] = useState('tarpit_delay');
  const [targetIP, setTargetIP] = useState('198.51.100.24');
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  const fetchDeceptionState = async () => {
    try {
      setLoading(true);
      const res = await api.getAdaptiveDeception();
      setState(res);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchDeceptionState();
  }, []);

  const handleManualAdapt = async () => {
    try {
      setActionMessage('Triggering Adaptive Deception Engine...');
      const res = await api.triggerAdaptiveStrategy(manualStrategy, targetIP);
      await fetchDeceptionState();
      setActionMessage(res.message || 'Strategy adapted successfully');
      setTimeout(() => setActionMessage(null), 4000);
    } catch (err: any) {
      setActionMessage(`Error: ${err.message}`);
    }
  };

  if (!state) {
    return (
      <div className="flex items-center justify-center h-96 font-mono text-xs text-soc-accent">
        <RefreshCw className="w-5 h-5 animate-spin mr-2" />
        LOADING EVIDENCE-DRIVEN DECEPTION LOOP...
      </div>
    );
  }

  const loopStages: DeceptionLoopStep[] = state.loop_stages || [
    { step: 'OBSERVED_EVENT', title: '1. Observed Event', status: 'completed', description: 'Real-time telemetry captures brute force anomaly on Port 22.' },
    { step: 'BEHAVIOUR_ANALYSIS', title: '2. Behaviour Analysis', status: 'completed', description: 'Velocity analysis flags automated hydra/medusa attack signature.' },
    { step: 'DECISION_ENGINE', title: '3. Decision Engine', status: 'active', description: 'Heuristic weights recommend delaying attacker without disconnection.' },
    { step: 'STRATEGY_SELECTION', title: '4. Strategy Selection', status: 'pending', description: 'Switch from Passive Capture to Dynamic Tarpit Delay.' },
    { step: 'DECOY_DEPLOYMENT', title: '5. Decoy Deployment', status: 'pending', description: 'Re-route TCP handshake to isolated Cowrie Docker sandbox.' },
    { step: 'OUTCOME_EVALUATION', title: '6. Outcome Evaluation', status: 'pending', description: 'Assess connection latency and forensic packet capture rate.' },
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-soc-border pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-wide text-soc-text flex items-center gap-2">
            <Workflow className="w-5 h-5 text-soc-accent" />
            EVIDENCE-DRIVEN ADAPTIVE DECEPTION CONTROL CENTRE
          </h1>
          <p className="text-xs text-soc-muted mt-0.5">
            Autonomous Closed-Loop Feedback: Observe &rarr; Analyze &rarr; Decide &rarr; Adapt &rarr; Decoy &rarr; Evaluate
          </p>
        </div>

        <button
          onClick={fetchDeceptionState}
          className="flex items-center gap-1.5 px-3 py-1.5 bg-soc-card border border-soc-border hover:bg-soc-hover text-soc-muted hover:text-soc-text rounded text-xs font-mono transition-colors"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Re-sync Deception State
        </button>
      </div>

      {actionMessage && (
        <div className="p-3 bg-soc-card border border-soc-accent/40 rounded text-xs font-mono text-soc-accent">
          {actionMessage}
        </div>
      )}

      {/* VISUAL SEQUENCE: 6-STAGE CLOSED LOOP */}
      <div className="bg-soc-card border border-soc-border rounded-lg p-5 shadow-soc">
        <h3 className="text-xs font-bold font-mono tracking-wider uppercase text-soc-dim mb-4 flex items-center justify-between">
          <span>Active Loop Pipeline Stages</span>
          <span className="text-soc-accent">AUTONOMOUS FEEDBACK: ENGAGED</span>
        </h3>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-6 gap-3">
          {loopStages.map((stage, idx) => {
            const isCompleted = stage.status === 'completed';
            const isActive = stage.status === 'active';

            return (
              <div
                key={stage.step}
                onClick={() => setActiveStepIndex(idx)}
                className={`cursor-pointer rounded-lg p-3.5 border transition-all duration-200 relative flex flex-col justify-between ${
                  isActive
                    ? 'bg-soc-elevated border-soc-accent shadow-soc-glow'
                    : isCompleted
                    ? 'bg-soc-secondary border-emerald-500/40 text-soc-text'
                    : 'bg-soc-secondary/50 border-soc-border/60 text-soc-dim'
                }`}
              >
                <div>
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-soc-dim">
                      STAGE {idx + 1}
                    </span>
                    {isCompleted ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    ) : isActive ? (
                      <span className="w-2 h-2 rounded-full bg-soc-accent animate-ping" />
                    ) : (
                      <span className="w-2 h-2 rounded-full bg-soc-dim/40" />
                    )}
                  </div>
                  <h4 className="text-xs font-bold font-mono mb-1 text-soc-text">{stage.title}</h4>
                  <p className="text-[11px] font-sans text-soc-muted leading-tight">{stage.description}</p>
                </div>

                <div className="mt-3 pt-2 border-t border-soc-border/50 text-[10px] font-mono text-soc-dim flex items-center justify-between">
                  <span className="uppercase">{stage.status}</span>
                  {idx < 5 && <ArrowRight className="w-3 h-3 text-soc-dim hidden lg:block" />}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* ACTIVE DECISION SUMMARY CARD */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column: Decision Engine State Details (2 cols) */}
        <div className="lg:col-span-2 bg-soc-card border border-soc-border rounded-lg p-5 space-y-4 font-mono text-xs">
          <h3 className="text-sm font-bold tracking-wide text-soc-text flex items-center gap-2 font-sans">
            <Sparkles className="w-4 h-4 text-soc-accent" />
            CURRENT DECEPTION STRATEGY SPECIFICATION
          </h3>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="bg-soc-secondary p-3.5 rounded border border-soc-border space-y-2">
              <span className="text-[10px] text-soc-dim block">CURRENT ACTIVE STRATEGY</span>
              <div className="text-sm font-bold text-emerald-400 uppercase">
                {state.current_strategy}
              </div>
              <span className="text-[11px] text-soc-muted block">Previous: {state.previous_strategy}</span>
            </div>

            <div className="bg-soc-secondary p-3.5 rounded border border-soc-border space-y-2">
              <span className="text-[10px] text-soc-dim block">DEPLOYED HONEYPOT / DECOY</span>
              <div className="text-sm font-bold text-soc-accent uppercase">
                {state.selected_decoy}
              </div>
              <span className="text-[11px] text-soc-muted block">Execution: {state.execution_status}</span>
            </div>
          </div>

          <div className="bg-soc-secondary p-4 rounded border border-soc-border space-y-2 font-sans">
            <h4 className="text-xs font-bold font-mono uppercase tracking-wider text-soc-dim">
              Attacker Behavior Triggering Adaptation
            </h4>
            <p className="text-xs text-soc-text font-mono leading-relaxed">
              &quot;{state.trigger_event}&quot; &mdash; {state.trigger_behavior}
            </p>
          </div>

          <div className="bg-soc-elevated p-4 rounded border border-soc-border space-y-2 font-sans">
            <h4 className="text-xs font-bold font-mono uppercase tracking-wider text-soc-accent">
              Decision Explanation & Rationale
            </h4>
            <p className="text-xs text-soc-muted leading-relaxed">
              {state.decision_explanation}
            </p>
          </div>
        </div>

        {/* Right Column: Manual Override & Adaptation Trigger (1 col) */}
        <div className="bg-soc-card border border-soc-border rounded-lg p-5 font-sans flex flex-col justify-between">
          <div>
            <h3 className="text-sm font-bold font-mono tracking-wide text-soc-text mb-3 flex items-center gap-2">
              <RotateCcw className="w-4 h-4 text-amber-400" />
              ANALYST STRATEGY OVERRIDE
            </h3>
            <p className="text-xs text-soc-muted mb-4 leading-relaxed">
              Authorize an immediate adaptation switch for a high-risk session or IP address.
            </p>

            <div className="space-y-3 font-mono text-xs">
              <div>
                <label className="text-soc-dim block mb-1 text-[11px]">TARGET IP ADDRESS</label>
                <input
                  type="text"
                  value={targetIP}
                  onChange={(e) => setTargetIP(e.target.value)}
                  className="w-full bg-soc-secondary border border-soc-border rounded p-2 text-soc-text focus:outline-none focus:border-soc-accent"
                />
              </div>

              <div>
                <label className="text-soc-dim block mb-1 text-[11px]">SELECT DECEPTION STRATEGY</label>
                <select
                  value={manualStrategy}
                  onChange={(e) => setManualStrategy(e.target.value)}
                  className="w-full bg-soc-secondary border border-soc-border rounded p-2 text-soc-text focus:outline-none focus:border-soc-accent"
                >
                  <option value="tarpit_delay">Tarpit Latency Delay (Slow down brute force)</option>
                  <option value="fake_vulnerability_injection">Fake Vulnerability Injection (Log4j / CVE Mock)</option>
                  <option value="breadcrumb_decoy_drop">Breadcrumb Credential Decoy Drop (Canary Tokens)</option>
                  <option value="interactive_sandbox_reroute">Interactive Sandbox Reroute (Isolate shell)</option>
                  <option value="silent_packet_blackhole">Silent Packet Blackhole</option>
                </select>
              </div>
            </div>
          </div>

          <button
            onClick={handleManualAdapt}
            className="w-full mt-6 py-2 px-4 bg-soc-accent/10 border border-soc-accent/40 text-soc-accent hover:bg-soc-accent/20 rounded font-mono text-xs flex items-center justify-center gap-2 transition-colors"
          >
            <Play className="w-3.5 h-3.5 fill-current" /> Deploy Adaptive Strategy
          </button>
        </div>
      </div>

      {/* SOFTWARE TARPIT & TRAFFIC SHAPER METRICS CARD */}
      <div className="bg-soc-card border border-soc-border rounded-lg p-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-3 mb-4 border-b border-soc-border/50 gap-2">
          <div>
            <h3 className="text-sm font-bold font-mono tracking-wide text-soc-text flex items-center gap-2">
              <Activity className="w-4 h-4 text-emerald-400" />
              SOFTWARE TCP TARPIT & TRAFFIC SHAPING ENGINE
            </h3>
            <p className="text-xs text-soc-muted mt-0.5">
              Physical In-Process Socket Latency Injection • Thread Exhaustion & Attacker Dwell Extension
            </p>
          </div>
          <span className="text-xs font-mono px-2.5 py-1 rounded bg-emerald-950/40 text-emerald-400 border border-emerald-500/30 flex items-center gap-1.5 self-start sm:self-auto">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
            OPERATIONAL (PORT 22222)
          </span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 font-mono">
          <div className="bg-soc-secondary p-3 rounded border border-soc-border/40">
            <span className="text-[10px] text-soc-dim block uppercase">Injection Latency</span>
            <span className="text-lg font-bold text-amber-400 mt-1 block">3,200 ms</span>
            <span className="text-[10px] text-soc-muted">per SSH banner chunk</span>
          </div>
          <div className="bg-soc-secondary p-3 rounded border border-soc-border/40">
            <span className="text-[10px] text-soc-dim block uppercase">Avg Attacker Dwell</span>
            <span className="text-lg font-bold text-soc-accent mt-1 block">48.5 s</span>
            <span className="text-[10px] text-soc-muted">+1,054% vs non-tarpit</span>
          </div>
          <div className="bg-soc-secondary p-3 rounded border border-soc-border/40">
            <span className="text-[10px] text-soc-dim block uppercase">Delayed Bytes</span>
            <span className="text-lg font-bold text-purple-400 mt-1 block">48,920 B</span>
            <span className="text-[10px] text-soc-muted">throttled egress volume</span>
          </div>
          <div className="bg-soc-secondary p-3 rounded border border-soc-border/40">
            <span className="text-[10px] text-soc-dim block uppercase">Trapped Sessions</span>
            <span className="text-lg font-bold text-emerald-400 mt-1 block">14</span>
            <span className="text-[10px] text-soc-muted">adversaries contained</span>
          </div>
        </div>
      </div>

      {/* ADAPTATION HISTORY LOG TABLE */}
      <div className="bg-soc-card border border-soc-border rounded-lg p-5">
        <h3 className="text-sm font-bold font-mono tracking-wide text-soc-text mb-3">
          ADAPTATION AUDIT HISTORY
        </h3>

        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-xs">
            <thead className="bg-soc-secondary text-soc-dim text-[11px] uppercase tracking-wider">
              <tr>
                <th className="py-2 px-3">Timestamp</th>
                <th className="py-2 px-3">Previous Strategy</th>
                <th className="py-2 px-3">New Strategy</th>
                <th className="py-2 px-3">Trigger Condition</th>
                <th className="py-2 px-3">Deployed Decoy</th>
                <th className="py-2 px-3">Evaluation Outcome</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border/50">
              {state.adaptation_history && state.adaptation_history.length > 0 ? (
                state.adaptation_history.map((hist) => (
                  <tr key={hist.id} className="hover:bg-soc-hover transition-colors">
                    <td className="py-2 px-3 text-soc-muted whitespace-nowrap">{hist.timestamp}</td>
                    <td className="py-2 px-3 text-soc-dim">{hist.previous_strategy}</td>
                    <td className="py-2 px-3 text-soc-accent font-bold">{hist.new_strategy}</td>
                    <td className="py-2 px-3 text-soc-text truncate max-w-xs">{hist.trigger}</td>
                    <td className="py-2 px-3 text-emerald-400">{hist.decoy}</td>
                    <td className="py-2 px-3 text-soc-muted">{hist.outcome}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-soc-dim">
                    No historical adaptations recorded yet. Launch attack simulation to trigger the loop.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
