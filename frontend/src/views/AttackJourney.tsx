import React, { useState, useEffect } from 'react';
import {
  GitCommit,
  ShieldAlert,
  Terminal,
  Clock,
  ChevronRight,
  ExternalLink,
  RefreshCw,
  Search,
  CheckCircle2,
  FileCode,
} from 'lucide-react';
import { AttackJourney, AttackJourneyStep } from '../types';
import { api } from '../services/api';

export const AttackJourneyView: React.FC = () => {
  const [journeys, setJourneys] = useState<AttackJourney[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedJourney, setSelectedJourney] = useState<AttackJourney | null>(null);
  const [selectedStep, setSelectedStep] = useState<AttackJourneyStep | null>(null);

  const fetchJourneys = async () => {
    try {
      setLoading(true);
      const res = await api.getAttackJourneys();
      setJourneys(res.journeys || []);
      if (res.journeys && res.journeys.length > 0) {
        setSelectedJourney(res.journeys[0]);
        if (res.journeys[0].steps && res.journeys[0].steps.length > 0) {
          setSelectedStep(res.journeys[0].steps[0]);
        }
      }
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchJourneys();
  }, []);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-soc-border pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-wide text-soc-text flex items-center gap-2">
            <GitCommit className="w-5 h-5 text-soc-accent" />
            ATTACK JOURNEY RECONSTRUCTION & MITRE ATT&CK MATRIX
          </h1>
          <p className="text-xs text-soc-muted mt-0.5">
            Step-by-Step Kill-Chain Correlation, Lateral Service Transitions & Forensic Evidence Inspection
          </p>
        </div>

        <button
          onClick={fetchJourneys}
          className="flex items-center gap-1.5 px-3 py-1.5 bg-soc-card border border-soc-border hover:bg-soc-hover text-soc-muted hover:text-soc-text rounded text-xs font-mono transition-colors"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Reconstruct Journeys
        </button>
      </div>

      {/* Journey Selector Session Bar */}
      <div className="flex items-center gap-2 overflow-x-auto pb-2">
        {journeys.map((j) => (
          <button
            key={j.session_id}
            onClick={() => {
              setSelectedJourney(j);
              if (j.steps && j.steps.length > 0) setSelectedStep(j.steps[0]);
            }}
            className={`px-3 py-2 rounded border font-mono text-xs whitespace-nowrap transition-colors flex items-center gap-2 ${
              selectedJourney?.session_id === j.session_id
                ? 'bg-soc-elevated border-soc-accent text-soc-accent font-bold shadow-soc-glow'
                : 'bg-soc-card border-soc-border text-soc-muted hover:text-soc-text'
            }`}
          >
            <span>{j.session_id}</span>
            <span className="text-[10px] text-soc-dim">({j.attacker_ip})</span>
          </button>
        ))}
      </div>

      {selectedJourney && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Interactive Timeline & MITRE Steps (2 cols) */}
          <div className="lg:col-span-2 space-y-4">
            <div className="bg-soc-card border border-soc-border rounded-lg p-5">
              <div className="flex items-center justify-between mb-4 border-b border-soc-border pb-3">
                <div className="flex items-center gap-3">
                  <span className="text-xs font-bold font-mono text-soc-text">
                    SESSION: {selectedJourney.session_id}
                  </span>
                  <span className="text-xs font-mono text-rose-400">
                    SRC IP: {selectedJourney.attacker_ip}
                  </span>
                </div>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-950/40 text-emerald-400 border border-emerald-500/30 uppercase font-bold">
                  {selectedJourney.status}
                </span>
              </div>

              {/* Vertical Interactive Step Timeline */}
              <div className="relative pl-6 space-y-6 before:absolute before:left-2 before:top-2 before:bottom-2 before:w-0.5 before:bg-soc-border">
                {selectedJourney.steps.map((step, idx) => {
                  const isSelected = selectedStep?.id === step.id;
                  return (
                    <div
                      key={step.id}
                      onClick={() => setSelectedStep(step)}
                      className={`cursor-pointer relative p-3.5 rounded-lg border transition-all duration-200 ${
                        isSelected
                          ? 'bg-soc-elevated border-soc-accent shadow-soc-glow'
                          : 'bg-soc-secondary border-soc-border/70 hover:border-soc-border'
                      }`}
                    >
                      {/* Timeline dot */}
                      <span className={`absolute -left-[27px] top-4 w-3.5 h-3.5 rounded-full border-2 border-soc-bg ${
                        isSelected ? 'bg-soc-accent ring-2 ring-soc-accent/40' : 'bg-soc-dim'
                      }`} />

                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 mb-1.5 font-mono text-xs">
                        <div className="flex items-center gap-2">
                          <span className="font-bold text-soc-accent uppercase tracking-wider text-[11px]">
                            {step.phase}
                          </span>
                          <span className="text-soc-dim">&bull;</span>
                          <span className="text-amber-400 font-bold bg-amber-950/40 px-1.5 py-0.5 rounded border border-amber-500/30 text-[10px]">
                            {step.technique_id}: {step.technique_name}
                          </span>
                        </div>
                        <span className="text-[10px] text-soc-dim">{step.timestamp}</span>
                      </div>

                      <p className="text-xs text-soc-text font-sans leading-relaxed mb-2">
                        {step.description}
                      </p>

                      <div className="flex items-center justify-between text-[11px] font-mono pt-2 border-t border-soc-border/40">
                        <span className="text-soc-dim">
                          Honeypot: <strong className="text-soc-text">{step.honeypot}</strong>
                        </span>
                        <span className="text-soc-accent flex items-center gap-1 hover:underline">
                          Inspect Evidence <ChevronRight className="w-3 h-3" />
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Underlying Evidence Panel (1 col) */}
          <div className="bg-soc-card border border-soc-border rounded-lg p-5 font-sans flex flex-col">
            <div className="border-b border-soc-border pb-3 mb-4 flex items-center justify-between">
              <h3 className="text-sm font-bold font-mono tracking-wide text-soc-text flex items-center gap-2">
                <FileCode className="w-4 h-4 text-emerald-400" />
                STEP EVIDENCE PAYLOAD
              </h3>
              {selectedStep && (
                <span className="text-xs font-mono text-amber-400 font-bold">
                  {selectedStep.technique_id}
                </span>
              )}
            </div>

            {selectedStep ? (
              <div className="space-y-4 flex-1 text-xs font-mono">
                <div className="bg-soc-secondary p-3 rounded border border-soc-border space-y-2">
                  <div className="flex justify-between">
                    <span className="text-soc-dim">TECHNIQUE:</span>
                    <span className="text-amber-400 font-bold">{selectedStep.technique_name}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-soc-dim">TIMESTAMP:</span>
                    <span className="text-soc-muted">{selectedStep.timestamp}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-soc-dim">HONEYPOT:</span>
                    <span className="text-soc-accent">{selectedStep.honeypot}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-soc-dim">STATUS:</span>
                    <span className="text-emerald-400 font-bold uppercase">{selectedStep.status}</span>
                  </div>
                </div>

                <div>
                  <h4 className="text-xs font-bold uppercase tracking-wider text-soc-muted mb-2 flex items-center gap-1.5">
                    <Terminal className="w-3.5 h-3.5 text-soc-accent" />
                    Captured Evidence / Shell Execution
                  </h4>
                  <div className="bg-black/90 p-3.5 rounded border border-soc-border text-emerald-400 text-[11px] leading-relaxed max-h-72 overflow-y-auto">
                    <pre>{selectedStep.raw_evidence}</pre>
                  </div>
                </div>

                <div className="p-3 bg-soc-secondary/60 rounded border border-soc-border text-[11px] text-soc-dim font-sans leading-relaxed">
                  <strong>Kill-Chain Reconstruction:</strong> Correlated from packet captures and virtual pseudo-terminal logs recorded inside the honeypot container.
                </div>
              </div>
            ) : (
              <div className="py-12 text-center text-soc-dim text-xs font-mono">
                Click any step on the timeline to inspect the underlying raw evidence.
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
