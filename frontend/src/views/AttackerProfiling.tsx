import React, { useState, useEffect } from 'react';
import {
  UserX,
  Search,
  Key,
  Terminal,
  Clock,
  ShieldAlert,
  ChevronRight,
  X,
  RefreshCw,
  Globe,
  Activity,
  AlertTriangle,
} from 'lucide-react';
import { AttackerProfile } from '../types';
import { api } from '../services/api';

export const AttackerProfiling: React.FC = () => {
  const [profiles, setProfiles] = useState<AttackerProfile[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedProfile, setSelectedProfile] = useState<AttackerProfile | null>(null);

  const fetchProfiles = async () => {
    try {
      const res = await api.getAttackerProfiles();
      setProfiles(res.profiles || []);
      if (res.profiles && res.profiles.length > 0 && !selectedProfile) {
        setSelectedProfile(res.profiles[0]);
      }
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchProfiles();
  }, []);

  const filteredProfiles = profiles.filter((p) => {
    if (!searchQuery) return true;
    const q = searchQuery.toLowerCase();
    return (
      p.ip.toLowerCase().includes(q) ||
      p.country.toLowerCase().includes(q) ||
      p.id.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-soc-border pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-wide text-soc-text flex items-center gap-2">
            <UserX className="w-5 h-5 text-rose-400" />
            ATTACKER BEHAVIOURAL PROFILING & THREAT ACTOR TELEMETRY
          </h1>
          <p className="text-xs text-soc-muted mt-0.5">
            Heuristic Footprinting, Command Execution Signatures & Credential Stuffing Analysis
          </p>
        </div>

        <button
          onClick={fetchProfiles}
          className="flex items-center gap-1.5 px-3 py-1.5 bg-soc-card border border-soc-border hover:bg-soc-hover text-soc-muted hover:text-soc-text rounded text-xs font-mono transition-colors"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Refresh Profiles
        </button>
      </div>

      {/* Search & Statistics Bar */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 bg-soc-card border border-soc-border rounded-lg p-3.5">
        <div className="relative w-full sm:w-72">
          <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-soc-dim" />
          <input
            type="text"
            placeholder="Search Profile ID or IP..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full bg-soc-secondary border border-soc-border rounded pl-8 pr-3 py-1.5 text-xs text-soc-text font-mono focus:outline-none focus:border-soc-accent"
          />
        </div>

        <div className="flex items-center gap-4 text-xs font-mono text-soc-muted">
          <span>Active Profiles: <strong className="text-soc-text">{profiles.length}</strong></span>
          <span>High-Risk Flags: <strong className="text-rose-400">{profiles.filter(p => p.risk_score >= 80).length}</strong></span>
        </div>
      </div>

      {/* Main Grid: Profiles List & Detailed Profile Drawer */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Profiles List (2 cols) */}
        <div className="lg:col-span-2 space-y-3">
          {filteredProfiles.map((p) => {
            const isSelected = selectedProfile?.id === p.id;
            return (
              <div
                key={p.id}
                onClick={() => setSelectedProfile(p)}
                className={`cursor-pointer bg-soc-card border rounded-lg p-4 transition-all duration-200 hover:border-soc-accent/50 ${
                  isSelected ? 'bg-soc-elevated border-soc-accent shadow-soc-glow' : 'border-soc-border'
                }`}
              >
                <div className="flex items-center justify-between mb-2">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-mono font-bold text-soc-accent">{p.id}</span>
                    <span className="text-sm font-bold font-mono text-soc-text">{p.ip}</span>
                    <span className="text-[11px] font-mono text-soc-dim">({p.country})</span>
                  </div>

                  <div className="flex items-center gap-2">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase tracking-wider ${
                      p.risk_score >= 80 ? 'bg-rose-950/60 text-rose-400 border border-rose-500/40' :
                      p.risk_score >= 50 ? 'bg-amber-950/60 text-amber-400 border border-amber-500/40' :
                      'bg-slate-800 text-slate-300 border border-slate-700'
                    }`}>
                      RISK SCORE: {p.risk_score}/100
                    </span>
                    <ChevronRight className="w-4 h-4 text-soc-dim" />
                  </div>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 py-2 border-y border-soc-border/50 text-xs font-mono">
                  <div>
                    <span className="text-soc-dim text-[10px] block">FIRST SEEN</span>
                    <span className="text-soc-muted truncate">{p.first_seen}</span>
                  </div>
                  <div>
                    <span className="text-soc-dim text-[10px] block">LAST SEEN</span>
                    <span className="text-soc-muted truncate">{p.last_seen}</span>
                  </div>
                  <div>
                    <span className="text-soc-dim text-[10px] block">TARGETED SERVICES</span>
                    <span className="text-soc-text font-medium truncate">{p.services_targeted.join(', ')}</span>
                  </div>
                  <div>
                    <span className="text-soc-dim text-[10px] block">SESSIONS</span>
                    <span className="text-emerald-400 font-bold">{p.session_count} Decoy Sessions</span>
                  </div>
                </div>

                {/* Behavioral Pattern Badges */}
                <div className="mt-2.5 flex flex-wrap gap-1.5">
                  {p.behavioral_patterns.map((pat, i) => (
                    <span key={i} className="px-2 py-0.5 rounded bg-soc-secondary border border-soc-border text-[10px] font-mono text-soc-muted">
                      {pat}
                    </span>
                  ))}
                </div>
              </div>
            );
          })}
        </div>

        {/* Selected Attacker Deep Investigation Panel (1 col) */}
        <div className="bg-soc-card border border-soc-border rounded-lg p-5 font-sans flex flex-col">
          <div className="border-b border-soc-border pb-3 mb-4 flex items-center justify-between">
            <h3 className="text-sm font-bold font-mono tracking-wide text-soc-text flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-soc-accent" />
              PROFILE HEURISTICS
            </h3>
            {selectedProfile && (
              <span className="text-xs font-mono font-bold text-rose-400">
                {selectedProfile.ip}
              </span>
            )}
          </div>

          {selectedProfile ? (
            <div className="space-y-4 flex-1 text-xs font-mono">
              {/* Attempted Credentials Observed in Honeypot */}
              <div>
                <h4 className="text-xs font-bold uppercase tracking-wider text-soc-muted mb-2 flex items-center gap-1.5">
                  <Key className="w-3.5 h-3.5 text-soc-accent" />
                  Attempted Decoy Credentials
                </h4>
                <div className="bg-soc-secondary p-3 rounded border border-soc-border space-y-1.5 max-h-36 overflow-y-auto">
                  {selectedProfile.attempted_credentials.map((cred, i) => (
                    <div key={i} className="flex justify-between items-center text-[11px]">
                      <span className="text-soc-text">
                        <strong className="text-soc-accent">{cred.username}</strong>:{cred.password || '******'}
                      </span>
                      <span className="text-soc-dim">{cred.count} attempts</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Observed Terminal Commands in Tarpit/Sandbox */}
              <div>
                <h4 className="text-xs font-bold uppercase tracking-wider text-soc-muted mb-2 flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5 text-emerald-400" />
                  Captured Shell Invocations
                </h4>
                <div className="bg-black/80 p-3 rounded border border-soc-border text-emerald-400 space-y-1 text-[11px] max-h-40 overflow-y-auto">
                  {selectedProfile.commands_observed.map((cmd, i) => (
                    <div key={i} className="leading-relaxed">$ {cmd}</div>
                  ))}
                </div>
              </div>

              {/* MITRE ATT&CK Techniques */}
              <div>
                <h4 className="text-xs font-bold uppercase tracking-wider text-soc-muted mb-2">
                  Mapped ATT&CK Techniques
                </h4>
                <div className="flex flex-wrap gap-1.5">
                  {selectedProfile.mitre_techniques.map((tech, i) => (
                    <span key={i} className="px-2 py-0.5 rounded bg-soc-elevated border border-soc-border text-[10px] text-amber-400 font-bold">
                      {tech}
                    </span>
                  ))}
                </div>
              </div>

              <div className="p-3 bg-soc-secondary/60 rounded border border-soc-border text-[11px] text-soc-dim font-sans leading-relaxed">
                <strong>Attribution Notice:</strong> Profiles record heuristic behavior and infrastructure interactions. IP addresses are infrastructure entities and must not be used to claim legal or human identity.
              </div>
            </div>
          ) : (
            <div className="py-12 text-center text-soc-dim text-xs font-mono">
              Select an attacker profile to inspect observed credentials and payload commands.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
