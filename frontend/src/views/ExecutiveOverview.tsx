import React, { useEffect, useState } from 'react';
import {
  ShieldAlert,
  Server,
  Activity,
  AlertTriangle,
  UserX,
  Cpu,
  RefreshCw,
  Workflow,
  ArrowRight,
  TrendingUp,
  HardDrive,
  Database,
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  PieChart,
  Pie,
  Cell,
  Legend,
} from 'recharts';
import { StatCard } from '../components/common/StatCard';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { StatusIndicator } from '../components/common/StatusIndicator';
import { EmptyState } from '../components/common/EmptyState';
import { api } from '../services/api';
import { NavItemKey } from '../components/layout/Sidebar';

interface ExecutiveOverviewProps {
  onNavigate: (view: NavItemKey) => void;
}

export const ExecutiveOverview: React.FC<ExecutiveOverviewProps> = ({ onNavigate }) => {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchOverview = async () => {
    try {
      setLoading(true);
      setError(null);
      const res = await api.getOverview();
      setData(res);
    } catch (err: any) {
      setError(err.message || 'Failed to load SOC overview');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchOverview();
    const interval = setInterval(fetchOverview, 10000);
    return () => clearInterval(interval);
  }, []);

  if (loading && !data) {
    return (
      <div className="flex items-center justify-center h-96 font-mono text-xs text-soc-accent">
        <RefreshCw className="w-5 h-5 animate-spin mr-2" />
        INITIALIZING EXECUTIVE SOC TELEMETRY...
      </div>
    );
  }

  if (error && !data) {
    return (
      <EmptyState
        title="Telemetry Ingestion Unavailable"
        description="Could not connect to the SentinelX ingestion service. Verify that the backend daemon is running or launch simulation data."
        actionText="Retry Connection"
        onAction={fetchOverview}
      />
    );
  }

  const {
    kpis = [],
    timeline = [],
    threatDistribution = [],
    recentIncidents = [],
    adaptiveActivity = [],
    detectionPerformance = { precision: 99.2, recall: 98.7, f1: 98.9, fpr: 0.8 },
    systemHealth = { cpu_percent: 24, memory_percent: 42, disk_percent: 36, db_status: 'connected', ingestion_rate_eps: 145 },
  } = data || {};

  const THREAT_COLORS = ['#EF4444', '#F59E0B', '#38BDF8', '#8B5CF6', '#10B981'];

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-soc-border pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-wide text-soc-text flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-soc-accent" />
            EXECUTIVE SOC OVERVIEW
          </h1>
          <p className="text-xs text-soc-muted mt-0.5">
            Real-time Threat Telemetry, Deception Engine Metrics & AI Defense Operations
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={fetchOverview}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-soc-card border border-soc-border hover:bg-soc-hover text-soc-muted hover:text-soc-text rounded text-xs font-mono transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
          <button
            onClick={() => onNavigate('cyber-range')}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-soc-accent/10 border border-soc-accent/40 text-soc-accent hover:bg-soc-accent/20 rounded text-xs font-mono transition-colors"
          >
            Launch Cyber Attack Test
          </button>
        </div>
      </div>

      {/* TOP KPI CARDS (6 Metrics) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3.5">
        {kpis.map((kpi: any) => (
          <StatCard
            key={kpi.id}
            label={kpi.label}
            value={kpi.value}
            changePercent={kpi.changePercent}
            trend={kpi.trend}
            status={kpi.status}
            tooltip={kpi.tooltip}
            icon={
              kpi.id === 'events' ? <Activity className="w-4 h-4" /> :
              kpi.id === 'honeypots' ? <Server className="w-4 h-4" /> :
              kpi.id === 'sessions' ? <TrendingUp className="w-4 h-4" /> :
              kpi.id === 'incidents' ? <AlertTriangle className="w-4 h-4" /> :
              kpi.id === 'profiles' ? <UserX className="w-4 h-4" /> :
              <Cpu className="w-4 h-4" />
            }
          />
        ))}
      </div>

      {/* CHARTS ROW: Threat Timeline & Threat Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Threat Activity Timeline (2 Cols) */}
        <div className="lg:col-span-2 bg-soc-card border border-soc-border rounded-lg p-4">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold tracking-wide text-soc-text flex items-center gap-2">
                <Activity className="w-4 h-4 text-soc-accent" />
                THREAT ACTIVITY TIMELINE
              </h3>
              <p className="text-[11px] text-soc-muted">Captured decoy telemetry volume vs mitigated threats</p>
            </div>
            <span className="text-[10px] font-mono bg-soc-elevated px-2 py-0.5 rounded text-soc-muted border border-soc-border">
              24-HOUR WINDOW
            </span>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={timeline} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="eventColor" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#38BDF8" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#38BDF8" stopOpacity={0.0} />
                  </linearGradient>
                  <linearGradient id="blockedColor" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#EF4444" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#EF4444" stopOpacity={0.0} />
                  </linearGradient>
                </defs>
                <XAxis dataKey="time" stroke="#64748B" fontSize={10} tickLine={false} />
                <YAxis stroke="#64748B" fontSize={10} tickLine={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#101827', borderColor: '#1E293B', borderRadius: '6px', fontSize: '11px' }}
                  itemStyle={{ color: '#F8FAFC' }}
                />
                <Area type="monotone" dataKey="events" stroke="#38BDF8" strokeWidth={2} fillOpacity={1} fill="url(#eventColor)" name="Total Events" />
                <Area type="monotone" dataKey="blocked" stroke="#EF4444" strokeWidth={2} fillOpacity={1} fill="url(#blockedColor)" name="Deceived / Blocked" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Threat Category Distribution (1 Col) */}
        <div className="bg-soc-card border border-soc-border rounded-lg p-4 flex flex-col">
          <div className="flex items-center justify-between mb-2">
            <div>
              <h3 className="text-sm font-semibold tracking-wide text-soc-text">
                THREAT DISTRIBUTION
              </h3>
              <p className="text-[11px] text-soc-muted">Observed attack vectors across honeypots</p>
            </div>
          </div>

          <div className="h-52 w-full flex-1">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={threatDistribution}
                  dataKey="count"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={50}
                  outerRadius={75}
                  paddingAngle={3}
                >
                  {threatDistribution.map((entry: any, index: number) => (
                    <Cell key={`cell-${index}`} fill={THREAT_COLORS[index % THREAT_COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ backgroundColor: '#101827', borderColor: '#1E293B', borderRadius: '6px', fontSize: '11px' }}
                  itemStyle={{ color: '#F8FAFC' }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>

          <div className="grid grid-cols-2 gap-2 pt-2 border-t border-soc-border/60 text-xs font-mono">
            {threatDistribution.map((t: any, idx: number) => (
              <div key={t.name} className="flex items-center gap-1.5 truncate">
                <span className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: THREAT_COLORS[idx % THREAT_COLORS.length] }} />
                <span className="text-soc-muted truncate text-[11px]">{t.name}</span>
                <span className="text-soc-text font-bold ml-auto text-[11px]">{t.count}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* LOWER ROW: Recent Incidents & Adaptive Deception Feed */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Recent Critical Incidents */}
        <div className="bg-soc-card border border-soc-border rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold tracking-wide text-soc-text flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-rose-400" />
              RECENT CRITICAL INCIDENTS
            </h3>
            <button
              onClick={() => onNavigate('incident-response')}
              className="text-xs font-mono text-soc-accent hover:underline flex items-center gap-1"
            >
              View All <ArrowRight className="w-3 h-3" />
            </button>
          </div>

          <div className="divide-y divide-soc-border/60">
            {recentIncidents.slice(0, 4).map((inc: any) => (
              <div key={inc.id} className="py-2.5 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 mb-0.5">
                    <SeverityBadge severity={inc.severity} size="sm" />
                    <span className="font-mono text-xs text-soc-text font-medium truncate">
                      {inc.title}
                    </span>
                  </div>
                  <div className="flex items-center gap-3 text-[11px] font-mono text-soc-dim">
                    <span>SRC: <span className="text-soc-muted">{inc.source_ip}</span></span>
                    <span>HONEYPOT: <span className="text-soc-muted">{inc.affected_honeypot}</span></span>
                    <span>{inc.created_at}</span>
                  </div>
                </div>

                <span className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase tracking-wider ${
                  inc.status === 'contained' ? 'bg-emerald-950/40 text-emerald-400 border border-emerald-500/30' :
                  inc.status === 'investigating' ? 'bg-amber-950/40 text-amber-400 border border-amber-500/30' :
                  'bg-rose-950/40 text-rose-400 border border-rose-500/30'
                }`}>
                  {inc.status}
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* Adaptive Deception Activity */}
        <div className="bg-soc-card border border-soc-border rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold tracking-wide text-soc-text flex items-center gap-2">
              <Workflow className="w-4 h-4 text-soc-accent" />
              ADAPTIVE DECEPTION ACTIVITY
            </h3>
            <button
              onClick={() => onNavigate('adaptive-deception')}
              className="text-xs font-mono text-soc-accent hover:underline flex items-center gap-1"
            >
              Control Centre <ArrowRight className="w-3 h-3" />
            </button>
          </div>

          <div className="divide-y divide-soc-border/60">
            {adaptiveActivity.slice(0, 4).map((act: any) => (
              <div key={act.id} className="py-2.5">
                <div className="flex items-center justify-between text-xs mb-1">
                  <span className="font-mono font-medium text-soc-text flex items-center gap-1.5">
                    <span className="w-1.5 h-1.5 rounded-full bg-soc-accent" />
                    Strategy Switch: {act.new_strategy}
                  </span>
                  <span className="text-[10px] font-mono text-soc-dim">{act.timestamp}</span>
                </div>
                <p className="text-[11px] text-soc-muted leading-tight mb-1">
                  <strong className="text-soc-text">Trigger:</strong> {act.trigger} — {act.reason}
                </p>
                <div className="flex items-center gap-3 text-[10px] font-mono text-soc-dim">
                  <span>DECOY: <span className="text-soc-accent">{act.decoy}</span></span>
                  <span>OUTCOME: <span className="text-emerald-400">{act.outcome}</span></span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* PERFORMANCE & SYSTEM HEALTH ROW */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Detection Performance Metrics */}
        <div className="bg-soc-card border border-soc-border rounded-lg p-4">
          <h3 className="text-sm font-semibold tracking-wide text-soc-text mb-3 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-soc-accent2" />
            AI DETECTION PERFORMANCE (EVALUATION DATA)
          </h3>

          <div className="grid grid-cols-4 gap-3 text-center">
            <div className="bg-soc-secondary p-3 rounded border border-soc-border">
              <span className="text-[10px] font-mono text-soc-dim uppercase">Precision</span>
              <div className="text-xl font-bold font-mono text-emerald-400 mt-1">
                {detectionPerformance.precision}%
              </div>
            </div>
            <div className="bg-soc-secondary p-3 rounded border border-soc-border">
              <span className="text-[10px] font-mono text-soc-dim uppercase">Recall</span>
              <div className="text-xl font-bold font-mono text-emerald-400 mt-1">
                {detectionPerformance.recall}%
              </div>
            </div>
            <div className="bg-soc-secondary p-3 rounded border border-soc-border">
              <span className="text-[10px] font-mono text-soc-dim uppercase">F1-Score</span>
              <div className="text-xl font-bold font-mono text-soc-accent mt-1">
                {detectionPerformance.f1}%
              </div>
            </div>
            <div className="bg-soc-secondary p-3 rounded border border-soc-border">
              <span className="text-[10px] font-mono text-soc-dim uppercase">False Positive Rate</span>
              <div className="text-xl font-bold font-mono text-amber-400 mt-1">
                {detectionPerformance.fpr}%
              </div>
            </div>
          </div>
        </div>

        {/* System Health */}
        <div className="bg-soc-card border border-soc-border rounded-lg p-4">
          <h3 className="text-sm font-semibold tracking-wide text-soc-text mb-3 flex items-center gap-2">
            <HardDrive className="w-4 h-4 text-emerald-400" />
            SYSTEM ENGINE HEALTH
          </h3>

          <div className="grid grid-cols-4 gap-3">
            <div className="bg-soc-secondary p-2.5 rounded border border-soc-border">
              <div className="flex justify-between text-[11px] font-mono text-soc-dim mb-1">
                <span>CPU</span>
                <span className="text-soc-text font-bold">{systemHealth.cpu_percent}%</span>
              </div>
              <div className="w-full bg-soc-elevated h-1.5 rounded-full overflow-hidden">
                <div className="bg-soc-accent h-full rounded-full" style={{ width: `${systemHealth.cpu_percent}%` }} />
              </div>
            </div>

            <div className="bg-soc-secondary p-2.5 rounded border border-soc-border">
              <div className="flex justify-between text-[11px] font-mono text-soc-dim mb-1">
                <span>MEMORY</span>
                <span className="text-soc-text font-bold">{systemHealth.memory_percent}%</span>
              </div>
              <div className="w-full bg-soc-elevated h-1.5 rounded-full overflow-hidden">
                <div className="bg-emerald-400 h-full rounded-full" style={{ width: `${systemHealth.memory_percent}%` }} />
              </div>
            </div>

            <div className="bg-soc-secondary p-2.5 rounded border border-soc-border">
              <div className="flex justify-between text-[11px] font-mono text-soc-dim mb-1">
                <span>DATABASE</span>
                <span className="text-emerald-400 font-bold uppercase">{systemHealth.db_status}</span>
              </div>
              <StatusIndicator status="healthy" text="SQLITE WAL" />
            </div>

            <div className="bg-soc-secondary p-2.5 rounded border border-soc-border">
              <div className="flex justify-between text-[11px] font-mono text-soc-dim mb-1">
                <span>INGESTION</span>
                <span className="text-soc-text font-bold">{systemHealth.ingestion_rate_eps} EPS</span>
              </div>
              <StatusIndicator status="active" text="PIPELINE OK" />
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
