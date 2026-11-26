import React, { useState } from 'react';
import {
  Search,
  Bell,
  SlidersHorizontal,
  User,
  ShieldCheck,
  FlaskConical,
  Wifi,
  Menu,
  CheckCircle2,
  AlertCircle,
  Database,
} from 'lucide-react';

interface TopNavProps {
  onOpenMobileSidebar: () => void;
  environment: 'production' | 'cyber-range';
  onChangeEnvironment: (env: 'production' | 'cyber-range') => void;
  isConnected: boolean;
  onOpenSettings: () => void;
}

export const TopNav: React.FC<TopNavProps> = ({
  onOpenMobileSidebar,
  environment,
  onChangeEnvironment,
  isConnected,
  onOpenSettings,
}) => {
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');

  const notifications = [
    { id: '1', title: 'Adaptive Deception Triggered', desc: 'Auto-deployed Cowrie SSH Tarpit for IP 192.168.1.105', time: '2m ago', severity: 'high' },
    { id: '2', title: 'Brute-force Anomaly Flagged', desc: 'AI Detector marked 88 failed auth attempts on Port 22', time: '5m ago', severity: 'critical' },
    { id: '3', title: 'Threat Intelligence Sync Complete', desc: 'AlienVault OTX + AbuseIPDB updated 4,200 IOCs', time: '14m ago', severity: 'info' },
  ];

  return (
    <header className="h-14 bg-soc-secondary/80 backdrop-blur border-b border-soc-border px-4 flex items-center justify-between sticky top-0 z-30">
      <div className="flex items-center gap-3">
        {/* Mobile menu button */}
        <button
          onClick={onOpenMobileSidebar}
          className="md:hidden p-1.5 rounded-md text-soc-muted hover:text-soc-text hover:bg-soc-elevated transition-colors"
        >
          <Menu className="w-5 h-5" />
        </button>

        {/* Global SOC Search */}
        <div className="relative w-64 md:w-80">
          <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-soc-dim" />
          <input
            type="text"
            placeholder="Search IP, Hash, CVE, Honeypot, Session ID..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full bg-soc-card border border-soc-border rounded-md pl-9 pr-3 py-1.5 text-xs text-soc-text placeholder-soc-dim focus:outline-none focus:border-soc-accent/50 focus:ring-1 focus:ring-soc-accent/30 font-mono transition-all"
          />
        </div>

        {/* Real vs Demonstration Data Banner / Indicator */}
        <div className="hidden lg:flex items-center gap-1.5 px-2.5 py-1 rounded bg-soc-card border border-soc-border text-[11px] font-mono">
          <Database className="w-3.5 h-3.5 text-soc-accent" />
          <span className="text-soc-dim">SOURCE:</span>
          {environment === 'production' ? (
            <span className="text-emerald-400 font-medium flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
              LIVE TELEMETRY (REAL)
            </span>
          ) : (
            <span className="text-amber-400 font-medium flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-amber-500 animate-pulse" />
              CYBER RANGE SIMULATION (DEMO)
            </span>
          )}
        </div>
      </div>

      {/* Right controls */}
      <div className="flex items-center gap-2.5">
        {/* Environment Selector Switcher */}
        <div className="flex items-center bg-soc-card p-0.5 rounded-md border border-soc-border text-xs font-mono">
          <button
            onClick={() => onChangeEnvironment('production')}
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded text-[11px] transition-colors ${
              environment === 'production'
                ? 'bg-soc-elevated text-emerald-400 font-medium shadow-sm'
                : 'text-soc-muted hover:text-soc-text'
            }`}
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">Enterprise SOC</span>
          </button>
          <button
            onClick={() => onChangeEnvironment('cyber-range')}
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded text-[11px] transition-colors ${
              environment === 'cyber-range'
                ? 'bg-amber-500/20 text-amber-400 font-medium border border-amber-500/30'
                : 'text-soc-muted hover:text-soc-text'
            }`}
          >
            <FlaskConical className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">Lab Mode</span>
          </button>
        </div>

        {/* Live Stream Status Indicator */}
        <div
          className={`flex items-center gap-1.5 px-2.5 py-1 rounded border text-[11px] font-mono ${
            isConnected
              ? 'bg-emerald-950/40 border-emerald-500/30 text-emerald-400'
              : 'bg-rose-950/40 border-rose-500/30 text-rose-400'
          }`}
          title={isConnected ? 'WebSocket Stream Connected' : 'Stream Disconnected (Polling Mode)'}
        >
          <Wifi className={`w-3.5 h-3.5 ${isConnected ? 'text-emerald-400' : 'text-rose-400'}`} />
          <span className="hidden md:inline">{isConnected ? 'LIVE WS' : 'POLLING'}</span>
        </div>

        {/* Notification Bell */}
        <div className="relative">
          <button
            onClick={() => setNotificationsOpen(!notificationsOpen)}
            className="p-2 rounded-md bg-soc-card border border-soc-border text-soc-muted hover:text-soc-text hover:bg-soc-hover transition-colors relative"
            title="Incident Notifications"
          >
            <Bell className="w-4 h-4" />
            <span className="absolute top-1 right-1 w-2 h-2 rounded-full bg-rose-500 animate-ping" />
            <span className="absolute top-1 right-1 w-2 h-2 rounded-full bg-rose-500" />
          </button>

          {/* Notifications Dropdown */}
          {notificationsOpen && (
            <div className="absolute right-0 mt-2 w-80 bg-soc-card border border-soc-border rounded-lg shadow-2xl z-50 overflow-hidden font-sans">
              <div className="p-3 border-b border-soc-border flex items-center justify-between bg-soc-secondary">
                <span className="text-xs font-semibold uppercase tracking-wider text-soc-text">
                  SOC Notifications
                </span>
                <span className="text-[10px] font-mono bg-soc-elevated text-soc-muted px-1.5 py-0.5 rounded">
                  3 New
                </span>
              </div>
              <div className="divide-y divide-soc-border/50 max-h-72 overflow-y-auto">
                {notifications.map((n) => (
                  <div key={n.id} className="p-3 hover:bg-soc-hover/50 transition-colors">
                    <div className="flex items-center justify-between text-xs mb-1">
                      <span className="font-medium text-soc-text">{n.title}</span>
                      <span className="text-[10px] font-mono text-soc-dim">{n.time}</span>
                    </div>
                    <p className="text-[11px] text-soc-muted leading-tight">{n.desc}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* User Profile */}
        <div className="flex items-center gap-2 pl-2 border-l border-soc-border">
          <div className="w-7 h-7 rounded bg-soc-elevated border border-soc-border flex items-center justify-center text-soc-accent font-mono text-xs">
            <User className="w-4 h-4" />
          </div>
          <div className="hidden xl:flex flex-col text-left">
            <span className="text-xs font-medium text-soc-text leading-tight">SecOps Admin</span>
            <span className="text-[10px] font-mono text-emerald-400 leading-tight">Tier-3 Analyst</span>
          </div>
        </div>

        {/* Settings Shortcut */}
        <button
          onClick={onOpenSettings}
          className="p-2 rounded-md bg-soc-card border border-soc-border text-soc-muted hover:text-soc-text hover:bg-soc-hover transition-colors"
          title="Settings"
        >
          <SlidersHorizontal className="w-4 h-4" />
        </button>
      </div>
    </header>
  );
};
