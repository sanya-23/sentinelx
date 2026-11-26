import React from 'react';
import {
  LayoutDashboard,
  Radio,
  Globe,
  Server,
  UserX,
  Cpu,
  Workflow,
  GitCommit,
  AlertTriangle,
  Flame,
  BookOpen,
  Activity,
  Settings,
  ChevronLeft,
  ChevronRight,
  ShieldAlert,
} from 'lucide-react';

export type NavItemKey =
  | 'overview'
  | 'live-monitoring'
  | 'threat-intel'
  | 'honeypots'
  | 'attackers'
  | 'ai-detection'
  | 'adaptive-deception'
  | 'attack-journey'
  | 'incident-response'
  | 'cyber-range'
  | 'skill-builder'
  | 'system-health'
  | 'settings';

interface SidebarProps {
  currentView: NavItemKey;
  onSelectView: (view: NavItemKey) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  isMobileOpen: boolean;
  onCloseMobile: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentView,
  onSelectView,
  collapsed,
  onToggleCollapse,
  isMobileOpen,
  onCloseMobile,
}) => {
  const navItems: Array<{
    key: NavItemKey;
    label: string;
    icon: React.ReactNode;
    badge?: string;
  }> = [
    { key: 'overview', label: 'Executive Overview', icon: <LayoutDashboard className="w-4 h-4" /> },
    { key: 'live-monitoring', label: 'Live Attack Monitoring', icon: <Radio className="w-4 h-4" />, badge: 'LIVE' },
    { key: 'threat-intel', label: 'Threat Intelligence', icon: <Globe className="w-4 h-4" /> },
    { key: 'honeypots', label: 'Honeypot Management', icon: <Server className="w-4 h-4" /> },
    { key: 'attackers', label: 'Attacker Profiling', icon: <UserX className="w-4 h-4" /> },
    { key: 'ai-detection', label: 'AI Detection Centre', icon: <Cpu className="w-4 h-4" /> },
    { key: 'adaptive-deception', label: 'Adaptive Deception', icon: <Workflow className="w-4 h-4" />, badge: 'LOOP' },
    { key: 'attack-journey', label: 'Attack Journey', icon: <GitCommit className="w-4 h-4" /> },
    { key: 'incident-response', label: 'Incident Response', icon: <AlertTriangle className="w-4 h-4" /> },
    { key: 'cyber-range', label: 'Cyber Range', icon: <Flame className="w-4 h-4" /> },
    { key: 'skill-builder', label: 'Skill Builder', icon: <BookOpen className="w-4 h-4" />, badge: '17' },
    { key: 'system-health', label: 'System Health', icon: <Activity className="w-4 h-4" /> },
    { key: 'settings', label: 'Settings', icon: <Settings className="w-4 h-4" /> },
  ];

  return (
    <>
      {/* Mobile Backdrop */}
      {isMobileOpen && (
        <div
          className="fixed inset-0 bg-black/60 z-40 md:hidden backdrop-blur-sm"
          onClick={onCloseMobile}
        />
      )}

      <aside
        className={`fixed top-0 bottom-0 left-0 z-50 flex flex-col bg-soc-secondary border-r border-soc-border transition-all duration-300 ${
          collapsed ? 'w-16' : 'w-64'
        } ${isMobileOpen ? 'translate-x-0' : '-translate-x-full md:translate-x-0'}`}
      >
        {/* Logo & Product Brand */}
        <div className="h-14 flex items-center justify-between px-3.5 border-b border-soc-border bg-soc-bg/40">
          <div className="flex items-center gap-2.5 overflow-hidden">
            <div className="w-8 h-8 rounded bg-gradient-to-br from-soc-accent via-sky-600 to-indigo-600 flex items-center justify-center shrink-0 shadow-soc-glow">
              <ShieldAlert className="w-5 h-5 text-soc-bg fill-current" />
            </div>
            {!collapsed && (
              <div className="flex flex-col min-w-0">
                <span className="text-sm font-bold tracking-widest text-soc-text font-mono truncate">
                  SENTINEL<span className="text-soc-accent">X</span>
                </span>
                <span className="text-[10px] text-soc-dim font-mono tracking-wider uppercase truncate">
                  Adaptive SOC & Deception
                </span>
              </div>
            )}
          </div>
          <button
            onClick={onToggleCollapse}
            className="hidden md:flex items-center justify-center w-6 h-6 rounded bg-soc-elevated/80 border border-soc-border text-soc-muted hover:text-soc-text hover:bg-soc-hover transition-colors"
            title={collapsed ? 'Expand Sidebar' : 'Collapse Sidebar'}
          >
            {collapsed ? <ChevronRight className="w-3.5 h-3.5" /> : <ChevronLeft className="w-3.5 h-3.5" />}
          </button>
        </div>

        {/* Nav Items List */}
        <div className="flex-1 overflow-y-auto py-3 px-2 space-y-1">
          {navItems.map((item) => {
            const isActive = currentView === item.key;
            return (
              <button
                key={item.key}
                onClick={() => {
                  onSelectView(item.key);
                  onCloseMobile();
                }}
                className={`relative w-full flex items-center gap-3 px-2.5 py-2 rounded-md font-sans text-xs transition-all group ${
                  isActive
                    ? 'bg-soc-elevated text-soc-accent font-medium border border-soc-accent/30 shadow-sm'
                    : 'text-soc-muted hover:text-soc-text hover:bg-soc-card/70'
                }`}
                title={collapsed ? item.label : undefined}
              >
                <div className={`shrink-0 ${isActive ? 'text-soc-accent' : 'text-soc-dim group-hover:text-soc-muted'}`}>
                  {item.icon}
                </div>

                {!collapsed && (
                  <span className="truncate flex-1 text-left tracking-wide">
                    {item.label}
                  </span>
                )}

                {!collapsed && item.badge && (
                  <span className={`text-[9px] font-mono font-bold px-1.5 py-0.5 rounded tracking-wider ${
                    item.badge === 'LIVE'
                      ? 'bg-rose-500/20 text-rose-400 border border-rose-500/40 animate-pulse'
                      : item.badge === 'LOOP'
                      ? 'bg-soc-accent/20 text-soc-accent border border-soc-accent/40'
                      : 'bg-soc-elevated text-soc-dim border border-soc-border'
                  }`}>
                    {item.badge}
                  </span>
                )}

                {/* Collapsed Tooltip */}
                {collapsed && (
                  <div className="absolute left-full ml-2 px-2.5 py-1 bg-soc-card border border-soc-border rounded text-xs font-medium text-soc-text whitespace-nowrap shadow-xl hidden group-hover:block z-50">
                    {item.label}
                  </div>
                )}
              </button>
            );
          })}
        </div>

        {/* Bottom Status / Mode Pin */}
        <div className="p-3 border-t border-soc-border bg-soc-bg/30">
          <div className="flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse shrink-0" />
            {!collapsed && (
              <div className="flex flex-col text-[11px] font-mono leading-tight truncate">
                <span className="text-soc-text font-medium">SOC DEFENSE: ACTIVE</span>
                <span className="text-soc-dim text-[9px]">ENGINE v2.4.0-ENT</span>
              </div>
            )}
          </div>
        </div>
      </aside>
    </>
  );
};
