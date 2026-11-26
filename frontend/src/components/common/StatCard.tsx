import React from 'react';
import { HelpCircle, TrendingUp, TrendingDown } from 'lucide-react';

interface StatCardProps {
  label: string;
  value: string | number;
  changePercent?: number;
  trend?: number[];
  status?: 'normal' | 'warning' | 'critical' | 'optimal';
  tooltip?: string;
  icon?: React.ReactNode;
}

export const StatCard: React.FC<StatCardProps> = ({
  label,
  value,
  changePercent,
  trend = [],
  status = 'normal',
  tooltip,
  icon,
}) => {
  const statusColors = {
    normal: 'border-soc-border hover:border-soc-accent/50',
    optimal: 'border-emerald-500/30 hover:border-emerald-500/60',
    warning: 'border-amber-500/30 hover:border-amber-500/60',
    critical: 'border-rose-500/30 hover:border-rose-500/70 shadow-soc-critical',
  };

  const statusGlow = {
    normal: 'bg-soc-accent/10 text-soc-accent',
    optimal: 'bg-emerald-500/10 text-emerald-400',
    warning: 'bg-amber-500/10 text-amber-400',
    critical: 'bg-rose-500/10 text-rose-400',
  };

  return (
    <div className={`relative bg-soc-card border rounded-lg p-4 transition-all duration-200 group ${statusColors[status]}`}>
      <div className="flex items-center justify-between mb-2">
        <span className="text-xs font-medium text-soc-muted tracking-wider uppercase flex items-center gap-1.5">
          {label}
          {tooltip && (
            <span className="relative group/tooltip cursor-help inline-block">
              <HelpCircle className="w-3.5 h-3.5 text-soc-dim hover:text-soc-muted transition-colors" />
              <div className="absolute bottom-full left-1/2 -translate-x-1/2 mb-2 hidden group-hover/tooltip:block w-48 p-2 bg-soc-secondary border border-soc-border rounded text-[11px] text-soc-text normal-case shadow-xl z-30">
                {tooltip}
              </div>
            </span>
          )}
        </span>
        {icon && (
          <div className={`p-1.5 rounded ${statusGlow[status]}`}>
            {icon}
          </div>
        )}
      </div>

      <div className="flex items-baseline justify-between mt-1">
        <div className="text-2xl font-bold font-mono tracking-tight text-soc-text">
          {value}
        </div>

        {changePercent !== undefined && (
          <div className={`flex items-center gap-0.5 text-xs font-mono font-medium ${
            changePercent >= 0 ? 'text-emerald-400' : 'text-rose-400'
          }`}>
            {changePercent >= 0 ? <TrendingUp className="w-3.5 h-3.5" /> : <TrendingDown className="w-3.5 h-3.5" />}
            <span>{changePercent > 0 ? `+${changePercent}%` : `${changePercent}%`}</span>
          </div>
        )}
      </div>

      {trend.length > 0 && (
        <div className="mt-3 pt-2 border-t border-soc-border/40 flex items-end gap-1 h-6">
          {trend.map((val, idx) => {
            const maxVal = Math.max(...trend, 1);
            const heightPct = Math.max(15, Math.round((val / maxVal) * 100));
            return (
              <div
                key={idx}
                className={`flex-1 rounded-t-sm transition-all duration-300 ${
                  status === 'critical' ? 'bg-rose-500/40 hover:bg-rose-500' :
                  status === 'warning' ? 'bg-amber-500/40 hover:bg-amber-500' :
                  'bg-soc-accent/30 hover:bg-soc-accent'
                }`}
                style={{ height: `${heightPct}%` }}
                title={`Period ${idx + 1}: ${val}`}
              />
            );
          })}
        </div>
      )}
    </div>
  );
};
