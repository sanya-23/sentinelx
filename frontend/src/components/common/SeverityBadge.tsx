import React from 'react';
import { Severity } from '../../types';

interface SeverityBadgeProps {
  severity: Severity | string;
  size?: 'sm' | 'md';
}

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({ severity, size = 'md' }) => {
  const norm = severity.toLowerCase();

  const styles: Record<string, string> = {
    critical: 'bg-rose-950/50 text-rose-400 border-rose-500/40 shadow-sm shadow-rose-950',
    high: 'bg-amber-950/50 text-amber-400 border-amber-500/40',
    medium: 'bg-sky-950/50 text-sky-400 border-sky-500/40',
    info: 'bg-slate-800/60 text-slate-300 border-slate-700/60',
    low: 'bg-slate-800/60 text-slate-300 border-slate-700/60',
  };

  const currentStyle = styles[norm] || styles.info;
  const padding = size === 'sm' ? 'px-1.5 py-0.5 text-[10px]' : 'px-2 py-0.5 text-xs';

  return (
    <span className={`inline-flex items-center font-mono font-medium uppercase tracking-wider border rounded ${padding} ${currentStyle}`}>
      <span className={`w-1.5 h-1.5 rounded-full mr-1.5 ${
        norm === 'critical' ? 'bg-rose-500 animate-pulse' :
        norm === 'high' ? 'bg-amber-500' :
        norm === 'medium' ? 'bg-sky-400' : 'bg-slate-400'
      }`} />
      {severity}
    </span>
  );
};
