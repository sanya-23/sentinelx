import React from 'react';

interface StatusIndicatorProps {
  status: 'healthy' | 'warning' | 'error' | 'running' | 'stopped' | 'degraded' | 'active' | 'optimal';
  text?: string;
  pulse?: boolean;
}

export const StatusIndicator: React.FC<StatusIndicatorProps> = ({
  status,
  text,
  pulse = true,
}) => {
  const isGood = status === 'healthy' || status === 'running' || status === 'active' || status === 'optimal';
  const isWarn = status === 'warning' || status === 'degraded';
  const isBad = status === 'error' || status === 'stopped';

  const dotColor = isGood ? 'bg-emerald-500' : isWarn ? 'bg-amber-500' : 'bg-rose-500';
  const glowClass = pulse && isGood ? 'animate-ping' : '';

  return (
    <span className="inline-flex items-center gap-2 font-mono text-xs text-soc-muted">
      <span className="relative flex h-2 w-2">
        {pulse && (
          <span className={`absolute inline-flex h-full w-full rounded-full opacity-75 ${dotColor} ${glowClass}`} />
        )}
        <span className={`relative inline-flex rounded-full h-2 w-2 ${dotColor}`} />
      </span>
      {text && <span className="capitalize">{text}</span>}
    </span>
  );
};
