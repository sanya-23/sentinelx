import React from 'react';
import { ShieldAlert, Play, RefreshCw } from 'lucide-react';

interface EmptyStateProps {
  title: string;
  description: string;
  actionText?: string;
  onAction?: () => void;
  icon?: React.ReactNode;
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  title,
  description,
  actionText = 'Launch Cyber Range Simulation',
  onAction,
  icon,
}) => {
  return (
    <div className="flex flex-col items-center justify-center p-12 text-center bg-soc-card/50 border border-dashed border-soc-border rounded-xl">
      <div className="p-4 bg-soc-elevated/70 text-soc-accent rounded-full mb-4 border border-soc-border">
        {icon || <ShieldAlert className="w-8 h-8 text-soc-accent" />}
      </div>
      <h3 className="text-base font-semibold text-soc-text mb-1 tracking-wide">{title}</h3>
      <p className="text-xs text-soc-muted max-w-md mb-6 leading-relaxed">
        {description}
      </p>
      {onAction && (
        <button
          onClick={onAction}
          className="inline-flex items-center gap-2 px-4 py-2 bg-soc-accent/10 border border-soc-accent/40 text-soc-accent hover:bg-soc-accent/20 rounded-md font-mono text-xs transition-colors"
        >
          <Play className="w-3.5 h-3.5 fill-current" />
          {actionText}
        </button>
      )}
    </div>
  );
};
