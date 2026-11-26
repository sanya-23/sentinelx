import React, { useState } from 'react';
import { Sidebar, NavItemKey } from './Sidebar';
import { TopNav } from './TopNav';

interface AppShellProps {
  currentView: NavItemKey;
  onSelectView: (view: NavItemKey) => void;
  environment: 'production' | 'cyber-range';
  onChangeEnvironment: (env: 'production' | 'cyber-range') => void;
  isConnected: boolean;
  children: React.ReactNode;
}

export const AppShell: React.FC<AppShellProps> = ({
  currentView,
  onSelectView,
  environment,
  onChangeEnvironment,
  isConnected,
  children,
}) => {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  return (
    <div className="min-h-screen bg-soc-bg text-soc-text flex">
      {/* Sidebar */}
      <Sidebar
        currentView={currentView}
        onSelectView={onSelectView}
        collapsed={collapsed}
        onToggleCollapse={() => setCollapsed(!collapsed)}
        isMobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
      />

      {/* Main Content Area */}
      <div
        className={`flex-1 flex flex-col min-w-0 transition-all duration-300 ${
          collapsed ? 'md:ml-16' : 'md:ml-64'
        }`}
      >
        {/* Persistent Top Navigation */}
        <TopNav
          onOpenMobileSidebar={() => setMobileOpen(true)}
          environment={environment}
          onChangeEnvironment={onChangeEnvironment}
          isConnected={isConnected}
          onOpenSettings={() => onSelectView('settings')}
        />

        {/* Dynamic View Container */}
        <main className="flex-1 p-4 md:p-6 overflow-y-auto bg-grid-pattern">
          {children}
        </main>
      </div>
    </div>
  );
};
