import React, { useState } from 'react';
import { AppShell } from './components/layout/AppShell';
import { NavItemKey } from './components/layout/Sidebar';
import { ExecutiveOverview } from './views/ExecutiveOverview';
import { LiveAttackMonitoring } from './views/LiveAttackMonitoring';
import { ThreatIntelligence } from './views/ThreatIntelligence';
import { HoneypotManagement } from './views/HoneypotManagement';
import { AttackerProfiling } from './views/AttackerProfiling';
import { AIDetectionCentre } from './views/AIDetectionCentre';
import { AdaptiveDeceptionCentre } from './views/AdaptiveDeceptionCentre';
import { AttackJourneyView } from './views/AttackJourney';
import { IncidentResponse } from './views/IncidentResponse';
import { CyberRange } from './views/CyberRange';
import { SkillBuilder } from './views/SkillBuilder';
import { SystemHealth } from './views/SystemHealth';

export const App: React.FC = () => {
  const [currentView, setCurrentView] = useState<NavItemKey>('overview');
  const [environment, setEnvironment] = useState<'production' | 'cyber-range'>('production');
  const [isConnected, setIsConnected] = useState<boolean>(true);

  const renderCurrentView = () => {
    switch (currentView) {
      case 'overview':
        return <ExecutiveOverview onNavigate={(view) => setCurrentView(view)} />;
      case 'live-monitoring':
        return <LiveAttackMonitoring />;
      case 'threat-intel':
        return <ThreatIntelligence />;
      case 'honeypots':
        return <HoneypotManagement />;
      case 'attackers':
        return <AttackerProfiling />;
      case 'ai-detection':
        return <AIDetectionCentre />;
      case 'adaptive-deception':
        return <AdaptiveDeceptionCentre />;
      case 'attack-journey':
        return <AttackJourneyView />;
      case 'incident-response':
        return <IncidentResponse />;
      case 'cyber-range':
        return <CyberRange />;
      case 'skill-builder':
        return <SkillBuilder />;
      case 'system-health':
      case 'settings':
        return <SystemHealth />;
      default:
        return <ExecutiveOverview onNavigate={(view) => setCurrentView(view)} />;
    }
  };

  return (
    <AppShell
      currentView={currentView}
      onSelectView={setCurrentView}
      environment={environment}
      onChangeEnvironment={setEnvironment}
      isConnected={isConnected}
    >
      {renderCurrentView()}
    </AppShell>
  );
};

export default App;
