import { 
  KPIStat, 
  AttackEvent, 
  HoneypotService, 
  AttackerProfile, 
  AIDetectionModel, 
  AdaptiveDeceptionState, 
  Incident, 
  AttackJourney, 
  Skill, 
  SystemHealthData 
} from '../types';

const API_BASE = `${import.meta.env.VITE_API_URL || ''}/api`;
const TOKEN_KEY = 'sentinelx_token';
const USER_KEY = 'sentinelx_user';

export async function getAuthToken(): Promise<string> {
  let token = localStorage.getItem(TOKEN_KEY);
  if (!token) {
    try {
      const res = await fetch(`${API_BASE}/auth/demo-tokens`);
      if (res.ok) {
        const data = await res.json();
        token = data.admin;
        if (token) {
          localStorage.setItem(TOKEN_KEY, token);
          localStorage.setItem(USER_KEY, JSON.stringify({
            username: 'admin',
            role: 'admin',
            full_name: 'SecOps Director (Tier-3 Authorized)'
          }));
        }
      }
    } catch {
      // Offline fallback
    }
  }
  return token || '';
}

export async function fetchWithAuth(url: string, options: RequestInit = {}): Promise<Response> {
  const token = await getAuthToken();
  const headers = new Headers(options.headers || {});
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  return fetch(url, { ...options, headers });
}

export const api = {
  // Authentication & Session
  async login(username: string, password: string): Promise<{ access_token: string; username: string; role: string; full_name: string }> {
    const res = await fetch(`${API_BASE}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || 'Authentication failed');
    }
    const data = await res.json();
    localStorage.setItem(TOKEN_KEY, data.access_token);
    localStorage.setItem(USER_KEY, JSON.stringify({
      username: data.username,
      role: data.role,
      full_name: data.full_name
    }));
    return data;
  },

  getCurrentUser(): { username: string; role: string; full_name: string } | null {
    const userStr = localStorage.getItem(USER_KEY);
    if (!userStr) return null;
    try {
      return JSON.parse(userStr);
    } catch {
      return null;
    }
  },

  logout(): void {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
  },

  // Operational Views
  async getOverview(): Promise<{
    kpis: KPIStat[];
    timeline: Array<{ time: string; events: number; blocked: number }>;
    threatDistribution: Array<{ name: string; count: number; percentage: number }>;
    recentIncidents: Incident[];
    adaptiveActivity: any[];
    detectionPerformance: { precision: number; recall: number; f1: number; fpr: number };
    systemHealth: SystemHealthData;
  }> {
    const res = await fetchWithAuth(`${API_BASE}/overview`);
    if (!res.ok) throw new Error('Failed to fetch overview data');
    return res.json();
  },

  async getEvents(params?: {
    severity?: string;
    honeypot?: string;
    service?: string;
    query?: string;
    limit?: number;
  }): Promise<{ events: AttackEvent[]; total: number }> {
    const query = new URLSearchParams();
    if (params?.severity) query.append('severity', params.severity);
    if (params?.honeypot) query.append('honeypot', params.honeypot);
    if (params?.service) query.append('service', params.service);
    if (params?.query) query.append('query', params.query);
    if (params?.limit) query.append('limit', params.limit.toString());

    const res = await fetchWithAuth(`${API_BASE}/events?${query.toString()}`);
    if (!res.ok) throw new Error('Failed to fetch events');
    return res.json();
  },

  async getThreatIntel(): Promise<{
    globalActivity: Array<{ country: string; code: string; attacks: number; lat: number; lng: number }>;
    categories: Array<{ category: string; count: number; risk: string }>;
    topSources: Array<{ ip: string; country: string; attacks: number; risk_score: number; asn: string; reputation: string }>;
    enrichmentStatus: { feed: string; last_sync: string; status: string; indicators: number }[];
  }> {
    const res = await fetchWithAuth(`${API_BASE}/threat-intel`);
    if (!res.ok) throw new Error('Failed to fetch threat intelligence');
    return res.json();
  },

  async getHoneypots(): Promise<{ honeypots: HoneypotService[] }> {
    const res = await fetchWithAuth(`${API_BASE}/honeypots`);
    if (!res.ok) throw new Error('Failed to fetch honeypots');
    return res.json();
  },

  async controlHoneypot(id: string, action: 'start' | 'stop' | 'restart'): Promise<{ success: boolean; message: string }> {
    const res = await fetchWithAuth(`${API_BASE}/honeypots/${id}/control`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action }),
    });
    if (!res.ok) throw new Error('Failed to execute honeypot action');
    return res.json();
  },

  async getAttackerProfiles(): Promise<{ profiles: AttackerProfile[] }> {
    const res = await fetchWithAuth(`${API_BASE}/attackers`);
    if (!res.ok) throw new Error('Failed to fetch attacker profiles');
    return res.json();
  },

  async getAIDetection(): Promise<{
    models: AIDetectionModel[];
    activeModel: AIDetectionModel;
    comparison: Array<{ name: string; precision: number; recall: number; f1: number; latency: number }>;
  }> {
    const res = await fetchWithAuth(`${API_BASE}/detection`);
    if (!res.ok) throw new Error('Failed to fetch AI detection analytics');
    return res.json();
  },

  async getAdaptiveDeception(): Promise<AdaptiveDeceptionState> {
    const res = await fetchWithAuth(`${API_BASE}/adaptive-deception`);
    if (!res.ok) throw new Error('Failed to fetch adaptive deception state');
    return res.json();
  },

  async triggerAdaptiveStrategy(strategy: string, targetIp: string): Promise<any> {
    const res = await fetchWithAuth(`${API_BASE}/adaptive-deception/adapt`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ strategy, target_ip: targetIp }),
    });
    if (!res.ok) throw new Error('Failed to adapt strategy');
    return res.json();
  },

  async getAttackJourneys(): Promise<{ journeys: AttackJourney[] }> {
    const res = await fetchWithAuth(`${API_BASE}/attack-journey`);
    if (!res.ok) throw new Error('Failed to fetch attack journeys');
    return res.json();
  },

  async getIncidents(): Promise<{ incidents: Incident[] }> {
    const res = await fetchWithAuth(`${API_BASE}/incidents`);
    if (!res.ok) throw new Error('Failed to fetch incidents');
    return res.json();
  },

  async applyContainment(incidentId: string, action: string, adminApproved: boolean): Promise<any> {
    const res = await fetchWithAuth(`${API_BASE}/incidents/${incidentId}/contain`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action, admin_approved: adminApproved }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || 'Failed to execute containment');
    }
    return res.json();
  },

  async getSkills(): Promise<{ skills: Skill[]; categories: string[] }> {
    const res = await fetchWithAuth(`${API_BASE}/skills`);
    if (!res.ok) throw new Error('Failed to fetch skills');
    return res.json();
  },

  async getSkillById(id: string): Promise<Skill> {
    const res = await fetchWithAuth(`${API_BASE}/skills/${id}`);
    if (!res.ok) throw new Error('Failed to fetch skill details');
    return res.json();
  },

  async saveSkill(skill: Partial<Skill>): Promise<{ success: boolean; skill: Skill }> {
    const res = await fetchWithAuth(`${API_BASE}/skills`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(skill),
    });
    if (!res.ok) throw new Error('Failed to save skill');
    return res.json();
  },

  async getSkillDependencyGraph(): Promise<{ nodes: any[]; edges: any[] }> {
    const res = await fetchWithAuth(`${API_BASE}/skills/graph`);
    if (!res.ok) throw new Error('Failed to fetch skill graph');
    return res.json();
  },

  async queryAISkills(taskQuery: string): Promise<{
    recommended_skills: Skill[];
    instructions: string[];
    checklist: string[];
  }> {
    const res = await fetchWithAuth(`${API_BASE}/skills/ai-access`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ task_query: taskQuery }),
    });
    if (!res.ok) throw new Error('Failed to query AI skills');
    return res.json();
  },

  async getSystemHealth(): Promise<SystemHealthData> {
    const res = await fetchWithAuth(`${API_BASE}/system/health`);
    if (!res.ok) throw new Error('Failed to fetch system health');
    return res.json();
  },

  async runCyberRangeScenario(scenarioId: string): Promise<{ success: boolean; message: string; events_generated: number }> {
    const res = await fetchWithAuth(`${API_BASE}/cyber-range/simulate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario_id: scenarioId }),
    });
    if (!res.ok) throw new Error('Failed to launch cyber range simulation');
    return res.json();
  },

  // STIX 2.1 Threat Intel
  async exportSTIXBundle(): Promise<any> {
    const res = await fetchWithAuth(`${API_BASE}/threat-intel/stix/export`);
    if (!res.ok) throw new Error('Failed to export STIX 2.1 bundle');
    return res.json();
  },

  async importSTIXBundle(bundle: any): Promise<any> {
    const res = await fetchWithAuth(`${API_BASE}/threat-intel/stix/import`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bundle }),
    });
    if (!res.ok) throw new Error('Failed to import STIX bundle');
    return res.json();
  },

  // Canary Tokens & Honeytokens
  async getCanaryTokens(): Promise<{ success: boolean; count: number; tokens: any[] }> {
    const res = await fetchWithAuth(`${API_BASE}/canary/tokens`);
    if (!res.ok) throw new Error('Failed to fetch canary tokens');
    return res.json();
  },

  async getCanaryAlerts(): Promise<{ success: boolean; count: number; alerts: any[] }> {
    const res = await fetchWithAuth(`${API_BASE}/canary/alerts`);
    if (!res.ok) throw new Error('Failed to fetch canary alerts');
    return res.json();
  },

  async createCanaryToken(data: { name: string; token_type: string; location: string; description?: string }): Promise<any> {
    const res = await fetchWithAuth(`${API_BASE}/canary/tokens`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    if (!res.ok) throw new Error('Failed to create canary token');
    return res.json();
  },

  async triggerCanaryTest(token_identifier: string, source_ip: string = "198.51.100.99"): Promise<any> {
    const res = await fetchWithAuth(`${API_BASE}/canary/test-tripwire`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token_identifier, source_ip }),
    });
    if (!res.ok) throw new Error('Failed to trigger canary tripwire');
    return res.json();
  },

  // Honeypot Collector & Replay
  async getHoneypotCollectorStats(): Promise<any> {
    const res = await fetchWithAuth(`${API_BASE}/honeypots/collector/stats`);
    if (!res.ok) throw new Error('Failed to fetch honeypot collector stats');
    return res.json();
  },

  async replayHoneypotSample(): Promise<any> {
    const res = await fetchWithAuth(`${API_BASE}/honeypots/collector/replay-sample`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
    });
    if (!res.ok) throw new Error('Failed to replay honeypot sample session');
    return res.json();
  },

  // Software Tarpit & Traffic Shaper
  async getTarpitStatus(): Promise<any> {
    const res = await fetchWithAuth(`${API_BASE}/adaptive-deception/tarpit/status`);
    if (!res.ok) throw new Error('Failed to fetch tarpit status');
    return res.json();
  },

  async configureTarpit(data: { enabled?: boolean; delay_ms?: number; port?: number }): Promise<any> {
    const res = await fetchWithAuth(`${API_BASE}/adaptive-deception/tarpit/configure`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    if (!res.ok) throw new Error('Failed to configure tarpit');
    return res.json();
  }
};
