export type Severity = 'critical' | 'high' | 'medium' | 'info';

export interface KPIStat {
  id: string;
  label: string;
  value: string | number;
  changePercent?: number;
  trend: number[];
  status: 'normal' | 'warning' | 'critical' | 'optimal';
  tooltip: string;
}

export interface AttackEvent {
  id: string;
  timestamp: string;
  source_ip: string;
  source_country?: string;
  targeted_honeypot: string;
  service: string;
  event_type: string;
  severity: Severity;
  session_id: string;
  detection_status: 'flagged' | 'mitigated' | 'observed' | 'investigating';
  raw_payload?: string;
  protocol?: string;
  port?: number;
  mitre_technique?: string;
  collection_tier?: 'LIVE_SENSOR' | 'LIVE_HONEYPOT' | 'GENERATED_TRAFFIC' | 'REPLAYED_LOG' | 'SIMULATED_EVENT';
}

export interface HoneypotService {
  id: string;
  name: string;
  service_type: string;
  container_status: 'running' | 'stopped' | 'degraded' | 'restarting';
  port: number;
  active_sessions: number;
  total_events: number;
  last_activity: string;
  health_status: 'healthy' | 'warning' | 'error';
  configuration?: Record<string, any>;
  recent_logs?: string[];
}

export interface AttackerProfile {
  id: string;
  ip: string;
  country: string;
  city?: string;
  first_seen: string;
  last_seen: string;
  risk_score: number;
  threat_level: 'critical' | 'high' | 'medium' | 'low';
  services_targeted: string[];
  attempted_credentials: Array<{ username: string; password?: string; count: number }>;
  commands_observed: string[];
  suspicious_requests: string[];
  behavioral_patterns: string[];
  mitre_techniques: string[];
  session_count: number;
  asn?: string;
  reputation?: string;
}

export interface AIDetectionModel {
  id: string;
  name: string;
  version: string;
  model_type: 'trained' | 'experimental' | 'rule_based';
  status: 'active' | 'training' | 'evaluating' | 'disabled';
  precision: number;
  recall: number;
  f1_score: number;
  false_positive_rate: number;
  inference_latency_ms: number;
  dataset_samples: number;
  last_trained: string;
  features_importance: Array<{ feature: string; importance: number }>;
  confusion_matrix: {
    tp: number;
    fp: number;
    tn: number;
    fn: number;
  };
}

export interface DeceptionLoopStep {
  step: 'OBSERVED_EVENT' | 'BEHAVIOUR_ANALYSIS' | 'DECISION_ENGINE' | 'STRATEGY_SELECTION' | 'DECOY_DEPLOYMENT' | 'OUTCOME_EVALUATION';
  title: string;
  status: 'completed' | 'active' | 'pending';
  description: string;
  details?: Record<string, any>;
}

export interface AdaptiveDeceptionState {
  current_strategy: string;
  previous_strategy: string;
  trigger_event: string;
  trigger_behavior: string;
  selected_decoy: string;
  decision_explanation: string;
  execution_status: 'deployed' | 'adapting' | 'analyzing' | 'evaluating';
  outcome: string;
  loop_stages: DeceptionLoopStep[];
  adaptation_history: Array<{
    id: string;
    timestamp: string;
    previous_strategy: string;
    new_strategy: string;
    trigger: string;
    reason: string;
    decoy: string;
    outcome: string;
  }>;
}

export interface Incident {
  id: string;
  incident_number: string;
  title: string;
  severity: Severity;
  status: 'open' | 'investigating' | 'contained' | 'closed';
  created_at: string;
  updated_at: string;
  source_ip: string;
  affected_honeypot: string;
  service: string;
  description: string;
  detection_explanation: string;
  recommended_actions: string[];
  containment_history: Array<{
    timestamp: string;
    action: string;
    status: string;
    admin: string;
  }>;
  evidence: Array<{
    type: string;
    data: string;
    timestamp: string;
  }>;
}

export interface AttackJourneyStep {
  id: string;
  order: number;
  phase: string;
  technique_id: string;
  technique_name: string;
  timestamp: string;
  description: string;
  raw_evidence: string;
  honeypot: string;
  status: 'detected' | 'deceived' | 'isolated';
}

export interface AttackJourney {
  session_id: string;
  attacker_ip: string;
  country: string;
  start_time: string;
  end_time: string;
  status: 'active' | 'terminated';
  steps: AttackJourneyStep[];
}

export interface Skill {
  id: string;
  name: string;
  category: string;
  description: string;
  prerequisites: string[];
  required_tools: string[];
  learning_objectives: string[];
  implementation_instructions: string[];
  best_practices: string[];
  security_considerations: string[];
  validation_checklist: string[];
  related_modules: string[];
  status: 'verified' | 'experimental';
  progress_status: 'available' | 'in_progress' | 'completed' | 'review_required';
  dependencies: string[];
  raw_markdown?: string;
}

export interface SystemHealthData {
  cpu_percent: number;
  memory_percent: number;
  disk_percent: number;
  db_status: 'connected' | 'degraded' | 'disconnected';
  ingestion_rate_eps: number;
  active_honeypots_count: number;
  uptime_seconds: number;
}
