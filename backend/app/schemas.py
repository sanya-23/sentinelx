from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any

class EventResponse(BaseModel):
    id: str
    timestamp: str
    source_ip: str
    source_country: Optional[str] = None
    targeted_honeypot: str
    service: str
    event_type: str
    severity: str
    session_id: str
    detection_status: str
    raw_payload: Optional[str] = None
    protocol: Optional[str] = 'TCP'
    port: Optional[int] = 22
    mitre_technique: Optional[str] = None

class HoneypotResponse(BaseModel):
    id: str
    name: str
    service_type: str
    container_status: str
    port: int
    active_sessions: int
    total_events: int
    last_activity: str
    health_status: str
    configuration: Optional[Dict[str, Any]] = None
    recent_logs: Optional[List[str]] = None

class HoneypotControlRequest(BaseModel):
    action: str = Field(..., description="start, stop, or restart")

class AttackerProfileResponse(BaseModel):
    id: str
    ip: str
    country: str
    city: Optional[str] = None
    first_seen: str
    last_seen: str
    risk_score: int
    threat_level: str
    services_targeted: List[str]
    attempted_credentials: List[Dict[str, Any]]
    commands_observed: List[str]
    suspicious_requests: List[str]
    behavioral_patterns: List[str]
    mitre_techniques: List[str]
    session_count: int
    asn: Optional[str] = None
    reputation: Optional[str] = None

class IncidentResponseSchema(BaseModel):
    id: str
    incident_number: str
    title: str
    severity: str
    status: str
    created_at: str
    updated_at: str
    source_ip: str
    affected_honeypot: str
    service: str
    description: str
    detection_explanation: str
    recommended_actions: List[str]
    containment_history: List[Dict[str, Any]]
    evidence: List[Dict[str, Any]]

class ContainmentRequest(BaseModel):
    action: str
    admin_approved: bool

class DeceptionAdaptRequest(BaseModel):
    strategy: str
    target_ip: str
    session_id: Optional[str] = None

class SkillSchema(BaseModel):
    id: str
    name: str
    category: str
    description: str
    prerequisites: List[str]
    required_tools: List[str]
    learning_objectives: List[str]
    implementation_instructions: List[str]
    best_practices: List[str]
    security_considerations: List[str]
    validation_checklist: List[str]
    related_modules: List[str]
    status: str = 'verified'
    progress_status: str = 'available'
    dependencies: List[str] = []
    raw_markdown: Optional[str] = None

class AISkillQueryRequest(BaseModel):
    task_query: str

class CyberRangeRequest(BaseModel):
    scenario_id: str
