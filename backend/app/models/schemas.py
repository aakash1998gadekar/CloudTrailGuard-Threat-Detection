from __future__ import annotations

from pydantic import BaseModel
from typing import Optional
from datetime import datetime
from enum import Enum


class AlertSeverity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class MitreTactic(str, Enum):
    INITIAL_ACCESS = "Initial Access"
    EXECUTION = "Execution"
    PERSISTENCE = "Persistence"
    PRIVILEGE_ESCALATION = "Privilege Escalation"
    DEFENSE_EVASION = "Defense Evasion"
    CREDENTIAL_ACCESS = "Credential Access"
    DISCOVERY = "Discovery"
    LATERAL_MOVEMENT = "Lateral Movement"
    COLLECTION = "Collection"
    EXFILTRATION = "Exfiltration"
    IMPACT = "Impact"


class CloudTrailEvent(BaseModel):
    event_time: datetime
    event_name: str
    event_source: str
    aws_region: str
    source_ip: str
    user_identity: dict
    request_parameters: Optional[dict] = None
    response_elements: Optional[dict] = None
    error_code: Optional[str] = None


class DetectionRule(BaseModel):
    rule_id: str
    name: str
    description: str
    severity: AlertSeverity
    mitre_tactic: MitreTactic
    mitre_technique: str
    mitre_technique_id: str
    event_names: list[str]
    conditions: Optional[dict] = None


class Alert(BaseModel):
    alert_id: str
    rule_id: str
    rule_name: str
    description: str
    severity: AlertSeverity
    mitre_tactic: str
    mitre_technique: str
    mitre_technique_id: str
    timestamp: datetime
    source_ip: str
    user_identity: str
    aws_region: str
    event_name: str
    evidence: dict
    recommendation: str


class AttackScenario(BaseModel):
    scenario_id: str
    name: str
    description: str
    mitre_techniques: list[str]
    events: list[CloudTrailEvent]
