"""Detection Engine - Matches CloudTrail events against detection rules."""

import uuid
from typing import Optional
from backend.app.models.schemas import Alert, CloudTrailEvent
from backend.app.services.detection_rules import get_rules
from backend.app.services.attack_scenarios import get_scenarios, get_scenario_by_id


async def run_detection(scenario_id: Optional[str] = None) -> list:
    """Run detection rules against attack scenario events."""
    rules = get_rules()

    if scenario_id:
        scenario = get_scenario_by_id(scenario_id)
        events = scenario.events if scenario else []
    else:
        # Run all scenarios
        events = []
        for s in get_scenarios():
            events.extend(s.events)

    alerts = []
    for event in events:
        matched_rules = _match_event(event, rules)
        for rule in matched_rules:
            alert = Alert(
                alert_id=str(uuid.uuid4()),
                rule_id=rule.rule_id,
                rule_name=rule.name,
                description=rule.description,
                severity=rule.severity,
                mitre_tactic=rule.mitre_tactic,
                mitre_technique=rule.mitre_technique,
                mitre_technique_id=rule.mitre_technique_id,
                timestamp=event.event_time,
                source_ip=event.source_ip,
                user_identity=event.user_identity.get("userName", "unknown"),
                aws_region=event.aws_region,
                event_name=event.event_name,
                evidence={
                    "event_source": event.event_source,
                    "request_parameters": event.request_parameters,
                    "user_arn": event.user_identity.get("arn", ""),
                },
                recommendation=_get_recommendation(rule.rule_id),
            )
            alerts.append(alert)

    return alerts


def _match_event(event: CloudTrailEvent, rules) -> list:
    """Check if an event matches any detection rule."""
    matched = []
    for rule in rules:
        if event.event_name in rule.event_names:
            # Check additional conditions if present
            if rule.conditions:
                if _check_conditions(event, rule.conditions):
                    matched.append(rule)
            else:
                matched.append(rule)
    return matched


def _check_conditions(event: CloudTrailEvent, conditions: dict) -> bool:
    """Check if event matches rule conditions."""
    for key, expected_value in conditions.items():
        parts = key.split(".")
        # Navigate nested dict
        if parts[0] == "requestParameters" and event.request_parameters:
            actual = event.request_parameters.get(parts[1] if len(parts) > 1 else "", "")
            if expected_value not in str(actual):
                return False
        elif parts[0] == "additionalEventData":
            return True  # Simplified for demo
    return True


def _get_recommendation(rule_id: str) -> str:
    recommendations = {
        "CTG-001": "Investigate the IAM user and IP. Rotate credentials immediately if unauthorized. Check for additional API calls from this key.",
        "CTG-002": "Enforce MFA for all console users. Investigate the login source IP and user activity.",
        "CTG-003": "URGENT: Remove the AdministratorAccess policy. Investigate the user for compromise. Check all recent actions.",
        "CTG-004": "Verify if user creation was authorized. Check if access keys were created for the new user.",
        "CTG-005": "CRITICAL: Re-enable CloudTrail immediately. Investigate the actor and all activity during the logging gap.",
        "CTG-006": "CRITICAL: Re-enable GuardDuty. The actor is likely trying to evade detection. Full incident response required.",
        "CTG-007": "Review accessed objects for sensitivity. Check if downloads are unusual for this user. Consider revoking access.",
        "CTG-008": "Verify AssumeRole was authorized. Check subsequent actions under the assumed role.",
        "CTG-009": "Review Lambda function code and permissions. Check for scheduled triggers that could indicate persistence.",
        "CTG-010": "Re-enable VPC Flow Logs. Investigate what network activity the attacker is trying to hide.",
        "CTG-011": "Revert security group changes. Identify all resources exposed by the modification.",
        "CTG-012": "Monitor for follow-up actions. Enumeration often precedes privilege escalation or lateral movement.",
        "CTG-013": "Review bucket policy changes. Ensure no data is publicly exposed.",
        "CTG-014": "Review EventBridge rule targets and schedule. Check for persistence mechanisms.",
        "CTG-015": "Monitor for subsequent data access. Bucket enumeration may precede data exfiltration.",
    }
    return recommendations.get(rule_id, "Investigate the alert and correlate with other activity.")
