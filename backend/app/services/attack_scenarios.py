"""Attack Scenarios - Simulated CloudTrail events representing real attack patterns."""

from typing import Optional
from datetime import datetime, timedelta
from backend.app.models.schemas import AttackScenario, CloudTrailEvent

_BASE_TIME = datetime(2026, 6, 9, 2, 15, 0)


def _make_event(offset_min, event_name, source, ip, user, region="us-east-1", params=None, response=None, error=None):
    return CloudTrailEvent(
        event_time=_BASE_TIME + timedelta(minutes=offset_min),
        event_name=event_name,
        event_source=source,
        aws_region=region,
        source_ip=ip,
        user_identity={"type": "IAMUser", "userName": user, "arn": f"arn:aws:iam::123456789012:user/{user}"},
        request_parameters=params,
        response_elements=response,
        error_code=error,
    )


SCENARIOS = [
    AttackScenario(
        scenario_id="iam-key-theft",
        name="IAM Key Theft & Lateral Movement",
        description="Attacker steals IAM access keys and makes API calls from a foreign IP address",
        mitre_techniques=["T1078.004", "T1087.004", "T1069.003"],
        events=[
            _make_event(0, "CreateAccessKey", "iam.amazonaws.com", "198.51.100.42", "compromised-dev"),
            _make_event(2, "ListUsers", "iam.amazonaws.com", "203.0.113.77", "compromised-dev"),
            _make_event(3, "ListRoles", "iam.amazonaws.com", "203.0.113.77", "compromised-dev"),
            _make_event(4, "ListBuckets", "s3.amazonaws.com", "203.0.113.77", "compromised-dev"),
            _make_event(5, "GetCallerIdentity", "sts.amazonaws.com", "203.0.113.77", "compromised-dev"),
            _make_event(8, "AssumeRole", "sts.amazonaws.com", "203.0.113.77", "compromised-dev",
                       params={"roleArn": "arn:aws:iam::123456789012:role/AdminRole"}),
        ],
    ),
    AttackScenario(
        scenario_id="privilege-escalation",
        name="Privilege Escalation via Policy Attachment",
        description="Low-privilege user attaches AdministratorAccess policy to themselves",
        mitre_techniques=["T1098.001", "T1078.004"],
        events=[
            _make_event(0, "GetUser", "iam.amazonaws.com", "10.0.1.50", "intern-user"),
            _make_event(1, "ListAttachedUserPolicies", "iam.amazonaws.com", "10.0.1.50", "intern-user"),
            _make_event(2, "ListPolicies", "iam.amazonaws.com", "10.0.1.50", "intern-user"),
            _make_event(3, "AttachUserPolicy", "iam.amazonaws.com", "10.0.1.50", "intern-user",
                       params={"userName": "intern-user", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
            _make_event(5, "CreateUser", "iam.amazonaws.com", "10.0.1.50", "intern-user",
                       params={"userName": "backdoor-admin"}),
            _make_event(6, "AttachUserPolicy", "iam.amazonaws.com", "10.0.1.50", "intern-user",
                       params={"userName": "backdoor-admin", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
            _make_event(7, "CreateAccessKey", "iam.amazonaws.com", "10.0.1.50", "intern-user",
                       params={"userName": "backdoor-admin"}),
        ],
    ),
    AttackScenario(
        scenario_id="data-exfiltration",
        name="S3 Data Exfiltration",
        description="Bulk download of sensitive S3 objects from an unusual IP range",
        mitre_techniques=["T1530", "T1537"],
        events=[
            _make_event(0, "ListBuckets", "s3.amazonaws.com", "45.33.32.156", "data-engineer"),
            _make_event(1, "ListObjectsV2", "s3.amazonaws.com", "45.33.32.156", "data-engineer",
                       params={"bucketName": "customer-pii-prod"}),
            _make_event(2, "GetObject", "s3.amazonaws.com", "45.33.32.156", "data-engineer",
                       params={"bucketName": "customer-pii-prod", "key": "exports/customers-full.csv"}),
            _make_event(3, "GetObject", "s3.amazonaws.com", "45.33.32.156", "data-engineer",
                       params={"bucketName": "customer-pii-prod", "key": "exports/credit-cards.csv"}),
            _make_event(4, "GetObject", "s3.amazonaws.com", "45.33.32.156", "data-engineer",
                       params={"bucketName": "customer-pii-prod", "key": "exports/ssn-records.csv"}),
            _make_event(5, "GetObject", "s3.amazonaws.com", "45.33.32.156", "data-engineer",
                       params={"bucketName": "financial-reports", "key": "2026/q1-revenue.xlsx"}),
            _make_event(6, "GetObject", "s3.amazonaws.com", "45.33.32.156", "data-engineer",
                       params={"bucketName": "financial-reports", "key": "2026/investor-deck.pptx"}),
        ],
    ),
    AttackScenario(
        scenario_id="persistence-backdoor",
        name="Persistence via Lambda Backdoor",
        description="Attacker creates Lambda function as a backdoor and sets up event trigger",
        mitre_techniques=["T1098", "T1525", "T1078.004"],
        events=[
            _make_event(0, "CreateFunction20150331", "lambda.amazonaws.com", "192.0.2.100", "dev-ops-user",
                       params={"functionName": "system-health-check", "runtime": "python3.11"}),
            _make_event(2, "AddPermission", "lambda.amazonaws.com", "192.0.2.100", "dev-ops-user",
                       params={"functionName": "system-health-check", "action": "lambda:InvokeFunction"}),
            _make_event(3, "PutRule", "events.amazonaws.com", "192.0.2.100", "dev-ops-user",
                       params={"name": "daily-health-check", "scheduleExpression": "rate(1 hour)"}),
            _make_event(4, "PutTargets", "events.amazonaws.com", "192.0.2.100", "dev-ops-user",
                       params={"rule": "daily-health-check", "targets": [{"arn": "arn:aws:lambda:us-east-1:123456789012:function:system-health-check"}]}),
            _make_event(10, "CreateUser", "iam.amazonaws.com", "192.0.2.100", "dev-ops-user",
                       params={"userName": "svc-monitoring"}),
            _make_event(11, "CreateAccessKey", "iam.amazonaws.com", "192.0.2.100", "dev-ops-user",
                       params={"userName": "svc-monitoring"}),
        ],
    ),
    AttackScenario(
        scenario_id="defense-evasion",
        name="Defense Evasion — Logging Disabled",
        description="Attacker disables CloudTrail and GuardDuty to cover tracks",
        mitre_techniques=["T1562.008", "T1070"],
        events=[
            _make_event(0, "StopLogging", "cloudtrail.amazonaws.com", "198.51.100.42", "compromised-admin"),
            _make_event(1, "DeleteTrail", "cloudtrail.amazonaws.com", "198.51.100.42", "compromised-admin",
                       params={"name": "organization-trail"}),
            _make_event(2, "DeleteDetector", "guardduty.amazonaws.com", "198.51.100.42", "compromised-admin",
                       params={"detectorId": "abc123def456"}),
            _make_event(3, "DeleteFlowLogs", "ec2.amazonaws.com", "198.51.100.42", "compromised-admin",
                       params={"flowLogIds": ["fl-0abc123"]}),
            _make_event(5, "PutBucketPolicy", "s3.amazonaws.com", "198.51.100.42", "compromised-admin",
                       params={"bucketName": "cloudtrail-logs", "policy": "deny-all"}),
        ],
    ),
]


def get_scenarios() -> list[AttackScenario]:
    return SCENARIOS


def get_scenario_by_id(scenario_id: str) -> Optional[AttackScenario]:
    for s in SCENARIOS:
        if s.scenario_id == scenario_id:
            return s
    return None
