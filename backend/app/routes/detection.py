from fastapi import APIRouter
from backend.app.services.detection_engine import run_detection
from backend.app.services.attack_scenarios import get_scenarios, get_scenario_by_id

router = APIRouter()


@router.post("/analyze")
async def analyze_logs(scenario_id: str = None):
    """Run detection rules against CloudTrail logs (demo scenarios)."""
    alerts = await run_detection(scenario_id)
    return {
        "total_alerts": len(alerts),
        "alerts": [a.model_dump() for a in alerts],
        "by_severity": _count_by_field(alerts, "severity"),
        "by_tactic": _count_by_field(alerts, "mitre_tactic"),
    }


@router.get("/scenarios")
async def list_scenarios():
    """List available attack simulation scenarios."""
    scenarios = get_scenarios()
    return [{"id": s.scenario_id, "name": s.name, "description": s.description, "techniques": s.mitre_techniques} for s in scenarios]


@router.get("/scenarios/{scenario_id}")
async def get_scenario(scenario_id: str):
    scenario = get_scenario_by_id(scenario_id)
    if not scenario:
        return {"error": "Scenario not found"}
    return scenario.model_dump()


def _count_by_field(alerts, field):
    counts = {}
    for a in alerts:
        val = getattr(a, field)
        counts[val] = counts.get(val, 0) + 1
    return counts
