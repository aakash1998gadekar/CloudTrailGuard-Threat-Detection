from fastapi import APIRouter
from backend.app.services.detection_engine import run_detection

router = APIRouter()


@router.get("/")
async def get_all_alerts():
    """Get all alerts from all scenarios."""
    alerts = await run_detection(None)
    return {
        "total": len(alerts),
        "alerts": [a.model_dump() for a in alerts],
    }


@router.get("/timeline")
async def get_alert_timeline():
    """Get alerts sorted by timestamp for timeline visualization."""
    alerts = await run_detection(None)
    sorted_alerts = sorted(alerts, key=lambda a: a.timestamp)
    return {
        "total": len(sorted_alerts),
        "timeline": [
            {
                "timestamp": a.timestamp.isoformat(),
                "severity": a.severity,
                "rule_name": a.rule_name,
                "user": a.user_identity,
                "source_ip": a.source_ip,
                "technique": a.mitre_technique_id,
            }
            for a in sorted_alerts
        ],
    }


@router.get("/mitre-matrix")
async def get_mitre_matrix():
    """Get MITRE ATT&CK technique counts for heatmap."""
    alerts = await run_detection(None)
    matrix = {}
    for a in alerts:
        key = f"{a.mitre_technique_id} - {a.mitre_technique}"
        if key not in matrix:
            matrix[key] = {"tactic": a.mitre_tactic, "technique": a.mitre_technique, "technique_id": a.mitre_technique_id, "count": 0}
        matrix[key]["count"] += 1
    return {"techniques": list(matrix.values())}
