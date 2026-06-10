from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pathlib import Path

from backend.app.routes import detection, alerts

app = FastAPI(
    title="CloudTrailGuard — Cloud Threat Detection",
    description="AWS CloudTrail log analysis with detection rules and MITRE ATT&CK mapping",
    version="1.0.0",
)

frontend_path = Path(__file__).parent.parent.parent / "frontend"
app.mount("/static", StaticFiles(directory=str(frontend_path / "static")), name="static")

app.include_router(detection.router, prefix="/api/detect", tags=["Detection"])
app.include_router(alerts.router, prefix="/api/alerts", tags=["Alerts"])


@app.get("/", include_in_schema=False)
async def serve_frontend():
    return FileResponse(str(frontend_path / "index.html"))


@app.get("/health")
async def health_check():
    return {"status": "healthy", "service": "CloudTrailGuard"}
