import pytest
from httpx import AsyncClient, ASGITransport
from backend.app.main import app


@pytest.mark.asyncio
async def test_health():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


@pytest.mark.asyncio
async def test_analyze_all():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/api/detect/analyze")
    assert response.status_code == 200
    data = response.json()
    assert data["total_alerts"] > 0
    assert len(data["alerts"]) > 0


@pytest.mark.asyncio
async def test_analyze_scenario():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/api/detect/analyze?scenario_id=iam-key-theft")
    assert response.status_code == 200
    data = response.json()
    assert data["total_alerts"] > 0


@pytest.mark.asyncio
async def test_scenarios_list():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/api/detect/scenarios")
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 5


@pytest.mark.asyncio
async def test_mitre_matrix():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/api/alerts/mitre-matrix")
    assert response.status_code == 200
    data = response.json()
    assert len(data["techniques"]) > 0
