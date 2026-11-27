"""Unit tests for embervault-orchestrator factory and endpoints."""

from embervault_common.config import OrchestratorSettings
from embervault_orchestrator.factory import create_orchestrator_app


def test_orchestrator_endpoints() -> None:
    """Test healthz, readyz, and metrics endpoints for Orchestrator."""
    settings = OrchestratorSettings(orch_port=8081, log_level="INFO")
    app = create_orchestrator_app(settings, enable_background_services=False)
    client = app.test_client()

    # /healthz
    res = client.get("/healthz")
    assert res.status_code == 200
    assert res.json == {"status": "ok", "service": "orchestrator"}

    # /readyz
    res = client.get("/readyz")
    assert res.status_code == 200
    assert res.json == {"status": "ready", "service": "orchestrator"}

    # /metrics
    res = client.get("/metrics")
    assert res.status_code == 200
    assert (
        b'embervault_service_info{milestone="M9",service="orchestrator",version="1.0.1"}'
        in res.data
        or b'embervault_service_info{service="orchestrator",version="1.0.1",milestone="M9"}'
        in res.data
    )


def test_orchestrator_metrics_auth_in_prod(monkeypatch: object) -> None:
    """Orchestrator /metrics requires Bearer auth in prod mode when TESTING is disabled."""
    import pytest
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from embervault_db.models.base import Base

    assert isinstance(monkeypatch, pytest.MonkeyPatch)
    monkeypatch.delenv("EMBERVAULT_METRICS_TOKEN", raising=False)
    monkeypatch.delenv("EMBERVAULT_METRICS_TOKEN_FILE", raising=False)
    monkeypatch.setenv("EMBERVAULT_INTERNAL_API_TOKEN", "metrics-secret-token-value-12345")
    monkeypatch.delenv("EMBERVAULT_INTERNAL_API_TOKEN_FILE", raising=False)

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)

    settings = OrchestratorSettings(env="prod", orch_port=8081)
    app = create_orchestrator_app(
        settings,
        session_factory=session_factory,
        enable_background_services=False,
    )
    app.config["TESTING"] = False
    client = app.test_client()

    assert client.get("/metrics").status_code == 401
    assert (
        client.get(
            "/metrics",
            headers={"Authorization": "Bearer metrics-secret-token-value-12345"},
        ).status_code
        == 200
    )
