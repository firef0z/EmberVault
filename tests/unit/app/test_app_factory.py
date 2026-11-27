from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from embervault_app.factory import create_app
from embervault_common.config import AppSettings
from embervault_db.models.base import Base


def test_app_endpoints() -> None:
    """Test healthz, readyz, and metrics endpoints for App."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)

    settings = AppSettings(app_port=8080, log_level="INFO")
    app = create_app(settings, session_factory=session_factory)
    client = app.test_client()

    # /healthz
    res = client.get("/healthz")
    assert res.status_code == 200
    assert res.json == {"status": "ok", "service": "app"}

    # /readyz
    res = client.get("/readyz")
    assert res.status_code == 200
    assert res.json == {"status": "ready", "service": "app"}

    # /metrics
    res = client.get("/metrics")
    assert res.status_code == 200
    assert (
        b'embervault_service_info{milestone="M9",service="app",version="1.0.1"}' in res.data
        or b'embervault_service_info{service="app",version="1.0.1",milestone="M9"}' in res.data
    )


def test_app_metrics_auth_and_secret_key_in_prod(monkeypatch: object) -> None:
    """App requires strong SECRET_KEY and authenticates /metrics in prod outside TESTING."""
    import pytest

    assert isinstance(monkeypatch, pytest.MonkeyPatch)
    monkeypatch.setenv("TESTING", "0")
    monkeypatch.delenv("EMBERVAULT_METRICS_TOKEN", raising=False)
    monkeypatch.delenv("EMBERVAULT_METRICS_TOKEN_FILE", raising=False)
    monkeypatch.delenv("EMBERVAULT_SECRET_KEY_FILE", raising=False)
    monkeypatch.setenv("EMBERVAULT_INTERNAL_API_TOKEN", "app-metrics-token-at-least-32-ch")

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)

    # Weak default secret key must fail in prod when TESTING=0
    monkeypatch.setenv("EMBERVAULT_SECRET_KEY", "dev-secret-key")
    weak_settings = AppSettings(env="prod", app_port=8080)
    with pytest.raises(RuntimeError, match="EMBERVAULT_SECRET_KEY"):
        create_app(weak_settings, session_factory=session_factory)

    # Strong secret key boots and protects /metrics with Bearer token
    monkeypatch.setenv("EMBERVAULT_SECRET_KEY", "a-very-strong-production-secret-key-32-chars")
    strong_settings = AppSettings(env="prod", app_port=8080)
    app = create_app(strong_settings, session_factory=session_factory)
    client = app.test_client()

    assert client.get("/metrics").status_code == 401
    assert (
        client.get(
            "/metrics",
            headers={"Authorization": "Bearer app-metrics-token-at-least-32-ch"},
        ).status_code
        == 200
    )
