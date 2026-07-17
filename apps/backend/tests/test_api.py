from fastapi.testclient import TestClient

from app.db.session import SessionLocal
from app.main import app
from app.models import Organization, User
from app.security.passwords import hash_password
from app.services.assessment_service import validate_target
from app.services.report_service import safe_csv_value
from app.services.risk_service import calculate_risk
from app.services.session_service import create_session
from app.models import Asset

REFRESH_COOKIE = "sentinelpyme_refresh"


def test_login_and_dashboard(client, admin_headers):
    response = client.get("/api/v1/dashboard", headers=admin_headers)
    assert response.status_code == 200
    body = response.json()
    assert body["assets_total"] >= 10
    assert body["open_findings"] >= 20


def test_create_asset_is_scoped_and_audited(client, admin_headers):
    response = client.post(
        "/api/v1/assets",
        headers=admin_headers,
        json={"name": "Servidor QA", "asset_type": "servidor", "criticality": "media"},
    )
    assert response.status_code == 201
    asset_id = response.json()["id"]
    assert client.get(f"/api/v1/assets/{asset_id}", headers=admin_headers).status_code == 200
    audit = client.get("/api/v1/audit-logs", headers=admin_headers)
    assert any(row["action"] == "asset_created" for row in audit.json())


def test_risk_calculation():
    inherent, residual, level = calculate_risk(5, 4, 0.25)
    assert inherent == 20
    assert residual == 15
    assert level == "alto"


def test_csv_formula_injection_protection():
    assert safe_csv_value("=cmd|' /C calc'!A0").startswith("'=")


def test_ssrf_blocks_loopback_asset():
    asset = Asset(
        organization_id="org",
        name="loopback",
        asset_type="aplicacion web",
        domain="http://127.0.0.1",
        authorized_for_assessment=True,
    )
    try:
        validate_target(asset)
    except ValueError as exc:
        assert "permitida" in str(exc) or "bloqueado" in str(exc)
    else:
        raise AssertionError("loopback target was not blocked")


def test_refresh_token_is_rotated_and_replay_revokes_family(client):
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@sentinelpyme.local", "password": "DemoSentinel2026!"},
    )
    original = login.cookies.get(REFRESH_COOKIE)
    assert original

    refreshed = client.post("/api/v1/auth/refresh")
    assert refreshed.status_code == 200
    replacement = refreshed.cookies.get(REFRESH_COOKIE)
    assert replacement and replacement != original

    replay_client = TestClient(app)
    replay_client.cookies.set(REFRESH_COOKIE, original, path="/api/v1/auth")
    assert replay_client.post("/api/v1/auth/refresh").status_code == 401
    assert client.post("/api/v1/auth/refresh").status_code == 401


def test_revoking_current_session_invalidates_access_token(client):
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@sentinelpyme.local", "password": "DemoSentinel2026!"},
    )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    sessions = client.get("/api/v1/auth/sessions", headers=headers)
    assert sessions.status_code == 200
    current = next(item for item in sessions.json() if item["current"])

    assert (
        client.delete(f"/api/v1/auth/sessions/{current['id']}", headers=headers).status_code == 204
    )
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_user_cannot_revoke_session_from_another_organization(client, admin_headers):
    with SessionLocal() as db:
        organization = Organization(name="Otra Organizacion Demo")
        db.add(organization)
        db.flush()
        outsider = User(
            organization_id=organization.id,
            email="admin@otra-organizacion.local",
            full_name="Administrador Externo",
            role="admin",
            password_hash=hash_password("ExternalDemo2026!"),
        )
        db.add(outsider)
        db.flush()
        external_session, _ = create_session(
            db, outsider, user_agent="pytest", ip_address="192.0.2.10"
        )
        external_session_id = external_session.id
        db.commit()

    response = client.delete(f"/api/v1/auth/sessions/{external_session_id}", headers=admin_headers)
    assert response.status_code == 404
