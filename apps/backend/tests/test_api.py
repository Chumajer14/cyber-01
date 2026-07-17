from app.services.assessment_service import validate_target
from app.services.report_service import safe_csv_value
from app.services.risk_service import calculate_risk
from app.models import Asset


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

