from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, request_id, require_permission
from app.db.session import get_db
from app.models import (
    Asset,
    AuditLog,
    AwarenessModule,
    Control,
    Finding,
    Incident,
    Notification,
    Recommendation,
    Risk,
    SecurityAssessment,
    User,
)
from app.schemas.common import TokenResponse
from app.schemas.domain import (
    AssessmentCreate,
    AssessmentRead,
    AssetCreate,
    AssetRead,
    DashboardRead,
    FindingCreate,
    FindingRead,
    IncidentCreate,
    IncidentRead,
    LoginRequest,
    RiskCreate,
    RiskRead,
    UserRead,
)
from app.security.passwords import verify_password
from app.security.tokens import create_access_token
from app.services.assessment_service import run_http_header_assessment
from app.services.audit_service import write_audit
from app.services.report_service import rows_to_csv
from app.services.risk_service import calculate_risk

router = APIRouter(prefix="/api/v1")


@router.get("/health")
def health() -> dict[str, str]:
    """Basic liveness check."""
    return {"status": "ok"}


@router.get("/health/live")
def live() -> dict[str, str]:
    """Basic live check."""
    return {"status": "live"}


@router.get("/health/ready")
def readiness(db: Session = Depends(get_db)) -> dict[str, str]:
    """Readiness check that verifies database connectivity."""
    db.execute(select(func.count()).select_from(User)).scalar_one()
    return {"status": "ready", "database": "ok"}


@router.get("/metrics")
def metrics(db: Session = Depends(get_db), user: User = Depends(require_permission("audit:read"))) -> dict[str, int]:
    """Expose minimal non-sensitive operational metrics."""
    org = user.organization_id
    return {
        "assets": db.scalar(select(func.count()).select_from(Asset).where(Asset.organization_id == org)) or 0,
        "risks": db.scalar(select(func.count()).select_from(Risk).where(Risk.organization_id == org)) or 0,
        "findings": db.scalar(select(func.count()).select_from(Finding).where(Finding.organization_id == org)) or 0,
        "incidents": db.scalar(select(func.count()).select_from(Incident).where(Incident.organization_id == org)) or 0,
    }


@router.post("/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db), rid: str = Depends(request_id)) -> TokenResponse:
    """Authenticate a user and return a short-lived bearer token."""
    user = db.scalar(select(User).where(User.email == payload.email.lower()))
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Credenciales invalidas")
    if user.locked_until and user.locked_until > datetime.now(timezone.utc):
        raise HTTPException(status_code=status.HTTP_423_LOCKED, detail="Cuenta temporalmente bloqueada")
    if not verify_password(payload.password, user.password_hash):
        user.failed_login_count += 1
        if user.failed_login_count >= 5:
            user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=15)
        write_audit(db, user=user, action="login_failed", resource="auth", resource_id=user.id, request_id=rid)
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Credenciales invalidas")
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = datetime.now(timezone.utc)
    token = create_access_token(user.id, user.organization_id, user.role)
    write_audit(db, user=user, action="login_success", resource="auth", resource_id=user.id, request_id=rid)
    db.commit()
    return TokenResponse(access_token=token)


@router.get("/auth/me", response_model=UserRead)
def me(user: User = Depends(get_current_user)) -> User:
    """Return current user profile."""
    return user


@router.get("/users", response_model=list[UserRead])
def users(db: Session = Depends(get_db), user: User = Depends(require_permission("audit:read"))) -> list[User]:
    """List users in the authenticated organization."""
    return list(db.scalars(select(User).where(User.organization_id == user.organization_id)))


@router.get("/roles")
def roles(user: User = Depends(require_permission("audit:read"))) -> list[dict[str, str]]:
    """List available RBAC roles."""
    return [
        {"id": "admin", "name": "Administrador"},
        {"id": "analyst", "name": "Analista de seguridad"},
        {"id": "asset_owner", "name": "Responsable de activo"},
        {"id": "auditor", "name": "Auditor o lector"},
        {"id": "user", "name": "Usuario general"},
    ]


@router.get("/assets", response_model=list[AssetRead])
def list_assets(
    search: str | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("assets:read")),
) -> list[Asset]:
    """List non-deleted organization assets with optional search."""
    query = select(Asset).where(Asset.organization_id == user.organization_id, Asset.is_deleted.is_(False))
    if search:
        query = query.where(Asset.name.ilike(f"%{search}%"))
    return list(db.scalars(query.order_by(Asset.name)))


@router.post("/assets", response_model=AssetRead, status_code=201)
def create_asset(
    payload: AssetCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("assets:read")),
    rid: str = Depends(request_id),
) -> Asset:
    """Create an asset in the authenticated organization."""
    asset = Asset(organization_id=user.organization_id, **payload.model_dump())
    db.add(asset)
    write_audit(db, user=user, action="asset_created", resource="asset", resource_id=asset.id, request_id=rid)
    db.commit()
    db.refresh(asset)
    return asset


@router.get("/assets/{asset_id}", response_model=AssetRead)
def get_asset(asset_id: str, db: Session = Depends(get_db), user: User = Depends(require_permission("assets:read"))) -> Asset:
    """Return one asset scoped to the organization."""
    asset = db.get(Asset, asset_id)
    if not asset or asset.organization_id != user.organization_id or asset.is_deleted:
        raise HTTPException(status_code=404, detail="Activo no encontrado")
    return asset


@router.get("/risks", response_model=list[RiskRead])
def list_risks(db: Session = Depends(get_db), user: User = Depends(require_permission("risks:read"))) -> list[Risk]:
    """List organization risks."""
    return list(db.scalars(select(Risk).where(Risk.organization_id == user.organization_id)))


@router.post("/risks", response_model=RiskRead, status_code=201)
def create_risk(
    payload: RiskCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("risks:write")),
    rid: str = Depends(request_id),
) -> Risk:
    """Create a risk and calculate inherent/residual scores."""
    asset = db.get(Asset, payload.asset_id)
    if not asset or asset.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Activo no encontrado")
    inherent, residual, level = calculate_risk(payload.probability, payload.impact, payload.control_effectiveness)
    risk = Risk(organization_id=user.organization_id, inherent_score=inherent, residual_score=residual, level=level, **payload.model_dump())
    db.add(risk)
    write_audit(db, user=user, action="risk_created", resource="risk", resource_id=risk.id, request_id=rid)
    db.commit()
    db.refresh(risk)
    return risk


@router.get("/findings", response_model=list[FindingRead])
def list_findings(db: Session = Depends(get_db), user: User = Depends(require_permission("findings:read"))) -> list[Finding]:
    """List organization findings."""
    return list(db.scalars(select(Finding).where(Finding.organization_id == user.organization_id)))


@router.post("/findings", response_model=FindingRead, status_code=201)
def create_finding(
    payload: FindingCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("findings:write")),
    rid: str = Depends(request_id),
) -> Finding:
    """Create a finding with calculated score."""
    asset = db.get(Asset, payload.asset_id)
    if not asset or asset.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Activo no encontrado")
    finding = Finding(organization_id=user.organization_id, score=payload.probability * payload.impact, **payload.model_dump())
    db.add(finding)
    write_audit(db, user=user, action="finding_created", resource="finding", resource_id=finding.id, request_id=rid)
    db.commit()
    db.refresh(finding)
    return finding


@router.get("/incidents", response_model=list[IncidentRead])
def list_incidents(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[Incident]:
    """List incidents scoped to the current organization."""
    return list(db.scalars(select(Incident).where(Incident.organization_id == user.organization_id)))


@router.post("/incidents", response_model=IncidentRead, status_code=201)
def create_incident(
    payload: IncidentCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("incidents:write")),
    rid: str = Depends(request_id),
) -> Incident:
    """Report a cybersecurity incident."""
    incident = Incident(organization_id=user.organization_id, reported_by=user.full_name, **payload.model_dump())
    db.add(incident)
    write_audit(db, user=user, action="incident_created", resource="incident", resource_id=incident.id, request_id=rid)
    db.commit()
    db.refresh(incident)
    return incident


@router.get("/remediation-plans")
def remediation_plans(user: User = Depends(get_current_user)) -> list[dict[str, str]]:
    """Return remediation plan summaries prepared from findings."""
    return [
        {
            "id": "demo-plan-http-headers",
            "title": "Fortalecer encabezados HTTP",
            "status": "en progreso",
            "owner": "Analista Seguridad",
        }
    ]


@router.post("/assessments", response_model=AssessmentRead, status_code=201)
def create_assessment(
    payload: AssessmentCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_permission("assessments:execute")),
    rid: str = Depends(request_id),
) -> SecurityAssessment:
    """Execute an authorized passive assessment."""
    asset = db.get(Asset, payload.asset_id)
    if not asset or asset.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Activo no encontrado")
    if payload.assessment_type != "http_headers":
        raise HTTPException(status_code=400, detail="Tipo de evaluacion no soportado en MVP")
    try:
        assessment = run_http_header_assessment(db, asset, user)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    write_audit(db, user=user, action="assessment_executed", resource="assessment", resource_id=assessment.id, request_id=rid)
    db.commit()
    db.refresh(assessment)
    return assessment


@router.get("/assessments", response_model=list[AssessmentRead])
def list_assessments(db: Session = Depends(get_db), user: User = Depends(require_permission("assessments:execute"))) -> list[SecurityAssessment]:
    """List assessment history."""
    return list(db.scalars(select(SecurityAssessment).where(SecurityAssessment.organization_id == user.organization_id)))


@router.get("/dashboard", response_model=DashboardRead)
def dashboard(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> DashboardRead:
    """Return role-scoped dashboard metrics."""
    org = user.organization_id
    return DashboardRead(
        assets_total=db.scalar(select(func.count()).select_from(Asset).where(Asset.organization_id == org, Asset.is_deleted.is_(False))) or 0,
        critical_assets=db.scalar(select(func.count()).select_from(Asset).where(Asset.organization_id == org, Asset.criticality.in_(["alta", "critica"]))) or 0,
        open_findings=db.scalar(select(func.count()).select_from(Finding).where(Finding.organization_id == org, Finding.status.not_in(["cerrado", "falso positivo"]))) or 0,
        critical_findings=db.scalar(select(func.count()).select_from(Finding).where(Finding.organization_id == org, Finding.severity == "critica")) or 0,
        open_incidents=db.scalar(select(func.count()).select_from(Incident).where(Incident.organization_id == org, Incident.status != "cerrado")) or 0,
        high_or_critical_risks=db.scalar(select(func.count()).select_from(Risk).where(Risk.organization_id == org, Risk.level.in_(["alto", "critico"]))) or 0,
        recommendations_pending=db.scalar(select(func.count()).select_from(Recommendation).where(Recommendation.organization_id == org, Recommendation.status == "pendiente")) or 0,
    )


@router.get("/recommendations")
def recommendations(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict[str, str]]:
    """List recommendations."""
    rows = db.scalars(select(Recommendation).where(Recommendation.organization_id == user.organization_id))
    return [{"id": row.id, "title": row.title, "priority": row.priority, "rationale": row.rationale} for row in rows]


@router.get("/controls")
def controls(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict[str, str]]:
    """List internal controls."""
    rows = db.scalars(select(Control).where(Control.organization_id == user.organization_id))
    return [{"id": row.id, "code": row.code, "name": row.name, "framework": row.framework, "status": row.status} for row in rows]


@router.get("/awareness")
def awareness(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict[str, object]]:
    """List awareness modules."""
    rows = db.scalars(select(AwarenessModule).where(AwarenessModule.organization_id == user.organization_id))
    return [{"id": row.id, "title": row.title, "summary": row.summary, "duration_minutes": row.duration_minutes} for row in rows]


@router.get("/campaigns")
def campaigns(user: User = Depends(get_current_user)) -> list[dict[str, str]]:
    """List local awareness campaign summaries."""
    return [
        {"id": "camp-001", "title": "Phishing educativo Q3", "status": "activa"},
        {"id": "camp-002", "title": "Contrasenas seguras", "status": "programada"},
        {"id": "camp-003", "title": "Reporte oportuno de incidentes", "status": "finalizada"},
    ]


@router.get("/notifications")
def notifications(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[dict[str, object]]:
    """List notifications for current user or organization broadcast."""
    rows = db.scalars(select(Notification).where(Notification.organization_id == user.organization_id))
    return [{"id": row.id, "title": row.title, "message": row.message, "is_read": row.is_read} for row in rows]


@router.get("/audit-logs")
def audit_logs(db: Session = Depends(get_db), user: User = Depends(require_permission("audit:read"))) -> list[dict[str, str]]:
    """List immutable audit log entries."""
    rows = db.scalars(select(AuditLog).where(AuditLog.organization_id == user.organization_id).order_by(AuditLog.created_at.desc()).limit(100))
    return [{"id": row.id, "action": row.action, "resource": row.resource, "result": row.result, "request_id": row.request_id} for row in rows]


@router.get("/reports/assets.csv")
def asset_report(db: Session = Depends(get_db), user: User = Depends(require_permission("reports:read"))) -> Response:
    """Generate a CSV inventory report with formula injection protection."""
    assets = db.scalars(select(Asset).where(Asset.organization_id == user.organization_id, Asset.is_deleted.is_(False)))
    csv_text = rows_to_csv(
        ["id", "nombre", "tipo", "criticidad", "estado", "autorizado_evaluacion"],
        ((asset.id, asset.name, asset.asset_type, asset.criticality, asset.status, asset.authorized_for_assessment) for asset in assets),
    )
    return Response(content=csv_text, media_type="text/csv", headers={"Content-Disposition": "attachment; filename=assets.csv"})


@router.get("/reports")
def reports_catalog(user: User = Depends(require_permission("reports:read"))) -> list[dict[str, str]]:
    """List available report definitions."""
    return [
        {"id": "assets.csv", "title": "Inventario de activos", "format": "csv"},
        {"id": "executive-summary", "title": "Resumen ejecutivo", "format": "printable"},
    ]
