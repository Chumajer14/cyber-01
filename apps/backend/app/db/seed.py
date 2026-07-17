from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Asset, AwarenessModule, Control, Finding, Incident, Notification, Organization, Recommendation, Risk, User
from app.security.passwords import hash_password
from app.services.risk_service import calculate_risk

DEMO_PASSWORD = "DemoSentinel2026!"


def seed_demo(db: Session) -> None:
    """Load coherent demo data for local development."""
    if db.scalar(select(Organization).where(Organization.name == "Comercial Andes Digital SpA")):
        return
    org = Organization(name="Comercial Andes Digital SpA")
    db.add(org)
    db.flush()
    users = [
        User(organization_id=org.id, email="admin@sentinelpyme.local", full_name="Administrador Demo", role="admin", password_hash=hash_password(DEMO_PASSWORD)),
        User(organization_id=org.id, email="analista@sentinelpyme.local", full_name="Analista Seguridad", role="analyst", password_hash=hash_password(DEMO_PASSWORD)),
        User(organization_id=org.id, email="responsable@sentinelpyme.local", full_name="Responsable Activo", role="asset_owner", password_hash=hash_password(DEMO_PASSWORD)),
        User(organization_id=org.id, email="auditor@sentinelpyme.local", full_name="Auditor Demo", role="auditor", password_hash=hash_password(DEMO_PASSWORD)),
        User(organization_id=org.id, email="usuario@sentinelpyme.local", full_name="Usuario General", role="user", password_hash=hash_password(DEMO_PASSWORD)),
    ]
    db.add_all(users)
    db.flush()
    asset_names = [
        ("Portal Clientes", "aplicacion web", "critica", "https://example.com", True),
        ("API Ventas", "API", "alta", "https://example.org", True),
        ("Servidor ERP", "servidor", "critica", None, False),
        ("Notebook Finanzas 01", "notebook", "alta", None, False),
        ("Cuenta Administrador Cloud", "cuenta privilegiada", "critica", None, False),
        ("Repositorio Backend", "repositorio de codigo", "alta", None, False),
        ("Base de Datos Comercial", "base de datos", "critica", None, False),
        ("Router Oficina Central", "dispositivo de red", "alta", None, False),
        ("Servicio Correo", "servicio cloud", "alta", "https://example.net", True),
        ("App Inventario", "aplicacion web", "media", "https://iana.org", True),
    ]
    assets: list[Asset] = []
    for index, (name, asset_type, criticality, domain, authorized) in enumerate(asset_names, start=1):
        asset = Asset(
            organization_id=org.id,
            name=name,
            description=f"Activo demo {index} para trazabilidad de ciberseguridad.",
            asset_type=asset_type,
            domain=domain,
            owner="Operaciones" if index % 2 else "Tecnologia",
            technical_owner="Mesa de ayuda" if index % 3 else "Infraestructura",
            criticality=criticality,
            contains_personal_data=index in {1, 4, 7},
            contains_critical_information=criticality in {"alta", "critica"},
            authorized_for_assessment=authorized,
            tags="demo,seguridad",
        )
        db.add(asset)
        assets.append(asset)
    db.flush()
    for index in range(15):
        probability = (index % 5) + 1
        impact = ((index + 2) % 5) + 1
        inherent, residual, level = calculate_risk(probability, impact, 0.2 if index % 2 else 0.0)
        db.add(
            Risk(
                organization_id=org.id,
                asset_id=assets[index % len(assets)].id,
                title=f"Riesgo demo {index + 1}",
                description="Riesgo asociado a continuidad, confidencialidad o cumplimiento.",
                threat="Acceso no autorizado",
                vulnerability="Control incompleto o revision pendiente",
                probability=probability,
                impact=impact,
                inherent_score=inherent,
                residual_score=residual,
                level=level,
                owner="Seguridad",
                treatment_strategy="mitigar",
            )
        )
    severities = ["baja", "media", "alta", "critica"]
    for index in range(20):
        probability = (index % 5) + 1
        impact = ((index + 1) % 5) + 1
        db.add(
            Finding(
                organization_id=org.id,
                asset_id=assets[index % len(assets)].id,
                title=f"Hallazgo demo {index + 1}",
                technical_description="Configuracion defensiva incompleta detectada en revision autorizada.",
                executive_summary="Se recomienda corregir el control para reducir exposicion.",
                source="evaluacion automatizada" if index % 2 else "revision manual",
                severity=severities[index % len(severities)],
                probability=probability,
                impact=impact,
                score=probability * impact,
                recommendation="Aplicar hardening, validar responsables y registrar evidencia.",
                responsible="Analista Seguridad",
                due_date="2026-08-15",
                status="nuevo" if index % 3 else "en progreso",
            )
        )
    for index in range(6):
        db.add(
            Incident(
                organization_id=org.id,
                title=f"Incidente demo {index + 1}",
                description="Evento reportado para practicar respuesta y seguimiento.",
                severity=severities[(index + 1) % len(severities)],
                reported_by=users[-1].full_name,
                asset_id=assets[index].id,
            )
        )
    for index in range(12):
        db.add(Recommendation(organization_id=org.id, title=f"Recomendacion {index + 1}", rationale="Priorizada por criticidad del activo y estado del control.", priority=severities[index % 4]))
    for index in range(20):
        db.add(Control(organization_id=org.id, code=f"SP-{index + 1:03d}", name=f"Control interno {index + 1}", status="implementado" if index % 3 == 0 else "parcial"))
    for index in range(5):
        db.add(AwarenessModule(organization_id=org.id, title=f"Modulo educativo {index + 1}", summary="Contenido breve sobre phishing, contrasenas, datos y reporte de incidentes.", duration_minutes=10 + index * 5))
    db.add(Notification(organization_id=org.id, title="Hallazgo critico vencido", message="Revise la priorizacion del Portal Clientes."))
    db.commit()

