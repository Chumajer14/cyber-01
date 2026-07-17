from sqlalchemy.orm import Session

from app.models import AuditLog, User


def write_audit(
    db: Session,
    *,
    user: User | None,
    action: str,
    resource: str,
    resource_id: str | None,
    request_id: str,
    result: str = "success",
    details: str = "{}",
) -> None:
    """Persist an immutable audit event."""
    db.add(
        AuditLog(
            organization_id=user.organization_id if user else None,
            user_id=user.id if user else None,
            action=action,
            resource=resource,
            resource_id=resource_id,
            request_id=request_id,
            result=result,
            details=details,
        )
    )

