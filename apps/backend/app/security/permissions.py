from app.models.entities import RoleName

ROLE_PERMISSIONS: dict[str, set[str]] = {
    RoleName.ADMIN: {"*"},
    RoleName.ANALYST: {
        "assets:read",
        "risks:read",
        "risks:write",
        "findings:read",
        "findings:write",
        "incidents:write",
        "assessments:execute",
        "reports:read",
        "audit:read",
    },
    RoleName.ASSET_OWNER: {"assets:read", "findings:read", "incidents:write", "reports:read"},
    RoleName.AUDITOR: {"assets:read", "risks:read", "findings:read", "reports:read", "audit:read"},
    RoleName.USER: {"incidents:write", "awareness:read", "recommendations:read"},
}


def has_permission(role: str, permission: str) -> bool:
    """Check role permission with admin wildcard support."""
    granted = ROLE_PERMISSIONS.get(role, set())
    return "*" in granted or permission in granted
