from datetime import datetime, timedelta, timezone
from typing import cast

from jose import JWTError, jwt

from app.core.config import get_settings

ALGORITHM = "HS256"


def create_access_token(subject: str, organization_id: str, role: str) -> str:
    """Create a short-lived JWT access token."""
    settings = get_settings()
    expires = datetime.now(timezone.utc) + timedelta(minutes=settings.access_token_expire_minutes)
    payload = {"sub": subject, "org": organization_id, "role": role, "exp": expires}
    return cast(str, jwt.encode(payload, settings.secret_key, algorithm=ALGORITHM))


def decode_access_token(token: str) -> dict[str, str]:
    """Decode and validate a JWT access token."""
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[ALGORITHM])
    except JWTError as exc:
        raise ValueError("Invalid token") from exc
    return {"sub": str(payload["sub"]), "org": str(payload["org"]), "role": str(payload["role"])}
