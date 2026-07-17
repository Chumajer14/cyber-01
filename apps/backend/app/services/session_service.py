from datetime import datetime, timedelta, timezone
from hashlib import sha256
from secrets import token_urlsafe
from uuid import uuid4

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import User, UserSession


class RefreshTokenError(ValueError):
    """Raised when a refresh token is invalid, expired, revoked, or reused."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def hash_refresh_token(token: str) -> str:
    """Hash an opaque refresh token before persistence or lookup."""
    return sha256(token.encode("utf-8")).hexdigest()


def create_session(
    db: Session,
    user: User,
    *,
    user_agent: str,
    ip_address: str,
    family_id: str | None = None,
) -> tuple[UserSession, str]:
    """Create a refresh session and return its one-time bearer value."""
    raw_token = token_urlsafe(48)
    session = UserSession(
        organization_id=user.organization_id,
        user_id=user.id,
        family_id=family_id or str(uuid4()),
        token_hash=hash_refresh_token(raw_token),
        user_agent=user_agent[:255],
        ip_address=ip_address[:64],
        expires_at=_now() + timedelta(days=get_settings().refresh_token_expire_days),
    )
    db.add(session)
    db.flush()
    return session, raw_token


def rotate_session(
    db: Session,
    raw_token: str,
    *,
    user_agent: str,
    ip_address: str,
) -> tuple[User, UserSession, str]:
    """Rotate a refresh token and revoke its family if an old token is replayed."""
    current = db.scalar(
        select(UserSession)
        .where(UserSession.token_hash == hash_refresh_token(raw_token))
        .with_for_update()
    )
    if current is None:
        raise RefreshTokenError("Refresh token invalido")
    now = _now()
    if current.revoked_at is not None:
        db.execute(
            update(UserSession)
            .where(UserSession.family_id == current.family_id, UserSession.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        db.commit()
        raise RefreshTokenError("Reutilizacion de refresh token detectada")
    if _as_utc(current.expires_at) <= now:
        current.revoked_at = now
        db.commit()
        raise RefreshTokenError("Refresh token expirado")
    user = db.get(User, current.user_id)
    if user is None or not user.is_active or user.organization_id != current.organization_id:
        current.revoked_at = now
        db.commit()
        raise RefreshTokenError("Sesion invalida")
    replacement, replacement_token = create_session(
        db,
        user,
        user_agent=user_agent,
        ip_address=ip_address,
        family_id=current.family_id,
    )
    current.revoked_at = now
    current.last_used_at = now
    current.replaced_by_id = replacement.id
    db.flush()
    return user, replacement, replacement_token


def revoke_session(session: UserSession) -> None:
    """Revoke a session if it remains active."""
    if session.revoked_at is None:
        session.revoked_at = _now()


def find_session_by_refresh(db: Session, raw_token: str) -> UserSession | None:
    """Find a session from a refresh bearer without exposing its stored hash."""
    return db.scalar(
        select(UserSession).where(UserSession.token_hash == hash_refresh_token(raw_token))
    )


def list_active_sessions(db: Session, user: User) -> list[UserSession]:
    """List unexpired, active sessions for one user and organization."""
    return list(
        db.scalars(
            select(UserSession)
            .where(
                UserSession.user_id == user.id,
                UserSession.organization_id == user.organization_id,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > _now(),
            )
            .order_by(UserSession.created_at.desc())
        )
    )
