from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

password_hasher = PasswordHasher()
dummy_password_hash = password_hasher.hash("sentinelpyme-dummy-password")


def hash_password(password: str) -> str:
    """Hash a password with Argon2."""
    return password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password without leaking mismatch details."""
    try:
        return password_hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def verify_password_or_dummy(password: str, password_hash: str | None) -> bool:
    """Run Argon2 even for unknown users to reduce account enumeration timing signals."""
    return (
        verify_password(password, password_hash or dummy_password_hash)
        and password_hash is not None
    )
