import ipaddress
import json
import socket
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import Asset, SecurityAssessment, User

BLOCKED_HOSTS = {"localhost", "metadata.google.internal"}
BLOCKED_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),
}
SAFE_PUBLIC_FILES = ["/robots.txt", "/.well-known/security.txt"]
SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "x-frame-options",
]


def validate_target(asset: Asset) -> str:
    """Normalize and validate an authorized assessment target."""
    if not asset.authorized_for_assessment:
        raise ValueError("El activo no esta autorizado para evaluacion")
    raw = asset.domain or asset.ip_address
    if not raw:
        raise ValueError("El activo no tiene dominio o IP evaluable")
    target = raw if raw.startswith(("http://", "https://")) else f"https://{raw}"
    parsed = urlparse(target)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Destino invalido")
    hostname = parsed.hostname.lower()
    if hostname in BLOCKED_HOSTS:
        raise ValueError("Destino bloqueado")
    try:
        addresses = {ipaddress.ip_address(info[4][0]) for info in socket.getaddrinfo(hostname, None)}
    except socket.gaierror as exc:
        raise ValueError("No se pudo resolver DNS") from exc
    for address in addresses:
        if (
            address in BLOCKED_IPS
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_reserved
            or address.is_unspecified
            or address.is_private
        ):
            raise ValueError("La resolucion DNS apunta a una direccion no permitida")
    return target


def run_http_header_assessment(db: Session, asset: Asset, user: User) -> SecurityAssessment:
    """Run a passive HTTP header check and persist the result."""
    settings = get_settings()
    target = validate_target(asset)
    result: dict[str, object] = {"target": target, "checks": {}, "notes": []}
    try:
        with httpx.Client(
            timeout=settings.assessment_timeout,
            follow_redirects=False,
            max_redirects=0,
            headers={"User-Agent": "SentinelPyme-Defensive-Assessment/0.1"},
        ) as client:
            response = client.get(target)
            headers = {key.lower(): value for key, value in response.headers.items()}
            result["status_code"] = response.status_code
            result["checks"] = {header: header in headers for header in SECURITY_HEADERS}
            result["server_header_present"] = "server" in headers
            for safe_file in SAFE_PUBLIC_FILES:
                safe_url = f"{target.rstrip('/')}{safe_file}"
                file_response = client.get(safe_url)
                result[f"public_file{safe_file}"] = file_response.status_code in {200, 204}
    except httpx.HTTPError as exc:
        result["status"] = "error"
        result["notes"] = [str(exc)]
    assessment = SecurityAssessment(
        organization_id=asset.organization_id,
        asset_id=asset.id,
        executed_by=user.id,
        assessment_type="http_headers",
        status="completed",
        result=json.dumps(result, ensure_ascii=False),
    )
    db.add(assessment)
    return assessment

