# Modelo de amenazas

## Activos protegidos

Credenciales, tokens, inventario de activos, hallazgos, incidentes, reportes, auditoria y resultados de evaluaciones.

## Actores

Administrador, analista, responsable de activo, auditor, usuario general, atacante externo y usuario interno con permisos limitados.

## Superficies de ataque

API REST, formulario de login, reportes CSV, evaluaciones HTTP, frontend, dependencias, Docker y base de datos.

## Limites de confianza

El navegador no es confiable. El backend es la fuente de verdad para permisos. La base de datos almacena datos por organizacion. Los activos evaluados son externos y deben validarse antes de cualquier solicitud.

## Amenazas y mitigaciones

- Robo de credenciales: Argon2, bloqueo temporal y auditoria.
- Escalamiento de privilegios: RBAC en dependencias backend.
- Acceso entre organizaciones: filtro por `organization_id`.
- SQL injection: SQLAlchemy y parametros tipados.
- XSS: React escapa contenido y no se renderiza HTML externo.
- CSRF: el MVP usa bearer token; cookies seguras quedan para refresh token futuro.
- SSRF: bloqueo de loopback, privadas, link-local, metadata cloud, esquemas no HTTP/HTTPS y DNS inseguro.
- Carga maliciosa de archivos: documentada para fase posterior con lista permitida y almacenamiento no publico.
- Abuso de evaluaciones: consentimiento, autorizacion de activo, timeout y lista de verificaciones pasivas.
- Exposicion de reportes: permisos y sanitizacion CSV.
- Manipulacion de auditoria: no hay endpoints de modificacion de auditoria.
- Dependencias vulnerables: CI ejecuta instalacion y deja espacio para auditoria automatizada.

## Riesgo residual

El MVP requiere fortalecer refresh tokens, migraciones Alembic, cookies HttpOnly, MFA, rate limiting persistente y escaneo de dependencias antes de produccion.

