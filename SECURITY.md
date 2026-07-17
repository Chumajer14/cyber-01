# Seguridad

SentinelPyme es una plataforma defensiva. No incluye explotacion automatica, fuerza bruta, evasion, malware ni recoleccion clandestina.

## Alcance

Las evaluaciones solo se ejecutan sobre activos registrados y marcados como autorizados. El backend valida esquema HTTP/HTTPS, resolucion DNS, direcciones loopback, link-local, privadas, reservadas y metadata cloud antes de realizar solicitudes.

## Secretos

No se deben commitear secretos reales. `.env.example` contiene valores de desarrollo y placeholders. En produccion se debe configurar `SECRET_KEY` con un valor aleatorio largo, usar TLS, cookies seguras y rotacion de credenciales.

## Reporte de vulnerabilidades

Reporte hallazgos mediante issues privados o canal interno del equipo. Incluya impacto, pasos de reproduccion defensivos y evidencia no sensible.

## Modelo de amenazas resumido

Riesgos principales: robo de credenciales, escalamiento de privilegios, fuga entre organizaciones, SQL injection, XSS, CSRF, SSRF, abuso de evaluaciones, archivos maliciosos y exposicion de reportes. Controles: Argon2, JWT de corta duracion, RBAC en backend, SQLAlchemy, CORS configurado, validacion Pydantic, proteccion SSRF y auditoria.

