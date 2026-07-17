# SentinelPyme

Plataforma web defensiva para gestionar activos, riesgos, hallazgos, incidentes, recomendaciones, reportes y postura de ciberseguridad en pequenas y medianas organizaciones.

## Problema

Muchas pymes no tienen inventario actualizado, trazabilidad de cambios, seguimiento de hallazgos ni indicadores claros de riesgo. SentinelPyme centraliza esa informacion y permite priorizar acciones defensivas.

## Arquitectura

- Frontend: Next.js, TypeScript, Tailwind CSS, TanStack Query, Recharts y lucide-react.
- Backend: FastAPI, SQLAlchemy, Pydantic, Argon2 y JWT.
- Base de datos: PostgreSQL en Docker; SQLite para pruebas locales rapidas.
- Infraestructura: Docker Compose con frontend, backend, PostgreSQL, Redis y worker opcional.
- Seguridad: RBAC, auditoria, validacion Pydantic, proteccion SSRF, sanitizacion CSV y datos demo ficticios.

## Ejecucion local

```bash
cp .env.example .env
docker compose up --build
```

Servicios:

- Frontend: http://localhost:3000
- Backend: http://localhost:8000
- OpenAPI: http://localhost:8000/docs
- Health: http://localhost:8000/api/v1/health

## Credenciales de desarrollo

Todas usan la contrasena `DemoSentinel2026!`.

- `admin@sentinelpyme.local`
- `analista@sentinelpyme.local`
- `responsable@sentinelpyme.local`
- `auditor@sentinelpyme.local`
- `usuario@sentinelpyme.local`

Estas credenciales son ficticias y solo deben usarse en desarrollo.

## Funcionalidades implementadas

- Inicio de sesion con Argon2, access JWT de corta duracion y refresh token rotativo.
- Cookie refresh HttpOnly/SameSite, deteccion de reutilizacion y revocacion de sesiones.
- Bloqueo temporal por intentos fallidos.
- Roles y permisos en backend.
- Inventario de activos con datos demo.
- Gestion basica de riesgos con calculo inherente y residual.
- Gestion basica de hallazgos.
- Registro y consulta de incidentes.
- Evaluacion defensiva de encabezados HTTP para activos autorizados.
- Dashboard con metricas reales de la base de datos.
- Recomendaciones, controles, concientizacion y notificaciones.
- Reporte CSV de activos con proteccion contra inyeccion de formulas.
- Auditoria de eventos importantes.
- Documentacion tecnica, seguridad y manual de usuario.

## Comandos utiles

```bash
make setup
make dev
make build
make test
make lint
make seed
make reset-db
make logs
make down
```

## Pruebas

Backend:

```bash
cd apps/backend
python -m pip install -e ".[dev]"
pytest
```

Frontend:

```bash
cd apps/frontend
npm install
npm test
npm run typecheck
npm run build
```

## Endpoints principales

- `POST /api/v1/auth/login`
- `POST /api/v1/auth/refresh`
- `POST /api/v1/auth/logout`
- `GET /api/v1/auth/sessions`
- `DELETE /api/v1/auth/sessions/{session_id}`
- `GET /api/v1/auth/me`
- `GET|POST /api/v1/assets`
- `GET|POST /api/v1/risks`
- `GET|POST /api/v1/findings`
- `GET|POST /api/v1/incidents`
- `GET|POST /api/v1/assessments`
- `GET /api/v1/dashboard`
- `GET /api/v1/recommendations`
- `GET /api/v1/controls`
- `GET /api/v1/awareness`
- `GET /api/v1/audit-logs`
- `GET /api/v1/reports/assets.csv`

## Limitaciones del MVP

- Alembic esta documentado como trabajo futuro; el MVP crea el esquema al iniciar.
- El access token se conserva en el almacenamiento local del navegador; una fase futura puede
  migrarlo a memoria para reducir aun mas la exposicion ante XSS.
- El frontend incluye vistas operativas principales y placeholders para ampliar detalle de cada modulo.
- El worker es un entrypoint preparado para recordatorios y tareas programadas.
- PDF y adjuntos quedan especificados en seguridad y documentacion para una fase posterior.

## Trabajo futuro

Integracion SIEM/EDR, SSO, MFA real, webhooks, tickets, reportes PDF firmados, agentes de inventario, importacion desde gestores de vulnerabilidades, cifrado administrado de evidencias y despliegue Kubernetes.
