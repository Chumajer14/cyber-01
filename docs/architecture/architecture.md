# Arquitectura

## Contexto

```mermaid
C4Context
title SentinelPyme
Person(user, "Usuario organizacional", "Reporta incidentes y consulta actividades")
Person(analyst, "Analista de seguridad", "Gestiona riesgos, hallazgos y evaluaciones")
System(sentinel, "SentinelPyme", "Centraliza postura de ciberseguridad")
System_Ext(targets, "Activos autorizados", "Servicios evaluados de forma pasiva")
Rel(user, sentinel, "Usa")
Rel(analyst, sentinel, "Administra")
Rel(sentinel, targets, "Verifica controles no intrusivos")
```

## Contenedores

```mermaid
flowchart LR
  U[Usuarios] --> F[Next.js frontend]
  F --> A[FastAPI API]
  A --> D[(PostgreSQL)]
  A --> R[(Redis)]
  W[Worker] --> R
  W --> D
```

## Componentes backend

```mermaid
flowchart TD
  API[Routers /api/v1] --> Auth[Auth y RBAC]
  API --> Services[Servicios de negocio]
  Services --> Repo[SQLAlchemy]
  Services --> Assess[Evaluaciones defensivas]
  Services --> Reports[Reportes CSV]
  Repo --> DB[(Base de datos)]
  Services --> Audit[Auditoria]
```

## Despliegue local

```mermaid
flowchart TB
  subgraph Docker Compose
    FE[frontend:3000]
    BE[backend:8000]
    PG[postgres:5432]
    RD[redis:6379]
    WK[worker opcional]
  end
  FE --> BE
  BE --> PG
  BE --> RD
  WK --> RD
  WK --> PG
```

## Secuencia de login

```mermaid
sequenceDiagram
  participant UI as Frontend
  participant API as FastAPI
  participant DB as Base de datos
  UI->>API: POST /auth/login
  API->>DB: Buscar usuario por email
  API->>API: Verificar Argon2 y bloqueo
  API->>DB: Registrar auditoria
  API-->>UI: JWT de corta duracion
```

## Secuencia de evaluacion

```mermaid
sequenceDiagram
  participant UI as Frontend
  participant API as FastAPI
  participant DB as Base de datos
  participant T as Activo autorizado
  UI->>API: POST /assessments con consentimiento
  API->>DB: Validar activo y permisos
  API->>API: Validar SSRF y DNS
  API->>T: GET pasivo con timeout
  API->>DB: Persistir resultado y auditoria
  API-->>UI: Resultado
```

## Secuencia de incidente

```mermaid
sequenceDiagram
  participant UI as Usuario
  participant API as FastAPI
  participant DB as Base de datos
  UI->>API: POST /incidents
  API->>API: Validar permiso y payload
  API->>DB: Crear incidente
  API->>DB: Registrar auditoria
  API-->>UI: Incidente creado
```

## Modelo entidad-relacion resumido

```mermaid
erDiagram
  ORGANIZATION ||--o{ USER : contains
  ORGANIZATION ||--o{ ASSET : owns
  ASSET ||--o{ RISK : has
  ASSET ||--o{ FINDING : has
  ASSET ||--o{ INCIDENT : relates
  ASSET ||--o{ SECURITY_ASSESSMENT : assessed
  USER ||--o{ AUDIT_LOG : writes
  ORGANIZATION ||--o{ RECOMMENDATION : receives
  ORGANIZATION ||--o{ CONTROL : maps
  ORGANIZATION ||--o{ AWARENESS_MODULE : trains
```

