from pydantic import BaseModel, Field, field_validator

from app.schemas.common import OrmModel


class LoginRequest(BaseModel):
    email: str
    password: str


class UserRead(OrmModel):
    id: str
    email: str
    full_name: str
    role: str


class AssetCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    description: str = ""
    asset_type: str
    category: str = "tecnologia"
    ip_address: str | None = None
    domain: str | None = None
    operating_system: str | None = None
    owner: str = "Sin asignar"
    technical_owner: str = "Sin asignar"
    criticality: str = "media"
    status: str = "activo"
    exposure_level: str = "interno"
    contains_personal_data: bool = False
    contains_critical_information: bool = False
    authorized_for_assessment: bool = False
    tags: str = ""
    notes: str = ""


class AssetRead(AssetCreate, OrmModel):
    id: str


class RiskCreate(BaseModel):
    asset_id: str
    title: str
    description: str
    threat: str
    vulnerability: str
    probability: int = Field(ge=1, le=5)
    impact: int = Field(ge=1, le=5)
    control_effectiveness: float = Field(default=0, ge=0, le=1)
    owner: str
    treatment_strategy: str = "mitigar"
    status: str = "identificado"
    target_date: str | None = None


class RiskRead(RiskCreate, OrmModel):
    id: str
    inherent_score: int
    residual_score: float
    level: str


class FindingCreate(BaseModel):
    asset_id: str
    title: str
    technical_description: str
    executive_summary: str
    source: str = "revision manual"
    severity: str = "media"
    probability: int = Field(default=3, ge=1, le=5)
    impact: int = Field(default=3, ge=1, le=5)
    recommendation: str
    responsible: str
    due_date: str | None = None
    status: str = "nuevo"


class FindingRead(FindingCreate, OrmModel):
    id: str
    score: int
    risk_accepted: bool


class IncidentCreate(BaseModel):
    title: str
    description: str
    severity: str = "media"
    asset_id: str | None = None


class IncidentRead(IncidentCreate, OrmModel):
    id: str
    status: str
    reported_by: str


class AssessmentCreate(BaseModel):
    asset_id: str
    assessment_type: str = "http_headers"
    consent: bool

    @field_validator("consent")
    @classmethod
    def consent_required(cls, value: bool) -> bool:
        if not value:
            raise ValueError("Debe confirmar consentimiento previo")
        return value


class AssessmentRead(OrmModel):
    id: str
    asset_id: str
    assessment_type: str
    status: str
    result: str


class DashboardRead(BaseModel):
    assets_total: int
    critical_assets: int
    open_findings: int
    critical_findings: int
    open_incidents: int
    high_or_critical_risks: int
    recommendations_pending: int

