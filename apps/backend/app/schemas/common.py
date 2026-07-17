from datetime import datetime

from pydantic import BaseModel, ConfigDict


class ApiMessage(BaseModel):
    message: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class SessionRead(BaseModel):
    id: str
    user_agent: str
    ip_address: str
    created_at: datetime
    expires_at: datetime
    current: bool = False


class OrmModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)
