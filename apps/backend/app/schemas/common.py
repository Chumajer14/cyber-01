from pydantic import BaseModel, ConfigDict


class ApiMessage(BaseModel):
    message: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class OrmModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)

