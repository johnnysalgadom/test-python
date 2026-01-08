from pydantic import BaseModel
from typing import Optional


class UserLogin(BaseModel):
    email: str
    password: str

class Token(BaseModel):
    access_token: str
    token_type: str

class PermissionRequest(BaseModel):
    route: str

class PermissionResponse(BaseModel):
    allowed: bool
    reason: str | None = None

class UserRegister(BaseModel):
    name: str
    email: str
    password: str
    client_hash: Optional[str] = None
    plan: Optional[str] = None  

class LoginRequest(BaseModel):
    email: str
    password: str