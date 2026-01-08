from pydantic import BaseModel, EmailStr, Field
from typing import Optional
from datetime import datetime

class UserBase(BaseModel):
    email: EmailStr
    name: Optional[str] = None
    plan: Optional[str] = "basic"
    status: Optional[int] = 1

class UserCreate(UserBase):
    password: Optional[str] = None
    client_id: Optional[int] = None
    role_id: Optional[int] = None

class UserUpdate(UserBase):
    client_id: Optional[int] = None
    role_id: Optional[int] = None

class RoleOut(BaseModel):
    id: int
    name: str

    class Config:
        orm_mode = True

class ClientOut(BaseModel):
    id: int
    name: str

    class Config:
        orm_mode = True
        
class UserOut(UserBase):
    id: int
    id_hash: str
    api_key: Optional[str] = None
    client: ClientOut | None = None
    role: RoleOut | None = None
    created_at: Optional[datetime] = None
    creation_user: Optional[str] = None
    updated_at: Optional[datetime] = None
    update_user: Optional[str] = None

    class Config:
        orm_mode = True


class UserProfile(BaseModel):
    name: str
    email: EmailStr
    role: Optional[str]
    client: Optional[str]
    plan: Optional[str] = None

    class Config:
        orm_mode = True

class UserProfileUpdate(BaseModel):
    name: str = Field(..., max_length=128)
