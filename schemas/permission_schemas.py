from pydantic import BaseModel
from typing import Optional
from datetime import datetime


class PermissionBase(BaseModel):
    code: str
    description: Optional[str] = None

class PermissionCreate(PermissionBase):
    pass

class PermissionUpdate(BaseModel):
    description: Optional[str] = None

class PermissionOut(PermissionBase):
    id: int
    status: int

    class Config:
        orm_mode = True

class RolePermissionCreate(BaseModel):
    role_id: int
    permission_id: int

class RolePermissionOut(BaseModel):
    id: int
    role_id: int
    permission_id: int
    created_at: Optional[datetime] = None
    creation_user: Optional[str] = None
    updated_at: Optional[datetime] = None
    update_user: Optional[str] = None

    class Config:
        orm_mode = True
