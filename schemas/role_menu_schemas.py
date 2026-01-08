from pydantic import BaseModel
from typing import Optional
from datetime import datetime


class RoleMenuBase(BaseModel):
    role_id: Optional[int] = None
    menu_id: Optional[int] = None


class RoleMenuCreate(RoleMenuBase):
    pass


class RoleMenuOut(RoleMenuBase):
    id: int
    created_at: Optional[datetime] = None
    creation_user: Optional[str] = None
    updated_at: Optional[datetime] = None
    update_user: Optional[str] = None

    class Config:
        orm_mode = True
