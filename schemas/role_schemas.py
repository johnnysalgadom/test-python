from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime


# ------------------------------
# Base schema for Role
# ------------------------------
class RoleBase(BaseModel):
    name: str
    description: Optional[str] = None
    is_default: Optional[int] = 0
    status: Optional[int] = 1


class RoleCreate(RoleBase):
    pass


class RoleUpdate(RoleBase):
    pass


class RoleOut(RoleBase):
    id: int
    created_at: Optional[datetime] = None
    creation_user: Optional[str] = None
    updated_at: Optional[datetime] = None
    update_user: Optional[str] = None

    class Config:
        orm_mode = True
