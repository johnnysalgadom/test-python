from pydantic import BaseModel
from typing import Optional
from datetime import datetime

class ClientBase(BaseModel):
    name: str
    plan: Optional[str] = "basic"
    api_key: Optional[str] = None
    is_default: Optional[int] = 0
    status: Optional[int] = 1

class ClientCreate(ClientBase):
    pass

class ClientUpdate(ClientBase):
    pass

class ClientOut(ClientBase):
    id: int
    id_hash: str
    created_at: Optional[datetime] = None
    creation_user: Optional[str] = None
    updated_at: Optional[datetime] = None
    update_user: Optional[str] = None

    class Config:
        orm_mode = True
