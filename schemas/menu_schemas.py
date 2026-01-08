from datetime import datetime
from pydantic import BaseModel
from typing import Optional, List

class MenuBase(BaseModel):
    title: str
    icon: Optional[str] = None
    route: Optional[str] = ""
    order_number: Optional[int] = 1
    parent_id: Optional[int] = None
    status: Optional[int] = 1
    visible: Optional[bool] = True

class MenuCreate(MenuBase):
    pass

class MenuUpdate(MenuBase):
    pass

class MenuOut(MenuBase):
    id: int
    children: List["MenuOut"] = []
    created_at: Optional[datetime] = None
    creation_user: Optional[str] = None
    updated_at: Optional[datetime] = None
    update_user: Optional[str] = None

    class Config:
        orm_mode = True
