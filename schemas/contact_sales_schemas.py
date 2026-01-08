# schemas/contact_sales.py
from datetime import datetime
from pydantic import BaseModel, EmailStr
from typing import Optional

class ContactSalesCreate(BaseModel):
    name: str
    email: EmailStr
    company: str | None = None
    plan: str | None = None
    message: str
    created_at: Optional[datetime] = None

class ContactSalesResponse(ContactSalesCreate):
    id: int

    class Config:
        orm_mode = True
