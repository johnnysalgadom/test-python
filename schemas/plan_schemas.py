from pydantic import BaseModel, Field
from typing import Union, List, Dict, Any
from typing import Optional
from datetime import datetime


class PlanBase(BaseModel):
    description: Optional[str] = None
    is_default: int = 0
    features: Union[List[Any], Dict[str, Any], None]
    monthly_price: float = Field(..., ge=0)
    sql_daily_limit: int = Field(..., ge=0)
    code_daily_limit: int = Field(..., ge=0)
    is_budget_plan: bool = False
    free_days: int = Field(..., ge=0)


class PlanCreate(PlanBase):
    plan: str = Field(..., max_length=32)


class PlanUpdate(PlanBase):
    pass


class PlanOut(PlanBase):
    plan: str
    created_at: Optional[datetime] = None
    creation_user: Optional[str] = None
    updated_at: Optional[datetime] = None
    update_user: Optional[str] = None
    status: int

    class Config:
        orm_mode = True