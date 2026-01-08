from pydantic import BaseModel
from typing import Optional


# ---------------------------
# Base
# ---------------------------
class RuleBase(BaseModel):
    validation_type: Optional[str] = None  # sql | code
    language: Optional[str] = None          # mysql, postgres, python, etc.

    rule_code: Optional[str] = None         # SQL-001, PY-SEC-003
    name: Optional[str] = None
    description: Optional[str] = None

    pattern: Optional[str] = None
    method: Optional[str] = None

    severity: Optional[str] = None
    recommendation: Optional[str] = None


# ---------------------------
# Create
# ---------------------------
class RuleCreate(RuleBase):
    validation_type: str
    rule_code: str
    name: str
    description: str
    severity: str


# ---------------------------
# Update
# ---------------------------
class RuleUpdate(RuleBase):
    pass


# ---------------------------
# Output
# ---------------------------
class RuleOut(RuleBase):
    id: int
    status: int

    class Config:
        orm_mode = True
