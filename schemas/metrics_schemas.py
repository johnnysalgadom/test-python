from pydantic import BaseModel
from datetime import datetime
from typing import Optional, List


class ValidationLogSchema(BaseModel):
    id: int
    user_id: int
    type: str                     # "sql" | "code"
    dialect: Optional[str]
    performance_score: Optional[float]
    created_at: datetime

    class Config:
        orm_mode = True


class MetricsDashboardResponse(BaseModel):
    sql_used: int
    sql_limit: int
    performance_avg: float
    total_validations: int
    plan_name: str
    days_left: int


class PerformanceDay(BaseModel):
    day: int
    value: float


class MonthlyPerformanceResponse(BaseModel):
    data: list[PerformanceDay]


class SQLDialectCount(BaseModel):
    dialect: str
    count: int


class UsageItem(BaseModel):
    used: int
    limit: int


class UsageVsPlanResponse(BaseModel):
    sql: UsageItem
    code: UsageItem


class PerformanceMonth(BaseModel):
    month: str
    avg_score: float
    total_validations: int

class SQLDialectMetric(BaseModel):
    dialect: Optional[str] = None
    count: int

class UsageVsPlan(BaseModel):
    sql_used: int
    sql_limit: int
    code_used: int
    code_limit: int
    percent_sql: float
    percent_code: float

class MetricsResponse(BaseModel):
    performance_month: List[PerformanceMonth]
    sql_by_dialect: List[SQLDialectMetric]
    usage_vs_plan: UsageVsPlan
