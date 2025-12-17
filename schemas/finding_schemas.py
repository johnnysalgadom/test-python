from pydantic import BaseModel, Field

class ExplainFindingRequest(BaseModel):
    finding_id: int = Field(..., gt=0, description="AuditFinding ID to explain")
