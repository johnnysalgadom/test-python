from ai.ai_module import ask_ai
from core.constants import API_PERMISSION_DASHBOARD
from core.dependencies import get_current_user
from fastapi import APIRouter, Depends
from security.dependencies import require_permission
from schemas.ai_schemas import AIRequest, AIResponse


router = APIRouter(prefix="/ai", tags=["AI"])

@router.post("/chat", response_model=AIResponse,
    dependencies=[Depends(require_permission(API_PERMISSION_DASHBOARD))])
def ai_chat(req: AIRequest,
            current_user: dict = Depends(get_current_user)):
    answer = ask_ai(req.question)
    return AIResponse(answer=answer)
