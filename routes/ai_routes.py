from core.dependencies import get_current_user
from fastapi import APIRouter, Depends
from schemas.ai_schemas import AIRequest, AIResponse
from ai.ai_module import ask_ai


router = APIRouter(prefix="/ai", tags=["AI"])

@router.post("/chat", response_model=AIResponse)
def ai_chat(req: AIRequest, current_user: dict = Depends(get_current_user)):
    answer = ask_ai(req.question)
    return AIResponse(answer=answer)