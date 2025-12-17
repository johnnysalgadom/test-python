from ai import ai_module
from core.constants import PATH_EMAIL_TOKEN
from core.dependencies import get_current_user, get_db
from fastapi import APIRouter, Depends, HTTPException
import json
from models.audit import AuditFinding, AuditFindingNLP
from models.models import User
from sqlalchemy.orm import Session
from sqlalchemy import desc
from schemas.finding_schemas import ExplainFindingRequest


router = APIRouter(prefix="/nlp", tags=["NLP"])

@router.post("/explain-finding")
def explain_finding(
    payload: ExplainFindingRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """
    Explain finding by NLP for each finding
    """
    user = db.query(User).filter(User.email == current_user[PATH_EMAIL_TOKEN]).first()
    if not user:
        raise HTTPException(404, "User not found")

    return get_and_save_finding_nlp(payload.finding_id, user.id, db)


@router.post("/explain-last-finding")
def explain_last_finding(
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    """
    Explain finding by NLP for last finding or user
    """
    user = db.query(User).filter(User.email == current_user[PATH_EMAIL_TOKEN]).first()
    if not user:
        raise HTTPException(404, "User not found")
    
    latest_finding = (
        db.query(AuditFinding)
        .filter(AuditFinding.user_id == user.id)
        .order_by(desc(AuditFinding.created_at))
        .first()
    )
    return get_and_save_finding_nlp(latest_finding.id, user.id, db)


def get_and_save_finding_nlp(finding_id: int, 
                          user_id: int,
                          db: Session = Depends(get_db)):

    # 1️⃣ Obtener finding
    finding = (
        db.query(AuditFinding)
        .filter(AuditFinding.id == finding_id)
        .filter(AuditFinding.user_id == user_id)
        .first()
    )

    if not finding:
        raise HTTPException(404, "Finding not found")

    # 2️⃣ Ver si ya existe NLP
    cached = (
        db.query(AuditFindingNLP)
        .filter(AuditFindingNLP.finding_id == finding.id)
        .first()
    )

    if cached:
        return {
            "finding_id": finding.id,
            "explanation": cached.explanation,
            "confidence": cached.confidence,
            "cached": True,
        }

    # 3️⃣ Construir prompt
    prompt = f"""
        Explain the following software security finding for a developer:

        Description:
        {finding.description}

        Category: {finding.category}
        Severity: {finding.severity}
        OWASP: {finding.owasp}

        Provide:
        1. Clear explanation
        2. Root cause
        3. Concrete remediation steps
        """

    # 4️⃣ LLM call (OpenAI / Azure / local)
    response = str(ai_module.ask_ai(prompt))

    # 5️⃣ Guardar resultado
    nlp = AuditFindingNLP(
        finding_id=finding.id,
        user_id=finding.user_id,
        client_id=finding.client_id,
        explanation=response
    )

    db.add(nlp)
    db.commit()

    return {
        "finding_id": finding.id,
        **response,
        "cached": False,
    }
