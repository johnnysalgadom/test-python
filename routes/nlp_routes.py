from ai import ai_module
from core.constants import PATH_EMAIL_TOKEN, API_PERMISSION_DASHBOARD
from core.dependencies import get_current_user, get_db
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from models.audit import AuditFinding, AuditFindingNLP
from models.models import User
from schemas.finding_schemas import ExplainFindingRequest
from security.dependencies import require_permission
from sqlalchemy.orm import Session
from sqlalchemy import desc


router = APIRouter(prefix="/nlp", tags=["NLP"])

@router.post("/explain-finding",
    dependencies=[Depends(require_permission(API_PERMISSION_DASHBOARD))])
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


@router.post("/explain-last-finding",
    dependencies=[Depends(require_permission(API_PERMISSION_DASHBOARD))])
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
        .join(AuditFinding, AuditFindingNLP.finding_id == AuditFinding.id)
        .filter(AuditFinding.description == finding.description)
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
    response = ai_module.ask_ai(prompt)

    # 5️⃣ Guardar resultado
    nlp = AuditFindingNLP(
        finding_id = finding.id,
        user_id = finding.user_id,
        client_id = finding.client_id,
        explanation = response,
        created_at = datetime.now(timezone.utc),
    )

    db.add(nlp)
    db.commit()

    return {
        "finding_id": finding.id,
        "explanation": response,
        "cached": False,
    }
