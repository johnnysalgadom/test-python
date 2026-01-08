from core.constants import PATH_EMAIL_TOKEN, API_PERMISSION_SETTINGS
from core.dependencies import get_db, get_current_user
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from models.models import Rule
from schemas.rule_schemas import RuleCreate, RuleUpdate, RuleOut
from security.dependencies import require_permission
from sqlalchemy.orm import Session
from typing import List

router = APIRouter(prefix="/rules", tags=["Rules"])


# ---------------------------------------------
# GET ALL (active only)
# ---------------------------------------------
@router.get(
    "/",
    response_model=List[RuleOut],
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))],
)
def get_rules(db: Session = Depends(get_db), user=Depends(get_current_user)):
    """
    List all rules
    """
    return (
        db.query(Rule)
        .order_by(Rule.validation_type, Rule.rule_code)
        .all()
    )


# ---------------------------------------------
# GET BY ID
# ---------------------------------------------
@router.get(
    "/{rule_id}",
    response_model=RuleOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))],
)
def get_rule(rule_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    """
    Get a rule by id
    """
    rule = db.query(Rule).filter(Rule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    return rule


# ---------------------------------------------
# CREATE
# ---------------------------------------------
@router.post(
    "/",
    response_model=RuleOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))],
)
def create_rule(
    data: RuleCreate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """
    Create a rule
    """
    rule = Rule(**data.model_dump())
    rule.status = 1
    rule.creation_user = current_user[PATH_EMAIL_TOKEN]
    rule.created_at = datetime.now(timezone.utc)

    db.add(rule)
    db.commit()
    db.refresh(rule)
    return rule


# ---------------------------------------------
# UPDATE
# ---------------------------------------------
@router.put(
    "/{rule_id}",
    response_model=RuleOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))],
)
def update_rule(
    rule_id: int,
    data: RuleUpdate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """
    Update a rule
    """
    rule = db.query(Rule).filter(Rule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")

    for key, value in data.model_dump(exclude_unset=True).items():
        setattr(rule, key, value)

    rule.update_user = current_user[PATH_EMAIL_TOKEN]
    rule.updated_at = datetime.now(timezone.utc)

    db.commit()
    db.refresh(rule)
    return rule


# ---------------------------------------------
# DELETE (soft delete)
# ---------------------------------------------
@router.delete(
    "/{rule_id}",
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))],
)
def delete_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """
    Soft delete a rule
    """
    rule = db.query(Rule).filter(Rule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")

    rule.status = 0
    rule.update_user = current_user[PATH_EMAIL_TOKEN]
    rule.updated_at = datetime.now(timezone.utc)

    db.commit()
    return {"message": "Rule deleted"}


# ---------------------------------------------
# RECOVERY
# ---------------------------------------------
@router.post(
    "/rule-recovery/{rule_id}",
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))],
)
def recover_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """
    Recover a soft-deleted rule
    """
    rule = db.query(Rule).filter(Rule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")

    rule.status = 1
    rule.update_user = current_user[PATH_EMAIL_TOKEN]
    rule.updated_at = datetime.now(timezone.utc)

    db.commit()
    return {"message": "Rule recovered"}
