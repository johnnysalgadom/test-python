from core.constants import PATH_EMAIL_TOKEN, API_PERMISSION_SETTINGS, API_PERMISSION_USER_OWNER
from core.dependencies import get_db, get_current_user
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from models.models import Plan
from schemas.plan_schemas import PlanCreate, PlanUpdate, PlanOut
from security.dependencies import require_permission
from sqlalchemy.orm import Session
from typing import List, Optional


router = APIRouter(prefix="/plans", tags=["Plans"])

# ============================================================
# Helpers
# ============================================================

def ensure_single_default(db: Session, current_plan: Optional[str] = None):
    """
    Ensure there is only 1 default plan (is_default = 1).
    If the new/updated plan is default, unset all others.
    """
    db.query(Plan).filter(
        Plan.plan != current_plan
    ).update({Plan.is_default: 0})
    db.commit()


# ============================================================
# CRUD Endpoints
# ============================================================


# 🟦 List all plans
@router.get("/", response_model=List[PlanOut])
def get_plans(db: Session = Depends(get_db)):
    """
    List of plans
    """
    return db.query(Plan).all()


# 🟦 Get a single plan
@router.get("/{plan}", response_model=PlanOut)
def get_plan(plan: str,
             db: Session = Depends(get_db)):
    """
    Get a single plan
    """
    p = db.query(Plan).filter(Plan.plan == plan).first()
    if not p:
        raise HTTPException(404, "Plan not found")
    return p


# 🟩 Create plan
@router.post("/", response_model=PlanOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def create_plan(payload: PlanCreate,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """
    Create plan
    """
    # Check duplicate plan ID
    exists = db.query(Plan).filter(Plan.plan == payload.plan).first()
    if exists:
        raise HTTPException(status_code=400, detail="Plan already exists")

    obj = Plan(**payload.dict())

    # If this plan is default -> remove default from others
    if obj.is_default == 1:
        ensure_single_default(db, current_plan=obj.plan)
    
    obj.creation_user = current_user[PATH_EMAIL_TOKEN]
    obj.created_at = datetime.now(timezone.utc)

    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


# 🟧 Update plan
@router.put("/{plan}", response_model=PlanOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def update_plan(plan: str,
                payload: PlanUpdate,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """ Update a plan"""
    obj = db.query(Plan).filter(Plan.plan == plan).first()
    if not obj:
        raise HTTPException(404, "Plan not found")

    for key, value in payload.dict().items():
        setattr(obj, key, value)

    if payload.is_default == 1:
        ensure_single_default(db, current_plan=plan)

    obj.udapted_at = datetime.now(timezone.utc)
    obj.update_user = current_user[PATH_EMAIL_TOKEN]
    db.commit()
    db.refresh(obj)
    return obj


# 🟥 Delete (soft delete)
@router.delete("/{plan}",
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def delete_plan(plan: str,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """
    Deleta a plan
    """
    obj = db.query(Plan).filter(Plan.plan == plan).first()
    if not obj:
        raise HTTPException(404, "Plan not found")

    obj.status = 0
    obj.udapted_at = datetime.now(timezone.utc)
    obj.update_user = current_user[PATH_EMAIL_TOKEN]
    db.commit()
    return {"detail": "Plan deleted"}


# 🔄 Recovery endpoint
@router.post("/plan-recovery/{plan}",
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def recover_plan(plan: str,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """ Recover a plan"""

    obj = db.query(Plan).filter(Plan.plan == plan).first()
    if not obj:
        raise HTTPException(404, "Plan not found")

    obj.status = 1
    obj.udapted_at = datetime.now(timezone.utc)
    obj.update_user = current_user[PATH_EMAIL_TOKEN]
    db.commit()
    return {"detail": "Plan recovered"}


@router.get("/list/public", response_model=List[PlanOut])
def get_plans_active(db: Session = Depends(get_db)):
    """
    List of public plans
    """
    return db.query(Plan).filter(Plan.status==1).order_by(Plan.is_budget_plan).order_by(Plan.monthly_price).all()

