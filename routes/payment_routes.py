from core.constants import PATH_EMAIL_TOKEN, PLAN_PLUS, PLAN_BASIC
from core.dependencies import get_db, get_current_user
from core.config import get_settings
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from models import models
from models.models import User
from payments.paypal_client import PayPalClient
from pydantic import BaseModel
from sqlalchemy.orm import Session

settings = get_settings()

router = APIRouter(prefix="/payments", tags=["Payments"])

# ====== Schemas ======
class CreateOrderRequest(BaseModel):
  plan: str  # expected "plus"

class CaptureOrderRequest(BaseModel):
  orderID: str


# ====== Helpers ======
def get_user(db: Session, email: str):
  return db.query(models.User).filter(models.User.email == email).first()

def get_plan(db: Session, plan: str):
  return db.query(models.Plan).filter(models.Plan.plan == plan).first()


# ============================================================
# POST /payments/create-order
# ============================================================
@router.post("/create-order")
async def create_order(
    payload: CreateOrderRequest,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Create PayPal Order for a specific plan .
    """
    if payload.plan.lower() != PLAN_PLUS:
        raise HTTPException(status_code=400, detail="Unsupported plan")

    user = get_user(db, current_user[PATH_EMAIL_TOKEN])
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    plan_plus = get_plan(db, PLAN_PLUS)
    if not plan_plus:
        raise HTTPException(status_code=404, detail="Plan not found")

    paypal = PayPalClient()

    try:
        order = await paypal.create_order(
            amount=plan_plus.monthly_price,
            currency=settings.PAYPAL_CURRENCY,
            description=f"Metis QA Engine PLUS plan for {user.email}",
        )
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Error creating PayPal order: {str(e)}")

    order_id = order.get("id")
    if not order_id:
        raise HTTPException(status_code=500, detail="PayPal order creation failed")

    # Opcional: guardar en BD log de intento de pago
    # Puedes tener una tabla payments_log si deseas

    return {"orderID": order_id}


# ============================================================
# POST /payments/capture-order
# ============================================================
@router.post("/capture-order")
async def capture_order(
    payload: CaptureOrderRequest,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Capture PayPal order and upgrade user to PLUS if successful.
    """
    user = get_user(db, current_user[PATH_EMAIL_TOKEN])
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    paypal = PayPalClient()

    try:
        capture = await paypal.capture_order(payload.orderID)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Error capturing PayPal order: {str(e)}")

    status = capture.get("status")

    # La estructura típica es: { "id": "...", "status": "COMPLETED", "purchase_units": [...] }
    if status != "COMPLETED":
        # Revisa si fue completado a nivel de capture dentro de purchase_units
        completed = False
        for pu in capture.get("purchase_units", []):
            for cap in pu.get("payments", {}).get("captures", []):
                if cap.get("status") == "COMPLETED":
                    completed = True
                    break
            if completed:
                break

        if not completed:
            raise HTTPException(
                status_code=400,
                detail=f"Order not completed. Status: {status}",
            )

    # === Aquí sí: marcar usuario como PLUS ===
    user.plan = PLAN_PLUS
    user.updated_at = datetime.now(timezone.utc)
    user.update_user = user.email
    db.commit()
    db.refresh(user)

    # === Guarda histórico de cambios de planes
    user_plan_history = models.UserPlanHistory()
    user_plan_history.user_id = user.id
    user_plan_history.plan = user.plan
    user_plan_history.created_at = datetime.now(timezone.utc)
    db.add(user_plan_history)
    db.commit()

    return {
        "status": "COMPLETED",
        "message": "Plan upgraded to PLUS successfully.",
        "user_plan": user.plan,
        "paypal_order": capture.get("id"),
    }


@router.post("/downgrade")
def downgrade_to_basic(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Downgrade a user from PLUS to BASIC.
    """

    email = current_user.get(PATH_EMAIL_TOKEN)
    user = db.query(User).filter(User.email == email).first()

    if not user:
        raise HTTPException(404, "User not found")

    # If already BASIC
    if user.plan == PLAN_BASIC:
        return {"status": "already_basic"}

    # Perform downgrade
    user.plan = PLAN_BASIC

    try:
        user.updated_at = datetime.now(timezone.utc)
        db.commit()
    except Exception as e:
        db.rollback()
        raise HTTPException(500, f"Error saving downgrade: {str(e)}")

    # === Guarda histórico de cambios de planes
    user_plan_history = models.UserPlanHistory()
    user_plan_history.user_id = user.id
    user_plan_history.plan = user.plan
    user_plan_history.created_at = datetime.now(timezone.utc)
    db.add(user_plan_history)
    db.commit()
    
    return {
        "status": "success",
        "message": f"User downgraded to {PLAN_BASIC} plan successfully.",
        "new_plan": f"{PLAN_BASIC}"
    }

