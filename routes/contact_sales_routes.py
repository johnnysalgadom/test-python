from core.constants import API_PERMISSION_CONTACT_SALES
from core.dependencies import get_db, get_current_user
from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from models.models import ContactSales
from schemas.contact_sales_schemas import ContactSalesCreate, ContactSalesResponse
from sqlalchemy.orm import Session
from security.dependencies import require_permission
from services.email_service import send_contact_sales_email
from typing import List


router = APIRouter(prefix="/contact-sales", tags=["Contact Sales"])

@router.post("/", response_model=ContactSalesResponse)
def contact_sales(data: ContactSalesCreate, db: Session = Depends(get_db)):
    """
    Contact sales register
    """
    # Save into database
    record = ContactSales(
        name=data.name,
        email=data.email,
        company=data.company,
        plan=data.plan,
        message=data.message,
        created_at = datetime.now(timezone.utc)
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    # Send email notification
    try:
        send_contact_sales_email(
            name=data.name,
            email=data.email,
            company=data.company,
            plan=data.plan,
            message=data.message
        )
    except Exception as e:
        print("Email error:", e)

    return record


@router.get("/", response_model=List[ContactSalesResponse],
    dependencies=[Depends(require_permission(API_PERMISSION_CONTACT_SALES))])
def get_all_sales_inquiries(db: Session = Depends(get_db)
                            , current_user = Depends(get_current_user)):
    return db.query(ContactSales).order_by(ContactSales.created_at.desc()).all()
