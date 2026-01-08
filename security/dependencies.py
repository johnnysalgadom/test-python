# security/dependencies.py
from core.constants import PATH_EMAIL_TOKEN
from core.dependencies import get_db, get_current_user
from fastapi import Depends, HTTPException, status
from sqlalchemy.orm import Session
from models.models import User
from security.permissions import user_has_permission


def require_permission(permission_code: str):
    def checker(
        db: Session = Depends(get_db),
        current_user: dict = Depends(get_current_user),
    ):
        """
        Check endpoint permissions
        """
        user = db.query(User).filter(User.email == current_user[PATH_EMAIL_TOKEN]).first()
        if not user_has_permission(db, user.id, permission_code):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to perform this action",
            )
        return True

    return checker
