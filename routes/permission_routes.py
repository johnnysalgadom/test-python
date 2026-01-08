from core.constants import PATH_EMAIL_TOKEN, API_PERMISSION_SETTINGS
from core.dependencies import get_db, get_current_user
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from models.permission import Permission
from schemas.permission_schemas import (
    PermissionCreate,
    PermissionUpdate,
    PermissionOut
)
from sqlalchemy.orm import Session
from security.dependencies import require_permission


router = APIRouter(prefix="/permissions", tags=["Permissions"])

@router.get("/", response_model=list[PermissionOut],
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def get_permissions(db: Session = Depends(get_db),
              current_user: dict = Depends(get_current_user)):
    """
    List of API permissions
    """
    return db.query(Permission).order_by(Permission.description).all()


@router.get("/{permission_id}", response_model=PermissionOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def get_permission(permission_id: int,
             db: Session = Depends(get_db),
             current_user: dict = Depends(get_current_user)):
    """
    Get a permission
    """
    permission = db.query(Permission).filter(Permission.id == permission_id).first()
    if not permission:
        raise HTTPException(status_code=404, detail="Permission not found")
    return permission


@router.post("/", response_model=PermissionOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def create_permission(permission_data: PermissionCreate,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """
    Create a API permission
    """
    new_permission = Permission(
        code = permission_data.code,
        description = permission_data.description,
        created_at = datetime.now(timezone.utc),
        creation_user = current_user[PATH_EMAIL_TOKEN],
        status=1
    )
    db.add(new_permission)
    db.commit()
    db.refresh(new_permission)
    return new_permission


@router.put("/{permission_id}", response_model=PermissionOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def update_permission(permission_id: int,
                permission_data: PermissionUpdate,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """
    Update a API permission
    """
    permission = db.query(Permission).filter(Permission.id == permission_id).first()
    if not permission:
        raise HTTPException(status_code=404, detail="Permission not found")

    permission.description = permission_data.description
    permission.updated_at = datetime.now(timezone.utc)
    permission.update_user = current_user[PATH_EMAIL_TOKEN]

    db.commit()
    db.refresh(permission)
    return permission


@router.delete("/{permission_id}",
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def delete_permission(permission_id: int,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """
    Delete a API permission
    """
    permission = db.query(Permission).filter(Permission.id == permission_id).first()
    if not permission:
        raise HTTPException(status_code=404, detail="Permission not found")

    permission.status = 0
    permission.updated_at = datetime.now(timezone.utc)
    permission.update_user = current_user[PATH_EMAIL_TOKEN]

    db.commit()
    return {"message": "Permission deleted successfully"}


@router.post("/permission-recovery/{permission_id}",
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def recovery_permission(permission_id: int,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """
    Recovery API permission
    """
    permission = db.query(Permission).filter(Permission.id == permission_id).first()
    if not permission:
        raise HTTPException(status_code=404, detail="Permission not found")

    permission.status = 1
    permission.updated_at = datetime.now(timezone.utc)
    permission.update_user = current_user[PATH_EMAIL_TOKEN]

    db.commit()
    return {"message": "Permission recovered successfully"}
