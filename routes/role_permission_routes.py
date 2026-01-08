from core.constants import PATH_EMAIL_TOKEN, API_PERMISSION_SETTINGS
from core.dependencies import get_db, get_current_user
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from models.models import Role
from models.permission import Permission, RolePermission
from schemas.permission_schemas import RolePermissionCreate, RolePermissionOut
from security.dependencies import require_permission
from sqlalchemy.orm import Session

router = APIRouter(prefix="/role-permissions", tags=["RolePermission"])

@router.get("/", response_model=list[RolePermissionOut],
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def get_role_permissions(db: Session = Depends(get_db),
                   current_user: dict = Depends(get_current_user)):
    """
        List of role permission relationship
    """
    return db.query(RolePermission).filter(RolePermission.status == 1).all()


@router.get("/{role_id}", response_model=list[RolePermissionOut],
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def get_permissions_by_role(role_id: int,
                      db: Session = Depends(get_db),
                      current_user: dict = Depends(get_current_user)):
    """
        Permissions by role
    """
    return (
        db.query(RolePermission)
        .filter(RolePermission.role_id == role_id, RolePermission.status == 1)
        .all()
    )


@router.post("/", response_model=RolePermissionOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def assign_permission_to_role(data: RolePermissionCreate,
                        db: Session = Depends(get_db),
                        current_user: dict = Depends(get_current_user)):
    """
    Assign permission to role
    """
    # Validar existencia de role y menu
    role = db.query(Role).filter(Role.id == data.role_id).first()
    permission = db.query(Permission).filter(Permission.id == data.permission_id).first()
    if not role or not permission:
        raise HTTPException(status_code=404, detail="Role or Permission not found")

    role_permission = db.query(RolePermission).filter(RolePermission.role_id == data.role_id, RolePermission.permission_id == data.permission_id).first()
    if (role_permission):
        role_permission.status = 1
        role_permission.updated_at = datetime.now(timezone.utc)
        role_permission.update_user = current_user[PATH_EMAIL_TOKEN]
    else:
        role_permission = RolePermission(
            role_id = data.role_id,
            permission_id = data.permission_id,
            created_at = datetime.now(timezone.utc),
            creation_user = current_user[PATH_EMAIL_TOKEN],
            status = 1,
        )
        db.add(role_permission)
    db.commit()
    db.refresh(role_permission)
    return role_permission


@router.delete("/by-role/{role_id}/permission/{permission_id}",
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def remove_permission_from_role(role_id: int,
                          permission_id: int,
                          db: Session = Depends(get_db),
                          current_user: dict = Depends(get_current_user)):
    """
    Unassign permission from role
    """
    record = db.query(RolePermission).filter(RolePermission.role_id == role_id, RolePermission.permission_id == permission_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Relation not found")

    record.status = 0
    record.updated_at = datetime.now(timezone.utc)
    record.update_user = current_user[PATH_EMAIL_TOKEN]

    db.commit()
    return {"message": "Permission unassigned from role successfully"}
