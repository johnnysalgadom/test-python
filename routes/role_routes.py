from core.constants import PATH_EMAIL_TOKEN, API_PERMISSION_SETTINGS
from core.dependencies import get_db, get_current_user
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from models.models import Role
from schemas.role_schemas import RoleCreate, RoleUpdate, RoleOut
from security.dependencies import require_permission
from sqlalchemy.orm import Session


router = APIRouter(prefix="/roles", tags=["Roles"])

@router.get("/", response_model=list[RoleOut],
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def get_roles(db: Session = Depends(get_db),
              current_user: dict = Depends(get_current_user)):
    """
    List of roles
    """
    return db.query(Role).order_by(Role.name).all()


@router.get("/{role_id}", response_model=RoleOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def get_role(role_id: int,
            db: Session = Depends(get_db),
            current_user: dict = Depends(get_current_user)):
    """
    Get a role
    """
    role = db.query(Role).filter(Role.id == role_id).first()
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")
    return role


@router.post("/", response_model=RoleOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def create_role(role_data: RoleCreate,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """
    Create a role
    """
    # Si se cambia a default → limpiar otros
    if role_data.is_default == 1:
        db.query(Role).update({Role.is_default: 0})

    new_role = Role(
        name = role_data.name,
        description = role_data.description,
        is_default = role_data.is_default,
        created_at = datetime.now(timezone.utc),
        creation_user = current_user[PATH_EMAIL_TOKEN],
        status = 1,
    )
    db.add(new_role)
    db.commit()
    db.refresh(new_role)
    return new_role


@router.put("/{role_id}", response_model=RoleOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def update_role(role_id: int,
                role_data: RoleUpdate,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """
    Update a role
    """
    role = db.query(Role).filter(Role.id == role_id).first()
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")

    # Si se cambia a default → limpiar otros
    if role_data.is_default == 1:
        db.query(Role).update({Role.is_default: 0})

    for field, value in role_data.dict(exclude_unset=True).items():
        setattr(role, field, value)
    role.updated_at=datetime.now(timezone.utc)
    role.update_user=current_user[PATH_EMAIL_TOKEN]

    db.commit()
    db.refresh(role)
    return role


@router.delete("/{role_id}",
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def delete_role(role_id: int,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """
    Delete a role
    """
    role = db.query(Role).filter(Role.id == role_id).first()
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")

    role.status = 0
    role.updated_at=datetime.now(timezone.utc)
    role.update_user=current_user[PATH_EMAIL_TOKEN]

    db.commit()
    return {"message": "Role deleted successfully"}


@router.post("/role-recovery/{role_id}",
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def recovery_role(role_id: int,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """
    Recovery a role
    """
    role = db.query(Role).filter(Role.id == role_id).first()
    if not role:
        raise HTTPException(status_code=404, detail="Role not found")

    role.status = 1
    role.updated_at = datetime.now(timezone.utc)
    role.update_user = current_user[PATH_EMAIL_TOKEN]

    db.commit()
    return {"message": "Role recovered successfully"}