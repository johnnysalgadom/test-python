from core.constants import PATH_EMAIL_TOKEN, API_PERMISSION_SETTINGS
from core.dependencies import get_db, get_current_user
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from models.models import RoleMenu, Role, Menu
from schemas.role_menu_schemas import RoleMenuCreate, RoleMenuOut
from security.dependencies import require_permission
from sqlalchemy.orm import Session

router = APIRouter(prefix="/role-menus", tags=["RoleMenu"])

@router.get("/", response_model=list[RoleMenuOut],
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def get_role_menus(db: Session = Depends(get_db),
                   current_user: dict = Depends(get_current_user)):
    """ List of role-menu"""
    return db.query(RoleMenu).filter(RoleMenu.status == 1).all()


@router.get("/{role_id}", response_model=list[RoleMenuOut],
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def get_menus_by_role(role_id: int,
                      db: Session = Depends(get_db),
                      current_user: dict = Depends(get_current_user)):
    """ Get menu by role"""
    return (
        db.query(RoleMenu)
        .filter(RoleMenu.role_id == role_id, RoleMenu.status == 1)
        .all()
    )


@router.post("/", response_model=RoleMenuOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def assign_menu_to_role(data: RoleMenuCreate,
                        db: Session = Depends(get_db),
                        current_user: dict = Depends(get_current_user)):
    """
    Assign menu to role
    """
    # Validar existencia de role y menu
    role = db.query(Role).filter(Role.id == data.role_id).first()
    menu = db.query(Menu).filter(Menu.id == data.menu_id).first()
    if not role or not menu:
        raise HTTPException(status_code=404, detail="Role or Menu not found")

    role_menu = db.query(RoleMenu).filter(RoleMenu.role_id == data.role_id, RoleMenu.menu_id == data.menu_id).first()
    if (role_menu):
        role_menu.status = 1
        role_menu.updated_at = datetime.now(timezone.utc)
        role_menu.update_user = current_user[PATH_EMAIL_TOKEN]
    else:
        role_menu = RoleMenu(
            role_id = data.role_id,
            menu_id = data.menu_id,
            created_at = datetime.now(timezone.utc),
            creation_user = current_user[PATH_EMAIL_TOKEN],
            status = 1,
        )
        db.add(role_menu)
    db.commit()
    db.refresh(role_menu)
    return role_menu


@router.delete("/by-role/{role_id}/menu/{menu_id}",
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def remove_menu_from_role(role_id: int,
                          menu_id: int,
                          db: Session = Depends(get_db),
                          current_user: dict = Depends(get_current_user)):
    """
    Unassign menu from role
    """
    record = db.query(RoleMenu).filter(RoleMenu.role_id == role_id, RoleMenu.menu_id == menu_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Relation not found")

    record.status = 0
    record.updated_at = datetime.now(timezone.utc)
    record.update_user = current_user[PATH_EMAIL_TOKEN]

    db.commit()
    return {"message": "Menu unassigned from role successfully"}
