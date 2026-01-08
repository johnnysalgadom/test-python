from core.constants import PATH_EMAIL_TOKEN, API_PERMISSION_SETTINGS
from core.dependencies import get_db, get_current_user
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from models.models import Menu
from schemas.menu_schemas import MenuCreate, MenuUpdate, MenuOut
from security.dependencies import require_permission
from sqlalchemy.orm import Session


router = APIRouter(prefix="/menus", tags=["Menus"])

@router.get("/", response_model=list[MenuOut],
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def get_menus(db: Session = Depends(get_db),
              current_user: dict = Depends(get_current_user)):
    """
    List of menu options
    """
    return db.query(Menu).order_by(Menu.order_number).all()


@router.get("/{menu_id}", response_model=MenuOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def get_menu(menu_id: int,
             db: Session = Depends(get_db),
             current_user: dict = Depends(get_current_user)):
    """
    Get a menu option
    """
    menu = db.query(Menu).filter(Menu.id == menu_id).first()
    if not menu:
        raise HTTPException(status_code=404, detail="Menu not found")
    return menu


@router.post("/", response_model=MenuOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def create_menu(menu_data: MenuCreate,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """
    Create a menu option
    """
    new_menu = Menu(
        title = menu_data.title,
        icon = menu_data.icon,
        route = menu_data.route,
        order_number = menu_data.order_number,
        parent_id = menu_data.parent_id if (menu_data.parent_id != 0) else None,
        visible = menu_data.visible if menu_data.visible else False,
        created_at = datetime.now(timezone.utc),
        creation_user = current_user[PATH_EMAIL_TOKEN],
        status=1,
    )
    db.add(new_menu)
    db.commit()
    db.refresh(new_menu)
    return new_menu


@router.put("/{menu_id}", response_model=MenuOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def update_menu(menu_id: int,
                menu_data: MenuUpdate,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """
    Update a menu option
    """
    menu = db.query(Menu).filter(Menu.id == menu_id).first()
    if not menu:
        raise HTTPException(status_code=404, detail="Menu not found")

    for field, value in menu_data.dict(exclude_unset=True).items():
        setattr(menu, field, value)
    menu.parent_id = menu_data.parent_id if (menu_data.parent_id != 0) else None
    menu.visible = bool(menu_data.visible) if menu_data.visible else False
    menu.updated_at = datetime.now(timezone.utc)
    menu.update_user = current_user[PATH_EMAIL_TOKEN]

    db.commit()
    db.refresh(menu)
    return menu


@router.delete("/{menu_id}",
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def delete_menu(menu_id: int,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """
    Delete a menu option
    """
    menu = db.query(Menu).filter(Menu.id == menu_id).first()
    if not menu:
        raise HTTPException(status_code=404, detail="Menu not found")

    menu.status = 0
    menu.updated_at = datetime.now(timezone.utc)
    menu.update_user = current_user[PATH_EMAIL_TOKEN]

    db.commit()
    return {"message": "Menu deleted successfully"}

@router.post("/menu-recovery/{menu_id}",
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def recovery_menu(menu_id: int,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """
    Recovery menu option
    """
    menu = db.query(Menu).filter(Menu.id == menu_id).first()
    if not menu:
        raise HTTPException(status_code=404, detail="Menu not found")

    menu.status = 1
    menu.updated_at = datetime.now(timezone.utc)
    menu.update_user = current_user[PATH_EMAIL_TOKEN]

    db.commit()
    return {"message": "Menu option recovered successfully"}
