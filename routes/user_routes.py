from core.constants import PATH_EMAIL_TOKEN, API_PERMISSION_SETTINGS, API_PERMISSION_USER_OWNER
from core.dependencies import get_db, get_current_user
from core.security import get_password_hash
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from models.models import User, RoleMenu, Menu, Client, Role, Plan
from schemas.user_schemas import UserCreate, UserUpdate, UserOut, UserProfile, UserProfileUpdate
from security.dependencies import require_permission
from sqlalchemy import or_
from sqlalchemy.orm import Session, joinedload
from typing import List, Dict
import uuid


router = APIRouter(prefix="/users", tags=["Users"])

@router.get("/", response_model=list[UserOut],
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def get_users(db: Session = Depends(get_db),
              current_user: dict = Depends(get_current_user)):
    """
    Return list of users, with information from client and role.
    """
    users = (
        db.query(User)
        .options(
            joinedload(User.client),  # Carga relación con Client
            joinedload(User.role)     # Carga relación con Role
        )
        .order_by(User.email)
        .all()
    )
    return users

@router.get("/user-list/search")
def search_users(q: str = "", db: Session = Depends(get_db)):
    """
    User list search
    """
    return (
        db.query(User)
        .filter(
            or_(
                User.name.ilike(f"%{q}%"),
                User.email.ilike(f"%{q}%")
            )
        )
        .limit(10)
        .all()
    )



@router.get("/{user_id}", response_model=UserOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def get_user(user_id: int,
             db: Session = Depends(get_db),
             current_user: dict = Depends(get_current_user)):
    """ Return a user data """
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return user


@router.post("/", response_model=UserOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def create_user(data: UserCreate,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """ Create a user """
    if db.query(User).filter(User.email == data.email).first():
        raise HTTPException(status_code=400, detail="Email already exists")

    new_user = User(
        id_hash=str(uuid.uuid4()),
        email=data.email,
        name=data.name,
        password_hash=get_password_hash(data.password),
        plan=data.plan,
        role_id=data.role_id,
        client_id=data.client_id,
        created_at=datetime.now(timezone.utc),
        creation_user=current_user[PATH_EMAIL_TOKEN],
        status=1,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user

@router.put("/{user_id}", response_model=UserOut,
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def update_user(user_id: int,
                data: UserUpdate,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """ Update a user """
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    updates = data.dict(exclude_unset=True)

    for field, value in updates.items():
        setattr(user, field, value)
    user.updated_at=datetime.now(timezone.utc)
    user.update_user=current_user[PATH_EMAIL_TOKEN],

    db.commit()
    db.refresh(user)
    return user

@router.delete("/{user_id}",
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def delete_user(user_id: int,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """ Delete a user """
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    user.status = 0
    user.updated_at = datetime.now(timezone.utc)
    user.update_user = current_user[PATH_EMAIL_TOKEN]

    db.commit()
    return {"message": "User deleted successfully"}


@router.post("/user-recovery/{user_id}",
    dependencies=[Depends(require_permission(API_PERMISSION_SETTINGS))])
def recovery_user(user_id: int,
                db: Session = Depends(get_db),
                current_user: dict = Depends(get_current_user)):
    """ Recovery a user """
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    user.status = 1
    user.updated_at = datetime.now(timezone.utc)
    user.update_user = current_user[PATH_EMAIL_TOKEN]

    db.commit()
    return {"message": "User recovered successfully"}


def build_menu_tree(menus: List[Menu]) -> List[Dict]:
    """ Build recursive parent/child structure."""
    menu_map = {m.id: {"id": m.id, "title": m.title, "icon": m.icon, "parent_id": m.parent_id, "route": m.route, "children": []}
                for m in menus}

    tree = []

    for m in menus:
        node = menu_map[m.id]
        if m.parent_id and m.parent_id in menu_map:
            menu_map[m.parent_id]["children"].append(node)
        else:
            tree.append(node)

    return tree


@router.post("/my-menu",
    dependencies=[Depends(require_permission(API_PERMISSION_USER_OWNER))])
def get_my_menus(current_user: dict = Depends(get_current_user)
                 , db: Session = Depends(get_db)):
    """
    Get the menu for a user based on their role.
    """
    user = db.query(User).filter(User.email == current_user[PATH_EMAIL_TOKEN]).first()
    if not user:
        raise HTTPException(404, "User not found")

    if not user.role_id:
        return []

    # Obtener menús asignados al rol
    role_menus = (
        db.query(RoleMenu)
        .join(Menu, RoleMenu.menu_id == Menu.id)
        .options(joinedload(RoleMenu.menu))
        .filter(RoleMenu.role_id == user.role_id, RoleMenu.status == 1, Menu.visible == 1, Menu.status == 1)
        .order_by(Menu.order_number.asc())
        .all()
    )

    menus = [rm.menu for rm in role_menus if rm.menu and rm.menu.status == 1]

    # Agregar automáticamente los padres si el menú es hijo
    parent_ids = {m.parent_id for m in menus if m.parent_id}
    if parent_ids:
        parents = (
            db.query(Menu)
            .filter(Menu.id.in_(parent_ids), Menu.status == 1)
            .order_by(Menu.order_number)
            .all()
        )
        menus.extend(parents)

    # Quitar duplicados
    unique_menus = list({m.id: m for m in menus}.values())

    # Construir estructura árbol
    menu_tree = build_menu_tree(unique_menus)

    return {
        "user": user.email,
        "menus": menu_tree
    }


# -----------------------------------------------------
#  GET PROFILE
# -----------------------------------------------------
@router.get("/user-profile/profile", response_model=UserProfile,
    dependencies=[Depends(require_permission(API_PERMISSION_USER_OWNER))])
def get_profile(
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Get profile
    """
    user = db.query(User).filter(User.email == current_user[PATH_EMAIL_TOKEN]).first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    role = db.query(Role).filter(Role.id == user.role_id).first()
    client = db.query(Client).filter(Client.id == user.client_id).first()

    return {
        "name": user.name,
        "email": user.email,
        "role": role.name if role else None,
        "client": client.name if client else None,
        "plan": user.plan,
    }


# -----------------------------------------------------
#  UPDATE PROFILE (only name)
# -----------------------------------------------------
@router.put("/user-profile/profile", response_model=UserProfile,
    dependencies=[Depends(require_permission(API_PERMISSION_USER_OWNER))])
def update_profile(
    payload: UserProfileUpdate,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Update profile
    """
    user = db.query(User).filter(User.email == current_user[PATH_EMAIL_TOKEN]).first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    user.name = payload.name
    user.update_user = current_user[PATH_EMAIL_TOKEN]
    user.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)

    role = db.query(Role).filter(Role.id == user.role_id).first()
    client = db.query(Client).filter(Client.id == user.client_id).first()

    return {
        "name": user.name,
        "email": user.email,
        "role": role.name if role else None,
        "client": client.name if client else None,
    }


@router.get("/status/free-plan",
    dependencies=[Depends(require_permission(API_PERMISSION_USER_OWNER))])
def validate_free_plan_status(
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """
    Check if the user is still within the FREE days.
    Based on the user's creation date and the plan's free days.
    """

    # Obtener usuario
    user = db.query(User).filter(User.email == current_user[PATH_EMAIL_TOKEN]).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    # Obtener plan
    plan = db.query(Plan).filter(Plan.plan == user.plan).first()
    if not plan:
        raise HTTPException(status_code=400, detail="Plan not found")

    free_days = plan.free_days or 0

    # ============================================================
    # ✔ 1) SI free_days == 0 → Libre sin validación
    # ============================================================
    if free_days == 0:
        return {
            "is_free_valid": True,
            "free_days": 0,
            "days_used": None,
            "days_remaining": None,
            "free_expired": False,
            "message": "Plan sin límite de días free."
        }

    # ============================================================
    # ✔ 2) SI free_days > 0 → Validar por fecha creada
    # ============================================================
    today = datetime.now()
    days_used = (today - user.created_at).days

    is_valid = days_used < free_days
    days_remaining = max(free_days - days_used, 0)

    return {
        "is_free_valid": is_valid,
        "free_days": free_days,
        "days_used": days_used,
        "days_remaining": days_remaining,
        "free_expired": not is_valid
    }
