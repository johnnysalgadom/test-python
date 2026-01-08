from sqlalchemy.orm import Session
from models.models import User
from models.permission import RolePermission, Permission

def user_has_permission(
    db: Session,
    user_id: int,
    permission_code: str
) -> bool:

    return (
        db.query(Permission)
        .join(RolePermission, Permission.id == RolePermission.permission_id)
        .join(User, RolePermission.role_id == User.role_id)
        .filter(
            User.id == user_id,
            Permission.code == permission_code,
            RolePermission.status == 1,
            Permission.status == 1,
        )
        .first()
        is not None
    )
