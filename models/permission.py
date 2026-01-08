# models/permission.py
from sqlalchemy import Column, Integer, String, ForeignKey
from db.database import Base
from db.base_class import AuditMixin


class Permission(Base, AuditMixin):
    __tablename__ = "permissions"

    id = Column(Integer, primary_key=True)
    code = Column(String(100), unique=True, nullable=False)
    description = Column(String(255))


class RolePermission(Base, AuditMixin):
    __tablename__ = "role_permissions"

    id = Column(Integer, primary_key=True)
    role_id = Column(Integer, ForeignKey("roles.id"), nullable=False)
    permission_id = Column(Integer, ForeignKey("permissions.id"), nullable=False)
