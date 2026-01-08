from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Text, JSON, Boolean, Numeric
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from db.database import Base
from db.base_class import AuditMixin
from datetime import datetime, timezone
from core.constants import DEFAULT_PLAN


# ---------------------------------------------------------
# Tabla: Clientes (multi-tenant)
# ---------------------------------------------------------
class Client(Base, AuditMixin):
    __tablename__ = "clients"

    id = Column(Integer, primary_key=True, index=True)
    id_hash = Column(String(255), unique=True, nullable=False)
    name = Column(String(255), unique=True, nullable=False)
    plan = Column(String(50), default=DEFAULT_PLAN)
    api_key = Column(String(128), unique=True)
    is_default = Column(Integer, default=0)

    users = relationship("User", back_populates="client")


# ---------------------------------------------------------
# Tabla: Usuarios
# ---------------------------------------------------------
class User(Base, AuditMixin):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    id_hash = Column(String(255), unique=True, nullable=False)
    email = Column(String(150), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=True)
    name = Column(String(128))
    plan = Column(String(50), default=DEFAULT_PLAN)
    api_key = Column(String(128), unique=True)
    role_id = Column(Integer, ForeignKey("roles.id"))
    client_id = Column(Integer, ForeignKey("clients.id"))

    client = relationship("Client", back_populates="users")
    role = relationship("Role", back_populates="users")


# ---------------------------------------------------------
# Tabla: Historial de cambio de cliente para un usuario
# ---------------------------------------------------------
class UserClient(Base, AuditMixin):
    __tablename__ = "user_client"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    client_id = Column(Integer, ForeignKey("clients.id"), nullable=False)


# ---------------------------------------------------------
# Tabla: Roles de usuarios
# ---------------------------------------------------------
class Role(Base, AuditMixin):
    __tablename__ = "roles"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(32), nullable=False)
    description = Column(String(255), nullable=True)
    is_default = Column(Integer, default=0)

    users = relationship("User", back_populates="role")
    role_menus = relationship("RoleMenu", back_populates="role")


# ---------------------------------------------------------
# Tabla: Menú de opciones
# ---------------------------------------------------------
class Menu(Base, AuditMixin):
    __tablename__ = "menu"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(64), nullable=False)
    icon = Column(String(64), nullable=True)
    route = Column(String(128), nullable=True)
    order_number = Column(Integer, nullable=True)
    visible = Column(Boolean, nullable=False, default=True)
    # Nueva columna recursiva
    parent_id = Column(Integer, ForeignKey("menu.id"), nullable=True)

    # Relación hacia el padre
    parent = relationship(
        "Menu",
        remote_side=[id],
        backref="children",
        lazy="joined"
    )

    # Relación con RoleMenu
    role_menus = relationship("RoleMenu", back_populates="menu")


# ---------------------------------------------------------
# Tabla: relación de opciones de menú por rol
# ---------------------------------------------------------
class RoleMenu(Base, AuditMixin):
    __tablename__ = "role_menu"

    id = Column(Integer, primary_key=True, index=True)
    role_id = Column(Integer, ForeignKey("roles.id"), nullable=False)
    menu_id = Column(Integer, ForeignKey("menu.id"), nullable=False)

    role = relationship("Role", back_populates="role_menus")
    menu = relationship("Menu", back_populates="role_menus")


# ---------------------------------------------------------
# Tabla: para configurar rules por defecto
# ---------------------------------------------------------
class Rule(Base, AuditMixin):
    __tablename__ = "rules"

    id = Column(Integer, primary_key=True, index=True)

    # Tipo de validación
    # sql | code
    validation_type = Column(String(20), nullable=False, index=True)

    # Lenguaje específico (opcional según tipo)
    # sql: mysql, postgres, tsql, oracle
    # code: python, java, php, csharp
    language = Column(String(32), nullable=True, index=True)

    # Identificador estable
    rule_code = Column(String(50), unique=True, nullable=False, index=True)

    # rule type
    # Se usa en validación de SQL: internal o pattern.
    rule_type = Column(String(20), nullable=True)

    # Metadatos
    name = Column(String(128), nullable=False)
    description = Column(String(255), nullable=False)

    # Cómo se evalúa la regla
    pattern = Column(Text, nullable=True)        # regex / AST hint
    method = Column(String(128), nullable=True)  # método del analyzer

    severity = Column(String(20), nullable=False)
    recommendation = Column(String(255), nullable=True)


# ---------------------------------------------------------
# Tabla: regla por cliente
# ---------------------------------------------------------
class ClientRule(Base, AuditMixin):
    __tablename__ = "client_rule"

    id = Column(Integer, primary_key=True, index=True)
    client_id = Column(Integer, ForeignKey("clients.id"), nullable=False)
    rule_id = Column(Integer, ForeignKey("rules.id"), nullable=False)


# ---------------------------------------------------------
# Tabla: regla por usuario
# ---------------------------------------------------------
class UserRule(Base, AuditMixin):
    __tablename__ = "user_rule"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    rule_id = Column(Integer, ForeignKey("rules.id"), nullable=False)


# ---------------------------------------------------------
# Tabla: PasswordResetToken
# ---------------------------------------------------------
class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    token = Column(String(255), unique=True, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    used = Column(Boolean, default=False)


# ---------------------------------------------------------
# Tabla: Plan
# ---------------------------------------------------------
class Plan(Base, AuditMixin):
    __tablename__ = "plans"

    plan = Column(String(32), primary_key=True, unique=True, nullable=False)
    description = Column(String(150), nullable=True)
    features = Column(JSON, nullable=True)
    is_default = Column(Integer, default=0)
    monthly_price = Column(Numeric(10, 2), default=0)
    sql_daily_limit = Column(Integer, default=50)  
    code_daily_limit = Column(Integer, default=20) 
    is_budget_plan = Column(Boolean, default=False)
    free_days = Column(Integer, default=0)


# ---------------------------------------------------------
# Tabla: PaymentOrder
# ---------------------------------------------------------
class PaymentOrder(Base):
    __tablename__ = "payment_orders"

    id = Column(Integer, primary_key=True, index=True)
    plan = Column(String(32), nullable=False)
    price = Column(Numeric(10, 2), nullable=False)
    payer_email = Column(String(150), nullable=True)
    
    paypal_order_id = Column(String(128), nullable=True)
    status = Column(String(20), default="PENDING")  # PENDING / PAID / CANCELLED

    created_at = Column(DateTime, default=datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=datetime.now(timezone.utc), onupdate=datetime.now(timezone.utc))


# ---------------------------------------------------------
# Tabla: PaymentLog
# ---------------------------------------------------------
class PaymentLog(Base):
    __tablename__ = "payment_logs"

    id = Column(Integer, primary_key=True)
    event_type = Column(String(100))
    payload = Column(Text)
    created_at = Column(DateTime, default=datetime.now(timezone.utc))


# ---------------------------------------------------------
# Tabla: Contact Sales
# ---------------------------------------------------------
class ContactSales(Base):
    __tablename__ = "contact_sales"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False)
    email = Column(String(150), nullable=False)
    company = Column(String(150), nullable=True)
    plan = Column(String(50), nullable=True)
    message = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.now(timezone.utc))


# ---------------------------------------------------------
# Tabla: User-pla history
# ---------------------------------------------------------
class UserPlanHistory(Base):
    __tablename__ = "user_plan_history"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, nullable=False)
    plan = Column(String(32), nullable=False)
    created_at = Column(DateTime, default=datetime.now(timezone.utc))


