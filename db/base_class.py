from sqlalchemy import Column, DateTime, String, Integer
from datetime import datetime, timezone

class AuditMixin:
    """Campos de auditoría comunes para todas las tablas."""
    created_at = Column(DateTime, default=datetime.now(timezone.utc), nullable=False)
    creation_user = Column(String(128), nullable=True)
    updated_at = Column(DateTime, nullable=True, onupdate=datetime.now)
    update_user = Column(String(128), nullable=True)
    status = Column(Integer, default=1, nullable=False)
