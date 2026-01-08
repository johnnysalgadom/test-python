from datetime import datetime, timezone
from db.database import Base
from sqlalchemy import Column, String, DateTime


class TokenBlacklist(Base):
    __tablename__ = "token_blacklist"

    jti = Column(String(36), primary_key=True, index=True)
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=datetime.now(timezone.utc), nullable=False)
