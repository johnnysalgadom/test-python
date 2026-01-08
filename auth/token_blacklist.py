from sqlalchemy.orm import Session
from models.token_blacklist import TokenBlacklist
from datetime import datetime, timezone


def add_token_to_blacklist(
    db: Session,
    jti: str,
    expires_at: datetime
):
    token = TokenBlacklist(
        jti = jti,
        expires_at = expires_at,
        created_at = datetime.now(timezone.utc)
    )
    db.add(token)
    db.commit()


def is_token_blacklisted(db: Session, jti: str) -> bool:
    return (
        db.query(TokenBlacklist)
        .filter(TokenBlacklist.jti == jti)
        .first()
        is not None
    )
