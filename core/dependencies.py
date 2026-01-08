from auth.jwt_handler import verify_token
from auth.token_blacklist import is_token_blacklisted
from db.database import SessionLocal
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError
from sqlalchemy.orm import Session

# Ruta del esquema OAuth2 (debe coincidir con tu login endpoint)
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auht/login")


def get_db():
    """Dependencia para obtener la sesión de base de datos."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
):
    try:
        payload = verify_token(token)

        jti = payload.get("jti")
        if not jti:
            raise HTTPException(status_code=401, detail="Invalid token")

        if is_token_blacklisted(db, jti):
            raise HTTPException(status_code=401, detail="Token revoked")

        return payload

    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        )
