from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from db.database import SessionLocal
from auth.jwt_handler import verify_token


# Ruta del esquema OAuth2 (debe coincidir con tu login endpoint)
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auht/login")


def get_db():
    """Dependencia para obtener la sesión de base de datos."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(token: str = Depends(oauth2_scheme)):
    payload = verify_token(token)

    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token inválido o expirado",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return payload

