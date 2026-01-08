from core.config import get_settings
from core.constants import PATH_EMAIL_TOKEN
from datetime import datetime, timedelta
from fastapi import HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer
from jose import jwt
import uuid

settings = get_settings()

# Clave secreta para firmar el token
secret_key = settings.JWT_SECRET_KEY
algorithm = settings.JWT_ALGORITHM
access_token_expire_minutes = settings.JWT_EXPIRE_MINUTES

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/login")

def create_access_token(data: dict):
    """
    Crea un token JWT con expiración.
    """
    to_encode = data.copy()
    expire = datetime.now() + timedelta(access_token_expire_minutes)
    to_encode.update({
        "exp": expire,
        "jti": str(uuid.uuid4()) 
    })
    return jwt.encode(to_encode, secret_key, algorithm=algorithm)


def verify_token(token: str):
    """
    Verifica y decodifica un token JWT.
    Retorna el payload si es válido, None si falla.
    """
    payload = jwt.decode(token, secret_key, algorithms=[algorithm])
    return payload

