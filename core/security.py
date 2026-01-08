from passlib.context import CryptContext
import secrets
from datetime import datetime, timedelta

# ==============================
# 🔐 CONFIGURACIÓN DE SEGURIDAD
# ==============================

# Contexto de hashing seguro (bcrypt)
pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto",
    bcrypt__ident="2b",
    bcrypt__rounds=12,
)


# ==============================
# 🔑 FUNCIONES DE HASH Y LOGIN
# ==============================

def get_password_hash(password: str):
    """
    Devuelve el hash seguro de la contraseña (forzando truncamiento a 72 bytes).
    """
    if not isinstance(password, str):
        raise ValueError("La contraseña debe ser texto")

    # ⚠️ Asegurar limpieza y truncamiento en bytes, no solo caracteres
    password_bytes = password.strip().encode("utf-8")[:72]
    safe_password = password_bytes.decode("utf-8", errors="ignore")

    return pwd_context.hash(safe_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verifica una contraseña comparándola con su hash (ambas truncadas a 72 bytes).
    """
    plain_password_bytes = plain_password.encode("utf-8")[:72]
    safe_password = plain_password_bytes.decode("utf-8", errors="ignore")
    return pwd_context.verify(safe_password, hashed_password)


def get_text_hash(text: str):
    """
    Devuelve el hash seguro para cualquier texto, se usará para los ids hash
    """
    if not isinstance(text, str):
        raise ValueError("El dato debe ser texto")

    text_bytes = text.strip().encode("utf-8")[:72]
    safe_text = text_bytes.decode("utf-8", errors="ignore")

    return pwd_context.hash(safe_text)

def verify_hashed_text(plain_text: str, hashed_text: str) -> bool:
    """
    Verifica un texto comparado con su hash (ambas truncadas a 72 bytes).
    """
    plain_text_bytes = plain_text.encode("utf-8")[:72]
    safe_text = plain_text_bytes.decode("utf-8", errors="ignore")
    return pwd_context.verify(safe_text, hashed_text)


def generate_reset_token():
    """
    Genera token reset
    """
    return secrets.token_urlsafe(48)

def token_expiration(hours=1):
    """
    Calcula caducidad de token
    """
    return datetime.now() + timedelta(hours=hours)
