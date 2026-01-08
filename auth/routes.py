from auth.jwt_handler import create_access_token
from auth.schemas import PermissionRequest, PermissionResponse, UserRegister, LoginRequest
from auth.token_blacklist import add_token_to_blacklist
from authlib.integrations.starlette_client import OAuth
from core.config import get_settings
from core.constants import PATH_EMAIL_TOKEN, PATH_CLIENT_TOKEN, PATH_ROLE_TOKEN
from core.dependencies import get_db, get_current_user
from core.security import generate_reset_token, token_expiration, verify_password, get_password_hash
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.security import OAuth2PasswordBearer
from models.models import User, Client, Role, PasswordResetToken, Menu, RoleMenu, Plan, PaymentLog, PaymentOrder
from passlib.context import CryptContext
from pydantic import BaseModel
from services.email_service import send_reset_password_email, send_welcome_email
from sqlalchemy.orm import Session
from starlette.responses import RedirectResponse
import uuid

from jose import jwt


router = APIRouter(prefix="/auth", tags=["Auth"])
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

settings = get_settings()

router = APIRouter(prefix="/auth", tags=["Auth"])

oauth = OAuth()
oauth.register(
    name='google',
    client_id= settings.GOOGLE_CLIENT_ID,
    client_secret= settings.GOOGLE_CLIENT_SECRET,
    server_metadata_url= settings.SERVER_METADATA_URL,
    client_kwargs={'scope': 'openid email profile'},
)


@router.get("/google/login")   
async def google_login(request: Request):
    """Login from google"""
    redirect_uri = request.url_for("google_callback")
    return await oauth.google.authorize_redirect(request, redirect_uri)


@router.get("/google/callback")
async def google_callback(request: Request, db: Session = Depends(get_db)):
    token = await oauth.google.authorize_access_token(request)
    user_info = token.get("userinfo")

    if not user_info:
        return RedirectResponse(url=f"{settings.FRONTEND_URL}/login?error=invalid_google_auth")

    email = user_info["email"]
    user = db.query(User).filter(User.email == user_info["email"]).first()
    if (user):
        client_id = user.client_id
        role_id = user.role_id
    else: 
        try:
            id_hashed = str(uuid.uuid4())
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Error al cifrar email: {str(e)}")
        # get cliente default
        client = db.query(Client).filter(Client.is_default==1).first()
        if (client):
            client_id = client.id
        else:
            client_id = None
        # get role default
        role = db.query(Role).filter(Role.is_default == 1).first()
        if role:
            role_id = role.id
        else:
            role_id = None

        user_obj = User(
            email = email,
            id_hash = id_hashed,
            client_id = client_id,
            role_id = role_id,
            creation_user = email
        )
        db.add(user_obj)
        db.commit()
        db.refresh(user_obj)
    
    token_data = {
        PATH_EMAIL_TOKEN: email,
        PATH_CLIENT_TOKEN: client_id,
        PATH_ROLE_TOKEN: role_id
    }
    jwt_token = create_access_token(token_data)
    redirect_url = f"{settings.FRONTEND_URL}/login?token={jwt_token}"
    return RedirectResponse(url=redirect_url)

# ---------------------------------------------------------
# Login clásico (no Google)
# ---------------------------------------------------------
@router.post("/login")
def login(data: LoginRequest, db: Session = Depends(get_db)):
    """
    Autenticación del usuario con JSON body.
    """
    user = db.query(User).filter(User.email == data.email).first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if not verify_password(data.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Incorrect credentials")

    token_data = {
        PATH_EMAIL_TOKEN: user.email,
        PATH_CLIENT_TOKEN: user.client_id,
        PATH_ROLE_TOKEN: user.role_id
    }

    access_token = create_access_token(token_data)

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "user": {
            "id_hash": user.id_hash,
            "email": user.email,
            "plan": user.plan
        }
    }


# ---------------------------------------------------------
# Registro de usuario manual
# ---------------------------------------------------------
@router.post("/user-register")
def user_register(payload: UserRegister, db: Session = Depends(get_db)):
    """
    User registration
    - Create user
    - Asign selected plan
    - Send welcome email
    """
    # 1. Validar que email no exista
    existing = db.query(User).filter(User.email == payload.email).first()
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")

    # 2. Obtener plan
    plan = db.query(Plan).filter(Plan.plan == payload.plan).first()
    if not plan:
        raise HTTPException(status_code=400, detail="Invalid plan")

    client = db.query(Client).filter(Client.is_default == 1).first()
    if client:
        client_id = client.id
    else:
        client_id = None

    role = db.query(Role).filter(Role.is_default == 1).first()
    if role:
        role_id = role.id
    else:
        role_id = None

    # 3. Crear usuario
    hashed_password = get_password_hash(payload.password)
    id_hash = uuid.uuid4().hex

    user = User(
        id_hash = id_hash,
        email = payload.email,
        password_hash = hashed_password,
        name = payload.name,
        client_id = client_id, 
        role_id = role_id,
        plan = payload.plan,
        creation_user = payload.email
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    # 4. Enviar welcome email
    try:
        login_link = f"{settings.FRONTEND_URL}/login"
        send_welcome_email(
            to_email=user.email,
            name=user.name,
            login_link=login_link
        )
    except Exception as e:
        print("❌ Error sending welcome email:", e)

    return {
        "email": user.email,
        "id_hash": user.id_hash
    }

# ---------------------------------------------------------
# Se olvidó password
# ---------------------------------------------------------
@router.post("/forgot-password")
def forgot_password(email: str, db: Session = Depends(get_db)):
    """
    Forgot password
    """
    user = db.query(User).filter(User.email == email).first()

    # Security: No revelar si email existe o no
    if not user:
        return {"message": "If this email exists, a reset link has been sent."}

    token = generate_reset_token()

    reset_entry = PasswordResetToken(
        user_id=user.id,
        token=token,
        expires_at=token_expiration(1)
    )

    db.add(reset_entry)
    db.commit()

    reset_link = f"{settings.RESET_PASSWORD_URL}?token={token}"

    try:
        send_reset_password_email(user.email, reset_link)
    except Exception as e:
        return {"message": f"Error {e}. Email not has been sent."}

    return {"message": "If this email exists, a reset link has been sent."}


# ---------------------------------------------------------
# Reset password
# ---------------------------------------------------------
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

@router.post("/reset-password")
def reset_password(token: str, new_password: str, db: Session = Depends(get_db)):
    """
    Reset password
    """
    entry = db.query(PasswordResetToken).filter(
        PasswordResetToken.token == token,
        PasswordResetToken.used == False
    ).first()

    if not entry:
        raise HTTPException(status_code=400, detail="Invalid or expired token.")

    if entry.expires_at < datetime.utcnow():
        raise HTTPException(status_code=400, detail="Token expired.")

    user = db.query(User).filter(User.id == entry.user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    # Update password
    user.password_hash = get_password_hash(new_password)

    entry.used = True
    db.commit()

    return {"message": "Password reset successful."}


# ---------------------------------------------------------
# Check route frontend permission
# ---------------------------------------------------------
@router.post("/check-permission", response_model=PermissionResponse)
def check_permission(
    data: PermissionRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """
    Check role permission
    """
    route = data.route

    # 1. Verify menu exists
    menu = db.query(Menu).filter(
        Menu.route == route,
        Menu.status == 1
    ).first()

    if not menu:
        return PermissionResponse(
            allowed=False,
            reason="Route not registered"
        )

    # 2. Verify role-menu mapping
    role_map = db.query(RoleMenu).filter(
        RoleMenu.role_id == current_user[PATH_ROLE_TOKEN],
        RoleMenu.menu_id == menu.id,
        RoleMenu.status == 1
    ).first()

    if not role_map:
        return PermissionResponse(
            allowed=False,
            reason="Role does not have permission"
        )

    return PermissionResponse(allowed=True)


@router.post("/logout")
def logout(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
):
    """ Logout """
    payload = jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])

    jti = payload.get("jti")
    exp = payload.get("exp")

    if jti and exp:
        expires_at = datetime.fromtimestamp(exp)
        add_token_to_blacklist(db, jti, expires_at)

    return {"detail": "Logged out successfully"}
