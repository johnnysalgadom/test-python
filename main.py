from auth import routes as auth_routes
from core.config import get_settings
from core.middlewares.error_logger import log_exceptions_middleware
from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from models import models
from db.database import Base, engine
from core.dependencies import get_db
from pydantic import BaseModel
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware
import uuid
from routes import validator_routes, role_routes, menu_routes, role_menu_routes, client_routes, user_routes, plan_routes, rule_routes, contact_sales_routes, metrics_routes, ai_routes, news_routes, payment_routes, nlp_routes, permission_routes, role_permission_routes

app = FastAPI()

app.middleware("http")(log_exceptions_middleware)

settings = get_settings()

# ---------------------------------------------------------
# Inicialización de la base de datos
# ---------------------------------------------------------
Base.metadata.create_all(bind=engine)

# ---------------------------------------------------------
# Inicialización de la app
# ---------------------------------------------------------

app = FastAPI(title=settings.APP_NAME, version=settings.APP_ENV)

origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "https://metis.southtechsoftware.com",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ✅ Middleware de sesión obligatorio para OAuth (Google)
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.GOOGLE_CLIENT_SECRET, 
)


# ---------------------------------------------------------
# Rutas modulares
# ---------------------------------------------------------
app.include_router(auth_routes.router)
app.include_router(user_routes.router)
app.include_router(validator_routes.router)
app.include_router(role_routes.router)
app.include_router(menu_routes.router)
app.include_router(role_menu_routes.router)
app.include_router(client_routes.router)
app.include_router(user_routes.router)
app.include_router(plan_routes.router)
app.include_router(rule_routes.router)
app.include_router(contact_sales_routes.router)
app.include_router(metrics_routes.router)
app.include_router(ai_routes.router)
app.include_router(news_routes.router)
app.include_router(payment_routes.router)
app.include_router(nlp_routes.router)
app.include_router(permission_routes.router)
app.include_router(role_permission_routes.router)


class TextRequest(BaseModel):
    text: str

class ClientCreate(BaseModel):
    name: str
    userRegistration: str

# ---------------------------------------------------------
# Ruta raíz
# ---------------------------------------------------------
@app.get("/")
def home():
    return {"message": settings.APP_NAME + " listo 🚀"}


# ---------------------------------------------------------
# Crear hash
# ---------------------------------------------------------
@app.post("/hash")
def create_hash():

    hashed = str(uuid.uuid4())

    return {
        "hash": hashed
    }

# ---------------------------------------------------------
# listado de clientes defecto
# ---------------------------------------------------------
@app.get("/default-clients", tags=["DefaultClients"])
def list_default_clients(db: Session = Depends(get_db)):
    """Clients list"""
    try:
        clients = db.query(models.Client).filter(models.Client.status == 1).filter(models.Client.is_default==1).order_by(models.Client.name).all()
        return [
            {
                "id_hash": c.id_hash,
                "name": c.name,
                "created_at": c.created_at,
                "creation_user": c.creation_user,
                "updated_at": c.updated_at,
                "update_user": c.update_user,
                "default": c.is_default
            }
            for c in clients
        ]
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"List client error: {str(e)}")

