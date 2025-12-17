from pydantic_settings import BaseSettings
from functools import lru_cache

class Settings(BaseSettings):

    APP_NAME: str = "Metis QA Engine"
    APP_ENV: str = "development"
    APP_VERSION: str = "1.0.0"

    # Database
    DB_USER: str
    DB_PASSWORD: str
    DB_HOST: str
    DB_PORT: int
    DB_NAME: str

    JWT_SECRET_KEY: str
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 60
    GOOGLE_CLIENT_ID: str
    GOOGLE_CLIENT_SECRET: str
    SERVER_METADATA_URL: str
    FRONTEND_URL: str

    SMTP_HOST: str
    SMTP_PORT: int
    SMTP_USER: str
    SMTP_PASS: str
    RESET_PASSWORD_URL: str
    SUPPORT_EMAIL: str
    SALES_EMAIL: str

    #OpenAI
    OPENAI_API_KEY: str

    #paypal
    PAYPAL_CLIENT_ID: str
    PAYPAL_CLIENT_SECRET: str
    PAYPAL_MODE: str
    PAYPAL_CURRENCY: str

    class Config:
        env_file = ".env"   # Indica dónde buscar las variables
        env_file_encoding = "utf-8"

@lru_cache()
def get_settings():
    """Cargar configuración con caché (solo una vez)."""
    return Settings()
