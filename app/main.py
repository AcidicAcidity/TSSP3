# app/main.py (исправленная версия)
import os
from dotenv import load_dotenv
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
import secrets
from .database import init_db
from .routers import auth_basic, auth_jwt, todos  # <-- добавил auth_basic

load_dotenv()

MODE = os.getenv("MODE", "DEV")
DOCS_USER = os.getenv("DOCS_USER", "admin")
DOCS_PASSWORD = os.getenv("DOCS_PASSWORD", "secret")

# Инициализация БД
init_db()

# Функция для защиты документации (только для DEV)
security_basic = HTTPBasic()


def verify_docs_credentials(
    credentials: HTTPBasicCredentials = Depends(security_basic),
):
    correct_username = secrets.compare_digest(credentials.username, DOCS_USER)
    correct_password = secrets.compare_digest(credentials.password, DOCS_PASSWORD)
    if not (correct_username and correct_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials


# Создаем приложение
if MODE == "PROD":
    app = FastAPI(title="Security Lab", openapi_url=None, docs_url=None, redoc_url=None)
else:
    app = FastAPI(title="Security Lab (Dev)")

    from fastapi.openapi.docs import get_swagger_ui_html

    @app.get("/docs", include_in_schema=False)
    async def get_swagger_docs(cred=Depends(verify_docs_credentials)):
        return get_swagger_ui_html(openapi_url="/openapi.json", title="docs")

    app.redoc_url = None

# Подключаем все роутеры
app.include_router(auth_basic.router, prefix="/api/v1")  # <-- добавил
app.include_router(auth_jwt.router, prefix="/api/v1")
app.include_router(todos.router, prefix="/api/v1")


@app.get("/")
def root():
    return {"message": f"Server running in {MODE} mode"}
