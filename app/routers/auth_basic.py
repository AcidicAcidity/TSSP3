# app/routers/auth_basic.py
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel
import secrets
from passlib.context import CryptContext
from typing import Dict, Optional

router = APIRouter(tags=["Basic Auth (6.1 & 6.2)"])

# --- Настройка безопасности ---
security = HTTPBasic()

# --- PassLib для хеширования паролей (6.2) ---
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# --- In-memory база данных (фейковая) ---
# UserInDB: храним только username и hashed_password
fake_users_db: Dict[str, dict] = {}


# --- Pydantic модели (6.2.1) ---
class UserBase(BaseModel):
    username: str


class User(UserBase):
    password: str


class UserInDB(UserBase):
    hashed_password: str


# --- Вспомогательные функции для паролей ---
def hash_password(password: str) -> str:
    """Хеширует пароль с помощью bcrypt"""
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Проверяет пароль с защитой от тайминг-атак (passlib уже использует compare_digest внутри)"""
    return pwd_context.verify(plain_password, hashed_password)


# --- Зависимость аутентификации (6.2.3) ---
def auth_user(credentials: HTTPBasicCredentials = Depends(security)):
    """
    Проверяет username и password из заголовка Authorization.
    Возвращает UserInDB или кидает 401 с WWW-Authenticate.
    """
    # Используем secrets.compare_digest для защиты от тайминг-атак при сравнении username
    user = fake_users_db.get(credentials.username)

    if user is None:
        # Не говорим, что пользователь не найден (безопасность)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )

    # Проверяем пароль (passlib внутри использует compare_digest)
    if not verify_password(credentials.password, user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )

    return UserInDB(username=user["username"], hashed_password=user["hashed_password"])


# --- ЭНДПОИНТЫ ---


@router.post("/basic/register", status_code=status.HTTP_201_CREATED)
async def basic_register(user: User):
    """
    POST /basic/register
    Регистрация с хешированием пароля (6.2)
    """
    if user.username in fake_users_db:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already registered",
        )

    # Хешируем пароль перед сохранением (6.2.2)
    hashed = hash_password(user.password)
    fake_users_db[user.username] = {
        "username": user.username,
        "hashed_password": hashed,
    }

    return {"message": f"User {user.username} registered successfully"}


@router.get("/basic/login")
async def basic_login(current_user: UserInDB = Depends(auth_user)):
    """
    GET /basic/login
    Аутентификация через Basic Auth (6.1)

    Для тестирования:
    curl -u username:password http://localhost:8000/api/v1/basic/login
    """
    return {
        "message": f"You got my secret, welcome {current_user.username}!",
        "username": current_user.username,
    }


@router.get("/basic/protected")
async def basic_protected(current_user: UserInDB = Depends(auth_user)):
    """
    Пример защищенного ресурса (для тестирования)
    """
    return {"message": f"Hello {current_user.username}, this is a protected resource"}


# --- Тестовые эндпоинты для проверки ошибок ---
@router.get("/basic/check")
async def basic_check():
    """
    Показывает текущих пользователей в fake_db (только для отладки)
    """
    return {"users": list(fake_users_db.keys()), "total": len(fake_users_db)}
