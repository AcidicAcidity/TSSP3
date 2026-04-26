# app/routers/auth_jwt.py
import os
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, HTTPException, Depends, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
import bcrypt
from jose import JWTError, jwt
from dotenv import load_dotenv
from slowapi import Limiter
from slowapi.util import get_remote_address

from ..database import get_db_connection

load_dotenv()

router = APIRouter(tags=["JWT Auth & RBAC"])

# --- Конфигурация ---
SECRET_KEY = os.getenv("SECRET_KEY", "my_super_secret_key_change_me_pls")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Rate Limiter
limiter = Limiter(key_func=get_remote_address)

# Security
security = HTTPBearer(auto_error=False)


# --- Pydantic модели ---
class UserRegister(BaseModel):
    username: str
    password: str


class UserLogin(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


# --- Хеширование ---
def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(
        plain_password.encode("utf-8"), hashed_password.encode("utf-8")
    )


# --- JWT ---
def create_access_token(data: dict, expires_delta: timedelta | None = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


# --- Зависимость: текущий пользователь ---
async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None:
        raise credentials_exception

    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception

    with get_db_connection() as conn:
        user_row = conn.execute(
            "SELECT id, username, role FROM users WHERE username = ?", (username,)
        ).fetchone()

        if user_row is None:
            raise credentials_exception

        return {
            "id": user_row["id"],
            "username": user_row["username"],
            "role": user_row["role"],
        }


# --- Зависимость: проверка ролей ---
def role_required(required_role: str):
    def role_checker(current_user: dict = Depends(get_current_user)):
        roles_order = {"admin": 3, "user": 2, "guest": 1}

        if current_user["role"] == required_role:
            return current_user

        if roles_order.get(current_user["role"], 0) >= roles_order.get(
            required_role, 0
        ):
            return current_user

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Not enough permissions. Required role: {required_role}",
        )

    return role_checker


# --- ЭНДПОИНТЫ ---


@router.post("/register", status_code=status.HTTP_201_CREATED)
@limiter.limit("1/minute")
async def register(request: Request, user_data: UserRegister):
    with get_db_connection() as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE username = ?", (user_data.username,)
        ).fetchone()

        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT, detail="User already exists"
            )

        hashed_pw = hash_password(user_data.password)

        conn.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            (user_data.username, hashed_pw, "user"),
        )

    return {"message": "New user created"}


@router.post("/login", response_model=TokenResponse)
@limiter.limit("5/minute")
async def login(request: Request, login_data: UserLogin):
    with get_db_connection() as conn:
        user = conn.execute(
            "SELECT username, password, role FROM users WHERE username = ?",
            (login_data.username,),
        ).fetchone()

        if not user:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="User not found"
            )

        if not verify_password(login_data.password, user["password"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Authorization failed"
            )

        access_token = create_access_token(
            data={"sub": user["username"]},
            expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
        )
        return {"access_token": access_token, "token_type": "bearer"}


@router.get("/protected_resource")
async def protected_resource(current_user: dict = Depends(get_current_user)):
    return {"message": f"Access granted, {current_user['username']}"}


@router.get("/admin_only")
async def admin_endpoint(current_user: dict = Depends(role_required("admin"))):
    return {
        "message": f"Welcome admin {current_user['username']}! Sensitive data here."
    }


@router.get("/user_profile")
async def user_profile(current_user: dict = Depends(role_required("user"))):
    return {
        "message": f"Profile of {current_user['username']}, role: {current_user['role']}"
    }
