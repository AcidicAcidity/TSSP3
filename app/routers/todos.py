from fastapi import APIRouter, HTTPException, Depends, status
from pydantic import BaseModel
from typing import List, Optional
from ..database import get_db_connection

router = APIRouter(prefix="/todos", tags=["Todos"])


# Pydantic модели для валидации
class TodoCreate(BaseModel):
    title: str
    description: str


class TodoUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    completed: Optional[bool] = None


class TodoResponse(BaseModel):
    id: int
    title: str
    description: str
    completed: bool


@router.post("/", response_model=TodoResponse, status_code=status.HTTP_201_CREATED)
async def create_todo(todo: TodoCreate):
    with get_db_connection() as conn:
        cursor = conn.execute(
            "INSERT INTO todos (title, description) VALUES (?, ?)",
            (todo.title, todo.description),
        )
        new_id = cursor.lastrowid

        # Возвращаем созданный объект
        row = conn.execute(
            "SELECT id, title, description, completed FROM todos WHERE id = ?",
            (new_id,),
        ).fetchone()
        return dict(row)


@router.get("/{todo_id}", response_model=TodoResponse)
async def get_todo(todo_id: int):
    with get_db_connection() as conn:
        row = conn.execute(
            "SELECT id, title, description, completed FROM todos WHERE id = ?",
            (todo_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Todo not found")
        return dict(row)


@router.put("/{todo_id}", response_model=TodoResponse)
async def update_todo(todo_id: int, todo_update: TodoUpdate):
    with get_db_connection() as conn:
        # Проверяем существование
        existing = conn.execute(
            "SELECT id FROM todos WHERE id = ?", (todo_id,)
        ).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Todo not found")

        # Собираем динамический запрос (обновляем только то, что пришло)
        update_fields = []
        values = []
        if todo_update.title is not None:
            update_fields.append("title = ?")
            values.append(todo_update.title)
        if todo_update.description is not None:
            update_fields.append("description = ?")
            values.append(todo_update.description)
        if todo_update.completed is not None:
            update_fields.append("completed = ?")
            values.append(1 if todo_update.completed else 0)

        if update_fields:
            query = f"UPDATE todos SET {', '.join(update_fields)} WHERE id = ?"
            values.append(todo_id)
            conn.execute(query, values)

        # Получаем обновленный объект
        row = conn.execute(
            "SELECT id, title, description, completed FROM todos WHERE id = ?",
            (todo_id,),
        ).fetchone()
        return dict(row)


@router.delete("/{todo_id}")
async def delete_todo(todo_id: int):
    with get_db_connection() as conn:
        cursor = conn.execute("DELETE FROM todos WHERE id = ?", (todo_id,))
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Todo not found")
        return {"message": "Todo deleted successfully"}
