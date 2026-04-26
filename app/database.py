# app/database.py
import sqlite3
from contextlib import contextmanager

DATABASE_URL = "database.db"


@contextmanager
def get_db_connection():
    conn = sqlite3.connect(DATABASE_URL)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    """Создание таблиц (запускается один раз)"""
    with get_db_connection() as conn:
        # Таблица users - убрал DEFAULT для role (SQLite ругается на синтаксис)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT NOT NULL
            )
        """)

        # Таблица todos
        conn.execute("""
            CREATE TABLE IF NOT EXISTS todos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                completed BOOLEAN NOT NULL DEFAULT 0
            )
        """)

        # Если таблица users уже существовала без колонки role, добавим её
        try:
            conn.execute(
                "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'"
            )
        except sqlite3.OperationalError:
            pass  # Колонка уже существует

        print("Tables created/checked successfully")
