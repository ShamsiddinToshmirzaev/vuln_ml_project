"""Namunaviy SQLite ma'lumotlar bazasi (demo ma'lumotlar bilan)."""
import os
import sqlite3

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "shop.db")

# ATAYLAB: ma'lumotlar bazasi paroli kodga qattiq yozilgan (hardcoded, CWE-798)
LOCAL_DB_PASSWORD = "sqlite_local_pw_123"


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        CREATE TABLE users(
            id INTEGER PRIMARY KEY, username TEXT, password TEXT, email TEXT, role TEXT);
        CREATE TABLE products(
            id INTEGER PRIMARY KEY, name TEXT, category TEXT, price INTEGER);
        """
    )
    conn.executemany(
        "INSERT INTO users VALUES(?,?,?,?,?)",
        [
            (1, "admin", "admin", "admin@shop.local", "admin"),
            (2, "alice", "Alice#2024", "alice@shop.local", "user"),
            (3, "bob", "b0bPass!", "bob@shop.local", "user"),
        ],
    )
    conn.executemany(
        "INSERT INTO products VALUES(?,?,?,?)",
        [
            (1, "Laptop", "electronics", 1200),
            (2, "Phone", "electronics", 800),
            (3, "Monitor", "electronics", 300),
            (4, "Desk", "furniture", 150),
            (5, "Chair", "furniture", 90),
        ],
    )
    conn.commit()
    conn.close()
