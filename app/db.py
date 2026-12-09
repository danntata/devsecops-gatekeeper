"""SQLite helpers and seed data for the demo app."""
import os
import sqlite3

from werkzeug.security import generate_password_hash

DB_PATH = os.environ.get("GATEKEEPER_DB", "/tmp/gatekeeper.db")  # nosec B108 - demo-only path

# Demo-only seed users. Passwords are hashed before they are stored.
_SEED_USERS = {1: ("alice", "alice-demo-pw"), 2: ("bob", "bob-demo-pw")}


def init_db(path: str = DB_PATH) -> None:
    """Create the schema and seed demo users and accounts (idempotent)."""
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT);
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY, owner TEXT, balance REAL);
        INSERT OR IGNORE INTO accounts VALUES (100, 'alice', 2500.00);
        INSERT OR IGNORE INTO accounts VALUES (200, 'bob', 130.55);
        """
    )
    for uid, (name, pw) in _SEED_USERS.items():
        conn.execute(
            "INSERT OR IGNORE INTO users VALUES (?, ?, ?)", (uid, name, generate_password_hash(pw))
        )
    conn.commit()
    conn.close()
