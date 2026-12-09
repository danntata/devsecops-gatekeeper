"""SQLite helpers and seed data for the demo app."""
import os
import sqlite3

DB_PATH = os.environ.get("GATEKEEPER_DB", "/tmp/gatekeeper.db")  # nosec B108 - demo-only path


def init_db(path: str = DB_PATH) -> None:
    """Create the schema and seed two demo users and accounts (idempotent)."""
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT);
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY, owner TEXT, balance REAL);
        INSERT OR IGNORE INTO users VALUES (1, 'alice', 'alice-demo-pw');
        INSERT OR IGNORE INTO users VALUES (2, 'bob', 'bob-demo-pw');
        INSERT OR IGNORE INTO accounts VALUES (100, 'alice', 2500.00);
        INSERT OR IGNORE INTO accounts VALUES (200, 'bob', 130.55);
        """
    )
    conn.commit()
    conn.close()
