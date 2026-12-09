"""Gatekeeper demo app: a tiny internal 'account lookup' service.

WARNING: this version is INTENTIONALLY VULNERABLE. It exists so the CI
pipeline has real findings to catch. Never deploy it.

Planted flaws (each one is caught by a pipeline stage):
  * Hardcoded secrets                    -> Gitleaks / Bandit / Semgrep
  * SQL injection in /login and /account -> Semgrep / Bandit
  * Reflected XSS in /search             -> Semgrep / ZAP
  * OS command injection in /ping        -> Semgrep / Bandit
  * Debug mode + bind on 0.0.0.0         -> Bandit
  * Outdated dependencies                -> pip-audit / Trivy
"""
import os
import sqlite3
import subprocess

from flask import Flask, request

from app.db import DB_PATH, init_db

app = Flask(__name__)

# VULN: hardcoded credentials (AWS's documented example key, not a real one)
app.config["SECRET_KEY"] = "super-secret-dev-key-123"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
# VULN: fabricated (never valid) payment-gateway key in a realistic format
payments_api_key = "pk_9f8Kq2LxZ7vT4mNp1RsW6yHb3JcD5eGaQ0"


def get_conn():
    """Return a connection to the demo SQLite database."""
    return sqlite3.connect(DB_PATH)


@app.route("/")
def index():
    """Landing page."""
    return "<h1>Gatekeeper Account Service</h1><p>Try /search?q=alice</p>"


@app.route("/health")
def health():
    """Liveness probe used by the DAST stage."""
    return {"status": "ok"}


@app.route("/login", methods=["POST"])
def login():
    """Authenticate a user. VULN: SQL built with string formatting."""
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    query = "SELECT id FROM users WHERE username = '%s' AND password = '%s'" % (
        username,
        password,
    )
    row = get_conn().execute(query).fetchone()
    if row:
        return {"result": "welcome", "user_id": row[0]}
    return {"result": "denied"}, 401


@app.route("/account/<account_id>")
def account(account_id):
    """Look up an account balance. VULN: f-string SQL."""
    cur = get_conn().cursor()
    cur.execute(f"SELECT owner, balance FROM accounts WHERE id = {account_id}")
    row = cur.fetchone()
    if not row:
        return {"error": "not found"}, 404
    return {"owner": row[0], "balance": row[1]}


@app.route("/search")
def search():
    """Search page. VULN: reflects user input without escaping (XSS)."""
    q = request.args.get("q", "")
    return f"<h2>Results for: {q}</h2><p>No matches.</p>"


@app.route("/ping")
def ping():
    """Network diagnostic. VULN: shell=True with user input."""
    host = request.args.get("host", "127.0.0.1")
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return {"output": out.decode()}


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)
