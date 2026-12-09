"""Gatekeeper demo app: a tiny internal 'account lookup' service.

This is the REMEDIATED version. Each fix maps to a finding raised by the
pipeline against tag `v0-vulnerable` (see docs/REMEDIATION.md):

  * Secrets come from the environment, never from source      (Gitleaks/Bandit)
  * All SQL uses bound parameters                              (Semgrep/Bandit)
  * HTML is rendered through auto-escaping Jinja templates     (Semgrep/ZAP)
  * /ping validates input and never invokes a shell            (Semgrep/Bandit)
  * Passwords are stored as salted hashes, not plaintext
  * Security headers on every response                         (ZAP)
  * No debug server - served by gunicorn in the container      (Bandit)
"""
import ipaddress
import os
import secrets
import sqlite3
import subprocess  # nosec B404 - used with a fixed argv and validated input only

from flask import Flask, abort, render_template, request
from werkzeug.security import check_password_hash

from app.db import DB_PATH, init_db

app = Flask(__name__)
# Secret supplied at runtime (e.g. from a secrets manager); random per-process fallback.
app.config["SECRET_KEY"] = os.environ.get("GATEKEEPER_SECRET_KEY") or secrets.token_hex(32)

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cache-Control": "no-store",
}


@app.after_request
def set_security_headers(response):
    """Attach defensive HTTP headers to every response, including errors."""
    response.headers.update(SECURITY_HEADERS)
    return response


def get_conn():
    """Return a connection to the demo SQLite database."""
    return sqlite3.connect(DB_PATH)


@app.route("/")
def index():
    """Landing page."""
    return render_template("index.html")


@app.route("/health")
def health():
    """Liveness probe used by the DAST stage."""
    return {"status": "ok"}


@app.route("/login", methods=["POST"])
def login():
    """Authenticate a user with a parameterised query and hashed passwords."""
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    row = (
        get_conn()
        .execute("SELECT id, password_hash FROM users WHERE username = ?", (username,))
        .fetchone()
    )
    if row and check_password_hash(row[1], password):
        return {"result": "welcome", "user_id": row[0]}
    return {"result": "denied"}, 401


@app.route("/account/<int:account_id>")
def account(account_id: int):
    """Look up an account balance. The int converter + bound parameter block SQLi."""
    row = (
        get_conn()
        .execute("SELECT owner, balance FROM accounts WHERE id = ?", (account_id,))
        .fetchone()
    )
    if not row:
        return {"error": "not found"}, 404
    return {"owner": row[0], "balance": row[1]}


@app.route("/search")
def search():
    """Search page. Jinja auto-escaping neutralises reflected XSS."""
    return render_template("search.html", q=request.args.get("q", "")[:100])


@app.route("/ping")
def ping():
    """Network diagnostic: only literal IP addresses, no shell."""
    try:
        host = str(ipaddress.ip_address(request.args.get("host", "127.0.0.1")))
    except ValueError:
        abort(400, "host must be an IP address")
    result = subprocess.run(  # nosec B603 - fixed argv, validated IP, no shell
        ["ping", "-c", "1", "-W", "2", host], capture_output=True, text=True, timeout=5, check=False
    )
    return {"output": result.stdout}


init_db()
