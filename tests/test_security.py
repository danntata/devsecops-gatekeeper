"""Security regression tests: each one reproduces an attack that worked
against tag v0-vulnerable and must now be blocked."""
import os
import tempfile
from unittest import mock

import pytest

os.environ.setdefault("GATEKEEPER_DB", os.path.join(tempfile.mkdtemp(), "test.db"))

from app import app as app_module  # noqa: E402
from app.db import init_db  # noqa: E402


@pytest.fixture()
def client():
    init_db(os.environ["GATEKEEPER_DB"])
    app_module.app.config["TESTING"] = True
    with app_module.app.test_client() as c:
        yield c


def test_sqli_auth_bypass_blocked(client):
    r = client.post("/login", data={"username": "alice' --", "password": "x"})
    assert r.status_code == 401


def test_sqli_union_on_account_blocked(client):
    r = client.get("/account/0 UNION SELECT username, password_hash FROM users")
    assert r.status_code == 404  # int converter rejects the payload outright


def test_reflected_xss_escaped(client):
    r = client.get("/search?q=<script>alert(1)</script>")
    assert b"<script>alert(1)</script>" not in r.data
    assert b"&lt;script&gt;" in r.data


def test_command_injection_rejected(client):
    with mock.patch("app.app.subprocess.run") as run:
        r = client.get("/ping?host=127.0.0.1;cat /etc/passwd")
    assert r.status_code == 400
    run.assert_not_called()


def test_ping_uses_argv_not_shell(client):
    with mock.patch("app.app.subprocess.run") as run:
        run.return_value.stdout = "ok"
        client.get("/ping?host=10.0.0.1")
    args, kwargs = run.call_args
    assert args[0] == ["ping", "-c", "1", "-W", "2", "10.0.0.1"]
    assert not kwargs.get("shell")


def test_security_headers_present(client):
    h = client.get("/").headers
    for name in ("Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options"):
        assert name in h


def test_no_hardcoded_secret_key():
    assert app_module.app.config["SECRET_KEY"] != "super-secret-dev-key-123"
