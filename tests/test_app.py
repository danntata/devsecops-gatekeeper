"""Functional tests. They pass on both the vulnerable and the fixed app:
security is enforced by the pipeline's scanners, not by these tests alone."""
import os
import tempfile

import pytest

os.environ["GATEKEEPER_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")

from app import app as app_module  # noqa: E402
from app.db import init_db  # noqa: E402


@pytest.fixture()
def client():
    init_db(os.environ["GATEKEEPER_DB"])
    app_module.app.config["TESTING"] = True
    with app_module.app.test_client() as c:
        yield c


def test_health(client):
    assert client.get("/health").get_json() == {"status": "ok"}


def test_login_ok(client):
    r = client.post("/login", data={"username": "alice", "password": "alice-demo-pw"})
    assert r.status_code == 200


def test_login_denied(client):
    r = client.post("/login", data={"username": "alice", "password": "wrong"})
    assert r.status_code == 401


def test_account_lookup(client):
    assert client.get("/account/100").get_json()["owner"] == "alice"


def test_account_missing(client):
    assert client.get("/account/999").status_code == 404
