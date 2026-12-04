import time

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.auth import LoginSessionRow, password_hash
from app.db.models import UserRow
from app.main import create_app


def test_login_protection_logout_and_expiry(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'auth.db'}",
        connect_args={"check_same_thread": False},
    )
    app = create_app(database_engine=engine)
    headers = {"X-NetPulse-Request": "1"}
    with TestClient(app) as client:
        with Session(engine) as session:
            session.add(UserRow(username="user", password_hash=password_hash.hash("test-password")))
            session.commit()

        assert client.get("/devices").status_code == 401
        assert client.get("/analytics/devices").status_code == 401
        assert client.get("/alerts").status_code == 401
        assert client.post("/auth/login", json={"username": "user", "password": "test-password"}).status_code == 403
        assert client.post("/auth/login", headers=headers, json={"username": "user", "password": "wrong"}).status_code == 401
        assert client.post("/auth/login", headers=headers, json={"username": "user", "password": "test-password"}).status_code == 200
        assert client.get("/auth/session").json() == {"username": "user"}
        assert client.get("/devices").status_code == 200
        assert client.post("/devices", json={}).status_code == 403
        token = client.cookies.get("netpulse_session")
        assert client.post("/auth/logout", headers=headers).status_code == 200
        client.cookies.set("netpulse_session", token)
        assert client.get("/devices").status_code == 401

        assert client.post("/auth/login", headers=headers, json={"username": "user", "password": "test-password"}).status_code == 200
        with Session(engine) as session:
            login_session = session.query(LoginSessionRow).order_by(LoginSessionRow.expires_at.desc()).first()
            assert login_session is not None
            login_session.expires_at = int(time.time()) - 1
            session.commit()
        assert client.get("/auth/session").status_code == 401
    engine.dispose()
