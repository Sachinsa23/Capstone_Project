from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

import app.config as config
from app.config import JWT_ALGORITHM, jwt_secret
from app.db.database import get_session
from app.db.models import UserRow
from app.main import create_app
from app.security import password_hash, verify_password
from scripts.seed_users import seed_users


@pytest.fixture
def auth_client(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'auth.db'}", connect_args={"check_same_thread": False})
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)

    def override_session():
        with session_factory() as session:
            try:
                yield session
                session.commit()
            except Exception:
                session.rollback()
                raise

    app = create_app(database_engine=engine)
    app.dependency_overrides[get_session] = override_session
    with TestClient(app) as client:
        with session_factory() as session:
            session.add_all([
                UserRow(username="admin", role="admin", hashed_password=password_hash.hash("admin test password")),
                UserRow(username="viewer", role="viewer", hashed_password=password_hash.hash("viewer test password")),
                UserRow(username="disabled", role="viewer", is_active=False, hashed_password=password_hash.hash("disabled test password")),
            ])
            session.commit()
        yield client, session_factory
    engine.dispose()


def token(client, username, password):
    response = client.post("/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_login_and_safe_profile(auth_client):
    client, _ = auth_client
    for username, password in [("admin", "incorrect"), ("missing", "incorrect"), ("disabled", "disabled test password")]:
        response = client.post("/auth/login", json={"username": username, "password": password})
        assert response.status_code == 401
        assert response.json() == {"detail": "Invalid credentials"}
        assert response.headers["www-authenticate"] == "Bearer"
    headers = token(client, "admin", "admin test password")
    response = client.get("/auth/me", headers=headers)
    assert response.status_code == 200
    assert set(response.json()) == {"username", "role", "is_active", "created_at"}
    assert response.json()["role"] == "admin"
    invalid = client.post("/auth/login", json={"username": "admin", "password": "x" * 1025})
    assert invalid.status_code == 422
    assert "x" * 1025 not in invalid.text
    assert not verify_password("anything", "not-a-valid-hash")


def test_protected_routes_and_role_changes(auth_client):
    client, session_factory = auth_client
    for path in ("/devices", "/analytics/devices", "/alerts", "/auth/me"):
        response = client.get(path)
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"
    viewer = token(client, "viewer", "viewer test password")
    admin = token(client, "admin", "admin test password")
    payload = {"name": "Test Router", "device_type": "router", "ip_address": "192.168.10.1"}
    assert client.get("/devices", headers=viewer).status_code == 200
    assert client.get("/analytics/devices", headers=viewer).status_code == 200
    assert client.get("/alerts", headers=viewer).status_code == 200
    assert client.post("/devices", headers=viewer, json=payload).status_code == 403
    assert client.post("/devices", headers=admin, json={**payload, "name": "   "}).status_code == 422
    created = client.post("/devices", headers=admin, json=payload)
    assert created.status_code == 201
    path = f"/devices/{created.json()['device_id']}/status"
    assert client.patch(path, headers=viewer, json={"status": "offline"}).status_code == 403
    assert client.patch(path, headers=admin, json={"status": "offline"}).status_code == 200
    assert client.get(f"/devices/{created.json()['device_id']}/probe", headers=viewer).json()["simulated"] is True
    with session_factory() as session:
        user = session.get(UserRow, "admin")
        user.role = "viewer"
        session.commit()
    assert client.post("/devices", headers=admin, json=payload).status_code == 403
    with session_factory() as session:
        user = session.get(UserRow, "admin")
        user.is_active = False
        session.commit()
    assert client.get("/devices", headers=admin).status_code == 401
    with session_factory() as session:
        user = session.get(UserRow, "viewer")
        session.delete(user)
        session.commit()
    assert client.get("/devices", headers=viewer).status_code == 401


def test_invalid_expired_and_tampered_tokens(auth_client):
    client, _ = auth_client
    now = datetime.now(timezone.utc)
    expired = jwt.encode({"sub": "admin", "iat": now - timedelta(hours=1), "exp": now - timedelta(minutes=1)}, jwt_secret(), algorithm=JWT_ALGORITHM)
    missing_claim = jwt.encode({"sub": "admin", "exp": now + timedelta(minutes=1)}, jwt_secret(), algorithm=JWT_ALGORITHM)
    wrong_key = jwt.encode({"sub": "admin", "iat": now, "exp": now + timedelta(minutes=1)}, "incorrect-test-signing-key-32-bytes", algorithm=JWT_ALGORITHM)
    for value in ("not-a-jwt", expired, missing_claim, wrong_key):
        response = client.get("/auth/me", headers={"Authorization": f"Bearer {value}"})
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"


def test_security_headers_and_cors(auth_client):
    client, _ = auth_client
    response = client.get("/health")
    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    for origin in ("http://localhost:5173", "http://127.0.0.1:5173"):
        response = client.options("/devices", headers={"Origin": origin, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization"})
        assert response.status_code == 200
        assert response.headers["access-control-allow-origin"] == origin
    response = client.options("/devices", headers={"Origin": "https://example.com", "Access-Control-Request-Method": "GET"})
    assert response.status_code == 400
    assert "access-control-allow-origin" not in response.headers


def test_seed_idempotency_and_role_constraint(auth_client):
    _, session_factory = auth_client
    with session_factory() as session:
        assert seed_users(session, "another admin password", "another viewer password") == (0, 2)
        assert session.get(UserRow, "admin").role == "admin"
        assert verify_password("admin test password", session.get(UserRow, "admin").hashed_password)
        with pytest.raises(ValueError):
            seed_users(session, "short", "viewer long password")
        session.add(UserRow(username="invalid", role="owner", hashed_password="hash"))
        with pytest.raises(IntegrityError):
            session.flush()
        session.rollback()
        assert len(session.scalars(select(UserRow)).all()) == 3


def test_seed_creates_both_users_once(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'seed.db'}", connect_args={"check_same_thread": False})
    with TestClient(create_app(database_engine=engine)):
        with Session(engine) as session:
            assert seed_users(session, "admin seed password", "viewer seed password") == (2, 0)
            session.commit()
            assert seed_users(session, "changed admin password", "changed viewer password") == (0, 2)
            assert verify_password("admin seed password", session.get(UserRow, "admin").hashed_password)
            assert session.get(UserRow, "viewer").role == "viewer"
    engine.dispose()


def test_migrates_existing_users_without_changing_records(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'legacy.db'}", connect_args={"check_same_thread": False})
    hashed = password_hash.hash("existing test password")
    with engine.begin() as connection:
        connection.exec_driver_sql("CREATE TABLE users (username VARCHAR(150) PRIMARY KEY, password_hash VARCHAR NOT NULL)")
        connection.exec_driver_sql("INSERT INTO users (username, password_hash) VALUES (?, ?)", ("existing", hashed))
    with TestClient(create_app(database_engine=engine)) as client:
        headers = token(client, "existing", "existing test password")
        assert client.get("/auth/me", headers=headers).json()["role"] == "admin"
    with Session(engine) as session:
        user = session.get(UserRow, "existing")
        assert user.hashed_password == hashed
        assert user.is_active
    engine.dispose()


def test_concurrent_signing_key_creation(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "ROOT", tmp_path)
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    config.jwt_secret.cache_clear()
    barrier = Barrier(8)

    def create_key():
        barrier.wait()
        return config.jwt_secret()

    try:
        with ThreadPoolExecutor(max_workers=8) as executor:
            keys = list(executor.map(lambda _: create_key(), range(8)))
        assert len(set(keys)) == 1
        assert len(keys[0]) >= 32
        assert (tmp_path / ".netpulse-jwt-secret").stat().st_mode & 0o777 == 0o600
        assert list(tmp_path.iterdir()) == [tmp_path / ".netpulse-jwt-secret"]
    finally:
        config.jwt_secret.cache_clear()
