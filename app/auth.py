import hashlib
import os
import secrets
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from pwdlib import PasswordHash
from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.db.models import LoginSessionRow, UserRow

router = APIRouter(prefix="/auth", tags=["authentication"])
password_hash = PasswordHash.recommended()
COOKIE = "netpulse_session"
SESSION_SECONDS = 8 * 60 * 60


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=150)
    password: str = Field(min_length=1, max_length=1024)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def require_csrf_header(request: Request) -> None:
    if request.headers.get("X-NetPulse-Request") != "1":
        raise HTTPException(status_code=403, detail="Missing request protection header")


def require_auth(request: Request) -> str:
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        require_csrf_header(request)
    token = request.cookies.get(COOKIE)
    if not token or len(token) > 256:
        raise HTTPException(status_code=401, detail="Authentication required")
    with Session(request.app.state.database_engine) as session:
        login = session.get(LoginSessionRow, _token_hash(token))
        if login is None or login.expires_at <= time.time():
            raise HTTPException(status_code=401, detail="Authentication required")
        return login.username


@router.post("/login", dependencies=[Depends(require_csrf_header)])
def login(payload: LoginRequest, request: Request, response: Response) -> dict[str, str]:
    with Session(request.app.state.database_engine) as session:
        user = session.get(UserRow, payload.username)
        if user is None or not password_hash.verify(payload.password, user.password_hash):
            raise HTTPException(status_code=401, detail="Invalid username or password")
        token = secrets.token_urlsafe(32)
        session.execute(delete(LoginSessionRow).where(LoginSessionRow.expires_at <= int(time.time())))
        session.add(LoginSessionRow(
            token_hash=_token_hash(token),
            username=user.username,
            expires_at=int(time.time()) + SESSION_SECONDS,
        ))
        session.commit()
    response.set_cookie(
        COOKIE, token, max_age=SESSION_SECONDS, httponly=True, samesite="strict",
        secure=os.environ.get("NETPULSE_SECURE_COOKIE") == "1",
    )
    response.headers["Cache-Control"] = "no-store"
    return {"username": payload.username}


@router.get("/session")
def current_session(username: str = Depends(require_auth)) -> dict[str, str]:
    return {"username": username}


@router.post("/logout")
def logout(request: Request, response: Response, _username: str = Depends(require_auth)) -> dict[str, str]:
    token = request.cookies[COOKIE]
    with Session(request.app.state.database_engine) as session:
        session.execute(delete(LoginSessionRow).where(LoginSessionRow.token_hash == _token_hash(token)))
        session.commit()
    response.delete_cookie(COOKIE)
    response.headers["Cache-Control"] = "no-store"
    return {"detail": "Signed out"}
