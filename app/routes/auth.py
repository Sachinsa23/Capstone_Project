from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app.auth import get_current_user, unauthorized
from app.db.models import UserRow
from app.schemas import LoginRequest, TokenResponse, UserResponse
from app.security import DUMMY_HASH, create_access_token, verify_password

router = APIRouter(prefix="/auth", tags=["authentication"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, response: Response) -> TokenResponse:
    with Session(request.app.state.database_engine) as session:
        user = session.get(UserRow, payload.username)
        valid = verify_password(payload.password, user.hashed_password if user else DUMMY_HASH)
        if not user or not user.is_active or not valid:
            raise unauthorized()
    response.headers["Cache-Control"] = "no-store"
    return TokenResponse(access_token=create_access_token(payload.username))


@router.get("/me", response_model=UserResponse)
def profile(user: UserResponse = Depends(get_current_user)) -> UserResponse:
    return user
