import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.db.models import UserRow
from app.schemas import UserResponse
from app.security import decode_access_token

bearer = HTTPBearer(auto_error=False)


def unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
) -> UserResponse:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise unauthorized()
    try:
        username = decode_access_token(credentials.credentials)
    except jwt.InvalidTokenError:
        raise unauthorized() from None
    with Session(request.app.state.database_engine) as session:
        user = session.get(UserRow, username)
        if user is None or not user.is_active:
            raise unauthorized()
        return UserResponse.model_validate(user)


def require_admin(user: UserResponse = Depends(get_current_user)) -> UserResponse:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin permission required")
    return user
