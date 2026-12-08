import os

from sqlalchemy.orm import Session

from app.config import ROOT
from app.db.database import Base, engine
from app.db.migrations import migrate_legacy_users
from app.db.models import UserRow
from app.security import password_hash


def seed_users(session: Session, admin_password: str, viewer_password: str) -> tuple[int, int]:
    if any(not 12 <= len(value) <= 1024 for value in (admin_password, viewer_password)):
        raise ValueError("Demo passwords must contain 12-1024 characters")
    created = 0
    for username, role, password in (
        ("admin", "admin", admin_password),
        ("viewer", "viewer", viewer_password),
    ):
        if session.get(UserRow, username) is None:
            session.add(UserRow(
                username=username, role=role, hashed_password=password_hash.hash(password),
            ))
            created += 1
    session.flush()
    return created, 2 - created


def main() -> None:
    admin_password = os.environ.get("DEMO_ADMIN_PASSWORD", "")
    viewer_password = os.environ.get("DEMO_VIEWER_PASSWORD", "")
    if not admin_password or not viewer_password:
        raise ValueError(f"Set DEMO_ADMIN_PASSWORD and DEMO_VIEWER_PASSWORD locally in {ROOT / '.env'}")
    migrate_legacy_users(engine)
    Base.metadata.create_all(bind=engine)
    with Session(engine) as session:
        created, existing = seed_users(session, admin_password, viewer_password)
        session.commit()
    print(f"Created: {created}; existing: {existing}")


if __name__ == "__main__":
    main()
