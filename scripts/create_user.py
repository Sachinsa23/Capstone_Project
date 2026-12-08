from getpass import getpass
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy.orm import Session

from app.security import password_hash
from app.db.database import Base, engine
from app.db.migrations import migrate_legacy_users
from app.db.models import UserRow


def main() -> None:
    username = input("Username: ").strip()
    if not username or len(username) > 150:
        raise ValueError("Username must contain 1-150 characters")
    role = input("Role (admin/viewer): ").strip()
    if role not in {"admin", "viewer"}:
        raise ValueError("Role must be admin or viewer")
    password = getpass("Password: ")
    if not 12 <= len(password) <= 1024:
        raise ValueError("Password must contain 12-1024 characters")
    if password != getpass("Confirm password: "):
        raise ValueError("Passwords do not match")
    migrate_legacy_users(engine)
    Base.metadata.create_all(bind=engine)
    with Session(engine) as session:
        if session.get(UserRow, username) is not None:
            raise ValueError("Username already exists")
        session.add(UserRow(username=username, role=role, hashed_password=password_hash.hash(password)))
        session.commit()
    print("Account created.")


if __name__ == "__main__":
    main()
