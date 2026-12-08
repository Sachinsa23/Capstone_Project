from sqlalchemy import inspect
from sqlalchemy.engine import Engine


def migrate_legacy_users(engine: Engine) -> None:
    """Upgrade the previous local session-auth user table without losing accounts."""
    if engine.dialect.name != "sqlite":
        raise RuntimeError("The user migration supports SQLite only")
    with engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        try:
            inspector = inspect(connection)
            if "users" in inspector.get_table_names():
                columns = {column["name"] for column in inspector.get_columns("users")}
                legacy = {"username", "password_hash"}
                current = {"username", "hashed_password", "role", "is_active", "created_at"}
                if columns == legacy:
                    connection.exec_driver_sql(
                        "ALTER TABLE users RENAME COLUMN password_hash TO hashed_password"
                    )
                    connection.exec_driver_sql(
                        "ALTER TABLE users ADD COLUMN role VARCHAR(10) NOT NULL "
                        "DEFAULT 'admin' CHECK (role IN ('admin', 'viewer'))"
                    )
                    connection.exec_driver_sql(
                        "ALTER TABLE users ADD COLUMN is_active BOOLEAN NOT NULL DEFAULT 1"
                    )
                    connection.exec_driver_sql(
                        "ALTER TABLE users ADD COLUMN created_at DATETIME NOT NULL "
                        "DEFAULT '1970-01-01 00:00:00'"
                    )
                    connection.exec_driver_sql("UPDATE users SET created_at = CURRENT_TIMESTAMP")
                    connection.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_users_username ON users (username)")
                elif not current.issubset(columns):
                    raise RuntimeError("Unrecognized users table schema; migration stopped")
            connection.commit()
        except Exception:
            connection.rollback()
            raise
