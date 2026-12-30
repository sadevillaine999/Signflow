from __future__ import annotations

from pathlib import Path
from typing import Any, Final

from alembic import command
from alembic.config import Config
from sqlalchemy import event, text
from sqlalchemy.engine import Connection, Engine

_BUSY_TIMEOUT_MS: Final[int] = 30_000
_WRITE_PREFIXES: Final[tuple[str, ...]] = (
    "INSERT",
    "UPDATE",
    "DELETE",
    "REPLACE",
    "CREATE",
    "ALTER",
    "DROP",
    "VACUUM",
    "REINDEX",
    "ATTACH",
    "DETACH",
)
_NO_TX_PREFIXES: Final[tuple[str, ...]] = (
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "RELEASE",
    "PRAGMA",
)
_INDEX_STATEMENTS: Final[tuple[str, ...]] = (
    "CREATE INDEX IF NOT EXISTS ix_signed_builds_build_id_id "
    "ON signed_builds(build_id, id DESC)",
    "CREATE INDEX IF NOT EXISTS ix_installations_build_id "
    "ON installations(build_id)",
)


def _leading_sql_keyword(statement: str) -> str:
    s = statement.lstrip()
    while True:
        if s.startswith("--"):
            nl = s.find("\n")
            s = "" if nl == -1 else s[nl + 1 :].lstrip()
        elif s.startswith("/*"):
            end = s.find("*/")
            s = "" if end == -1 else s[end + 2 :].lstrip()
        else:
            break
    word = s.split(None, 1)[0] if s else ""
    return word.rstrip(";(").upper()


def _on_sqlite_connect(dbapi_conn: Any, _connection_record: Any) -> None:
    dbapi_conn.isolation_level = None
    cursor = dbapi_conn.cursor()
    try:
        cursor.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
        cursor.execute("PRAGMA foreign_keys = ON")
        cursor.execute("PRAGMA journal_mode = WAL")
        cursor.execute("PRAGMA synchronous = NORMAL")
    finally:
        cursor.close()


def _on_sqlite_begin(conn: Connection) -> None:
    conn.info["sf_tx_pending"] = True


def _on_sqlite_before_cursor_execute(
    conn: Connection,
    cursor: Any,
    statement: str,
    _parameters: Any,
    _context: Any,
    _executemany: bool,
) -> None:
    if not conn.info.pop("sf_tx_pending", False):
        return
    raw_conn = getattr(cursor, "connection", None)
    if raw_conn is None or getattr(raw_conn, "in_transaction", False):
        return
    keyword = _leading_sql_keyword(statement)
    if not keyword or keyword in _NO_TX_PREFIXES:
        return
    if keyword in _WRITE_PREFIXES:
        cursor.execute("BEGIN IMMEDIATE")
    else:
        cursor.execute("BEGIN")


def configure_sqlite_engine(engine: Engine) -> None:
    """Attach SQLite PRAGMA and transactional DDL listeners once per engine."""
    if engine.dialect.name != "sqlite":
        return
    if not event.contains(engine, "connect", _on_sqlite_connect):
        event.listen(engine, "connect", _on_sqlite_connect)
    if not event.contains(engine, "begin", _on_sqlite_begin):
        event.listen(engine, "begin", _on_sqlite_begin)
    if not event.contains(
        engine, "before_cursor_execute", _on_sqlite_before_cursor_execute
    ):
        event.listen(
            engine, "before_cursor_execute", _on_sqlite_before_cursor_execute
        )


def migrate(engine: Engine) -> None:
    """Upgrade the SQLite schema to head and ensure lookup indexes exist."""
    config = Config()
    script_location = str(Path(__file__).with_name("migrations")).replace("%", "%%")
    config.set_main_option("script_location", script_location)
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
        for statement in _INDEX_STATEMENTS:
            connection.execute(text(statement))
