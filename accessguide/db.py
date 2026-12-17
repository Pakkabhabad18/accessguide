"""Database setup. SQLite by default; any SQLAlchemy URL works."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from accessguide.model.schema import Base


def make_engine(db: str | Path) -> Engine:
    """Create an engine. A plain path becomes a SQLite file; ":memory:" is
    an in memory database (used by tests); anything with "://" is a URL."""
    db = str(db)
    if "://" in db:
        url = db
    elif db == ":memory:":
        url = "sqlite://"
    else:
        Path(db).parent.mkdir(parents=True, exist_ok=True)
        url = f"sqlite:///{db}"
    engine = create_engine(url)

    if url.startswith("sqlite"):
        # SQLite ignores foreign keys unless asked, so turn them on.
        @event.listens_for(engine, "connect")
        def _fk_on(dbapi_conn, _record):  # pragma: no cover (trivial)
            dbapi_conn.execute("PRAGMA foreign_keys=ON")

    return engine


def init_db(engine: Engine) -> None:
    """Create all tables if they do not exist."""
    Base.metadata.create_all(engine)


def session_factory(engine: Engine) -> sessionmaker[Session]:
    """Sessions that keep objects usable after commit."""
    return sessionmaker(bind=engine, expire_on_commit=False)
