"""Alembic environment wired to Sentinel IDS db.database_url() without exposing credentials."""
import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine, pool

import db

config = context.config
if config.config_file_name is not None and not config.attributes.get("skip_logging_config"):
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = db.meta


def _resolve_url():
    conn = config.attributes.get("connection")
    if conn is not None:
        return None
    raw = os.getenv("DATABASE_URL")
    if not raw:
        raise RuntimeError("DATABASE_URL must be set to run Alembic migrations")
    return db.database_url(raw)


def run_migrations_offline():
    url = _resolve_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    provided = config.attributes.get("connection")
    if provided is not None:
        context.configure(
            connection=provided,
            target_metadata=target_metadata,
            render_as_batch=(provided.dialect.name == "sqlite"),
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()
        return

    url = _resolve_url()
    connect_args = {}
    if url.drivername.startswith("postgresql"):
        connect_args["connect_timeout"] = max(1, int(os.getenv("DB_CONNECT_TIMEOUT", "10")))
        if db.hosted:
            connect_args["prepare_threshold"] = None
    engine = create_engine(url, poolclass=pool.NullPool, hide_parameters=True, connect_args=connect_args)
    try:
        with engine.connect() as connection:
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                render_as_batch=(connection.dialect.name == "sqlite"),
                compare_type=True,
            )
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
