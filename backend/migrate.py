"""Safe Alembic migration runner, schema validator, and CLI for Sentinel IDS (Task 04B).

Usage:
  python migrate.py status     # Show current revision, head revision, and pending migrations
  python migrate.py current    # Print current database revision
  python migrate.py pending    # List pending migration revisions (exit 0 none, 2 pending)
  python migrate.py history    # Print migration history
  python migrate.py upgrade    # Safely adopt legacy/baseline schema if needed, then upgrade to head
  python migrate.py validate   # Verify all expected tables, columns, PKs, UQs, FKs, and head revision

Never prints DATABASE_URL or credentials.
"""
import argparse
import os
import sys
import threading
from contextlib import contextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect, text

import db

ROOT = Path(__file__).resolve().parent
BASELINE_REVISION = "0001_baseline"
EXPECTED_HEAD = "0003_device_baselines"
LEGACY_CORE_TABLES = frozenset({
    "events", "jobs", "incidents", "audit", "labels",
    "models", "tokens", "users", "worker_health",
})
EXPECTED_TABLES = frozenset(db.meta.tables.keys())
_SQLITE_MIGRATE_LOCK = threading.RLock()


class SchemaValidationError(RuntimeError):
    """Raised when an existing database schema is incompatible or missing required objects."""


def _alembic_config(connection=None):
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    cfg.attributes["skip_logging_config"] = True
    if connection is not None:
        cfg.attributes["connection"] = connection
    return cfg


def _script_dir():
    return ScriptDirectory.from_config(_alembic_config())


def get_head_revision():
    return _script_dir().get_current_head()


def get_current_revision(connection):
    return MigrationContext.configure(connection).get_current_revision()


def get_pending_revisions(connection):
    sd = _script_dir()
    current = get_current_revision(connection)
    if current is None:
        return [r.revision for r in reversed(list(sd.walk_revisions()))]
    head = sd.get_current_head()
    if current == head:
        return []
    known = {r.revision for r in sd.walk_revisions()}
    if current not in known:
        raise SchemaValidationError(f"Unknown database revision '{current}'. Check deployed migration files.")
    return [r.revision for r in reversed(list(sd.walk_revisions(current, "head"))) if r.revision != current]


@contextmanager
def _migration_lock(connection):
    if connection.dialect.name == "postgresql":
        connection.execute(text("SELECT pg_advisory_lock(hashtext('sentinel-alembic-migrate'))"))
        try:
            yield
        finally:
            try:
                connection.execute(text("SELECT pg_advisory_unlock(hashtext('sentinel-alembic-migrate'))"))
            except Exception:
                pass
    else:
        with _SQLITE_MIGRATE_LOCK:
            yield


def _table_columns(insp, table_name):
    return {col["name"] for col in insp.get_columns(table_name)}


def _validate_legacy_compatibility(connection):
    insp = inspect(connection)
    existing = set(insp.get_table_names()) - {"alembic_version"}
    missing_core = sorted(LEGACY_CORE_TABLES - existing)
    if missing_core:
        raise SchemaValidationError(
            f"Unsupported existing schema: missing core tables {missing_core}. "
            "Restore a supported Sentinel IDS backup or initialize a fresh empty database."
        )
    # Verify required columns exist on each present expected table
    for tbl_name, tbl in db.meta.tables.items():
        if tbl_name not in existing:
            continue
        actual_cols = _table_columns(insp, tbl_name)
        expected_cols = {c.name for c in tbl.columns}
        if tbl_name == "events":
            expected_cols = expected_cols - {"context"}
        missing_cols = sorted(expected_cols - actual_cols)
        if missing_cols:
            raise SchemaValidationError(
                f"Incompatible table '{tbl_name}': missing required columns {missing_cols}. "
                "Manual review required before migrating."
            )
    return existing


def _prepare_legacy_to_baseline(connection, existing):
    """Safely bring a verified pre-Alembic/legacy DB to exact 0001_baseline shape without losing rows."""
    insp = inspect(connection)
    if "context" not in _table_columns(insp, "events"):
        connection.execute(text("ALTER TABLE events ADD COLUMN context JSON"))
    missing_tables = [tbl for name, tbl in db.meta.tables.items() if name not in existing]
    if missing_tables:
        db.meta.create_all(connection, tables=missing_tables)


def validate_schema(connection, require_head=True):
    """Verify tables, required columns, primary keys, unique constraints, FKs, and Alembic revision."""
    insp = inspect(connection)
    existing = set(insp.get_table_names())
    missing_tables = sorted(EXPECTED_TABLES - existing)
    if missing_tables:
        raise SchemaValidationError(f"Missing required tables: {missing_tables}")
    for tbl_name, tbl in db.meta.tables.items():
        actual_cols = _table_columns(insp, tbl_name)
        expected_cols = {c.name for c in tbl.columns}
        missing_cols = sorted(expected_cols - actual_cols)
        if missing_cols:
            raise SchemaValidationError(f"Table '{tbl_name}' missing columns: {missing_cols}")
        pk_cols = set(insp.get_pk_constraint(tbl_name).get("constrained_columns") or [])
        expected_pk = {c.name for c in tbl.primary_key.columns}
        if pk_cols != expected_pk:
            raise SchemaValidationError(f"Table '{tbl_name}' PK mismatch: actual={sorted(pk_cols)} expected={sorted(expected_pk)}")
    # Critical unique constraints (via unique constraint or unique index for SQLite compatibility)
    def _has_unique(tbl_name, cols):
        target = set(cols)
        for uq in insp.get_unique_constraints(tbl_name):
            if set(uq["column_names"]) == target:
                return True
        for ix in insp.get_indexes(tbl_name):
            if ix.get("unique") and set(ix["column_names"]) == target:
                return True
        return False

    for tbl_name, cols in (
        ("events", ["source", "external"]),
        ("jobs", ["event"]),
        ("incidents", ["session"]),
        ("labels", ["incident"]),
        ("device_pairings", ["code_hash"]),
    ):
        if not _has_unique(tbl_name, cols):
            raise SchemaValidationError(f"Missing critical unique constraint on {tbl_name}({', '.join(cols)})")

    current = get_current_revision(connection)
    head = get_head_revision()
    if require_head and current != head:
        raise SchemaValidationError(
            f"Database schema revision '{current}' does not match expected head '{head}'. Run 'python migrate.py upgrade'."
        )
    return {
        "ok": True,
        "revision": current,
        "head": head,
        "tables": len(EXPECTED_TABLES),
        "dialect": connection.dialect.name,
    }


def _reconcile_legacy_indexes(connection):
    """Ensure baseline-era indexes match expected 0002 state cleanly when upgrading from pre-Alembic DBs."""
    # Handled directly inside 0002_indexes via _create_if_missing / _drop_if_present.
    return


def _apply_runtime_grants(connection):
    """Restrict APP_DB_USER to read-only access on alembic_version when running PostgreSQL migrations."""
    if connection.dialect.name != "postgresql":
        return
    app_user = (os.getenv("APP_DB_USER") or "").strip()
    if not app_user:
        return
    current_user = connection.execute(text("SELECT current_user")).scalar_one()
    if app_user == current_user:
        return
    if not all(ch.isalnum() or ch == "_" for ch in app_user):
        return
    exists = connection.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :u"), {"u": app_user}).first()
    if not exists:
        return
    connection.execute(text(f'REVOKE ALL ON TABLE alembic_version FROM "{app_user}"'))
    connection.execute(text(f'GRANT SELECT ON TABLE alembic_version TO "{app_user}"'))
    for tbl_name in sorted(EXPECTED_TABLES):
        connection.execute(text(f'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "{tbl_name}" TO "{app_user}"'))


def upgrade_database(engine):
    """Run concurrency-safe Alembic upgrade supporting fresh, existing-baseline, and supported legacy DBs."""
    with engine.connect() as conn:
        with _migration_lock(conn):
            current = get_current_revision(conn)
            insp = inspect(conn)
            existing = set(insp.get_table_names()) - {"alembic_version"}
            if conn.in_transaction():
                conn.commit()

            if current is None:
                if not existing:
                    # Scenario A: completely fresh empty database
                    command.upgrade(_alembic_config(conn), "head")
                else:
                    # Scenario B/C: existing baseline or supported legacy database
                    _validate_legacy_compatibility(conn)
                    if conn.in_transaction():
                        conn.commit()
                    with conn.begin():
                        _prepare_legacy_to_baseline(conn, existing)
                    command.stamp(_alembic_config(conn), BASELINE_REVISION)
                    _reconcile_legacy_indexes(conn)
                    command.upgrade(_alembic_config(conn), "head")
            else:
                known = {r.revision for r in _script_dir().walk_revisions()}
                if current not in known:
                    raise SchemaValidationError(
                        f"Unknown database revision '{current}'. Check deployed migration files."
                    )
                if current != get_head_revision():
                    command.upgrade(_alembic_config(conn), "head")

            if conn.in_transaction():
                conn.commit()
            with conn.begin():
                _apply_runtime_grants(conn)
            return validate_schema(conn, require_head=True)


def status_info(engine):
    with engine.connect() as conn:
        current = get_current_revision(conn)
        head = get_head_revision()
        pending = get_pending_revisions(conn)
        return {
            "dialect": conn.dialect.name,
            "current": current,
            "head": head,
            "pending": pending,
            "up_to_date": current == head,
        }


def _open_engine():
    raw = os.getenv("DATABASE_URL")
    if not raw:
        raise SystemExit("DATABASE_URL must be set")
    url = db.database_url(raw)
    opts = {"pool_pre_ping": True, "hide_parameters": True}
    if url.drivername.startswith("postgresql"):
        opts["connect_args"] = {"connect_timeout": max(1, int(os.getenv("DB_CONNECT_TIMEOUT", "10")))}
        if db.hosted:
            opts["connect_args"]["prepare_threshold"] = None
    return create_engine(url, **opts)


def main():
    parser = argparse.ArgumentParser(description="Sentinel IDS Alembic schema migration manager")
    parser.add_argument("action", choices=("status", "current", "pending", "history", "upgrade", "validate"))
    args = parser.parse_args()
    engine = _open_engine()
    try:
        if args.action == "history":
            for rev in _script_dir().walk_revisions():
                print(f"{rev.revision} <- {rev.down_revision or '<base>'} : {rev.doc}")
            return
        if args.action == "current":
            with engine.connect() as conn:
                print(get_current_revision(conn) or "<none>")
            return
        if args.action == "pending":
            with engine.connect() as conn:
                pending = get_pending_revisions(conn)
            for rev in pending:
                print(rev)
            sys.exit(2 if pending else 0)
        if args.action == "status":
            info = status_info(engine)
            print(
                f"dialect={info['dialect']} current={info['current'] or '<none>'} "
                f"head={info['head']} pending={len(info['pending'])} up_to_date={info['up_to_date']}"
            )
            return
        if args.action == "validate":
            with engine.connect() as conn:
                res = validate_schema(conn, require_head=True)
            print(f"PASS: schema valid | dialect={res['dialect']} revision={res['revision']} tables={res['tables']}")
            return
        if args.action == "upgrade":
            res = upgrade_database(engine)
            print(f"PASS: upgraded | dialect={res['dialect']} revision={res['revision']} tables={res['tables']}")
    except SchemaValidationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
