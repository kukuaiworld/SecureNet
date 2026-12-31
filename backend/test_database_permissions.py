"""PostgreSQL 3-role least-privilege permission hardening tests (Task 04B).

Runs when SENTINEL_PG_APP_URL points to the runtime (sentinel_app) role.
Optionally checks object ownership using SENTINEL_PG_MIGRATE_URL.
"""
import os

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import ProgrammingError

APP_URL = os.getenv("SENTINEL_PG_APP_URL", "")
MIGRATE_URL = os.getenv("SENTINEL_PG_MIGRATE_URL", "")


@pytest.mark.skipif(not APP_URL, reason="SENTINEL_PG_APP_URL not configured")
def test_runtime_role_is_dml_only_and_cannot_modify_schema_or_alembic_version():
    engine = create_engine(APP_URL, hide_parameters=True)
    try:
        with engine.connect() as c:
            role = c.execute(text(
                "SELECT current_user, r.rolsuper, r.rolcreatedb, r.rolcreaterole, "
                "has_schema_privilege(current_user, 'public', 'CREATE') "
                "FROM pg_roles r WHERE r.rolname = current_user"
            )).one()
            assert role[1] is False, f"Runtime role must not be superuser: {role}"
            assert role[2] is False, f"Runtime role must not have CREATEDB: {role}"
            assert role[3] is False, f"Runtime role must not have CREATEROLE: {role}"
            assert role[4] is False, f"Runtime role must not have CREATE on public schema: {role}"

            # Runtime role CAN read alembic_version
            rev = c.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            assert rev == "0003_device_baselines"

        # Verify DDL and alembic_version mutations are denied
        for stmt in (
            "CREATE TABLE unauthorized_ddl_probe (id TEXT)",
            "ALTER TABLE events ADD COLUMN unauthorized_col TEXT",
            "DROP TABLE audit",
            "UPDATE alembic_version SET version_num = '0001_baseline'",
            "DELETE FROM alembic_version",
            "INSERT INTO alembic_version (version_num) VALUES ('fake')",
        ):
            with pytest.raises(ProgrammingError):
                with engine.begin() as c:
                    c.execute(text(stmt))

        # Verify DML on application tables still works (rolled back)
        conn = engine.connect()
        trans = conn.begin()
        try:
            conn.execute(text(
                "INSERT INTO audit (id, ts, who, action, target, note) "
                "VALUES ('perm-probe-1', 1.0, 'system', 'probe', 'none', 'rollback')"
            ))
            cnt = conn.execute(text("SELECT COUNT(*) FROM audit WHERE id = 'perm-probe-1'")).scalar_one()
            assert cnt == 1
        finally:
            trans.rollback()
            conn.close()
    finally:
        engine.dispose()


@pytest.mark.skipif(not (APP_URL and MIGRATE_URL), reason="SENTINEL_PG_APP_URL and SENTINEL_PG_MIGRATE_URL required")
def test_migration_role_owns_schema_without_superuser():
    eng = create_engine(MIGRATE_URL, hide_parameters=True)
    try:
        with eng.connect() as c:
            role = c.execute(text(
                "SELECT current_user, r.rolsuper, r.rolcreatedb, r.rolcreaterole "
                "FROM pg_roles r WHERE r.rolname = current_user"
            )).one()
            assert role[1] is False and role[2] is False and role[3] is False, role
            owners = dict(c.execute(text(
                "SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'public'"
            )).all())
            assert "alembic_version" in owners
            for tbl in ("events", "jobs", "incidents", "audit", "labels", "models", "model_bytes", "alembic_version"):
                assert owners[tbl] == role[0], f"Expected {role[0]} to own {tbl}, got {owners.get(tbl)}"
    finally:
        eng.dispose()
