#!/bin/sh
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL

if [ -n "${MIGRATE_DB_USER:-}" ] && [ -n "${MIGRATE_DB_PASSWORD:-}" ] && [ "${MIGRATE_DB_USER}" != "${POSTGRES_USER}" ]; then
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -v mig_user="$MIGRATE_DB_USER" -v mig_pass="$MIGRATE_DB_PASSWORD" -v db_name="$POSTGRES_DB" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L', :'mig_user', :'mig_pass')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'mig_user')
\gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', :'db_name', :'mig_user') \gexec
SELECT format('GRANT USAGE, CREATE ON SCHEMA public TO %I', :'mig_user') \gexec
SQL
fi

if [ -n "${APP_DB_USER:-}" ] && [ -n "${APP_DB_PASSWORD:-}" ] && [ "${APP_DB_USER}" != "${POSTGRES_USER}" ]; then
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -v app_user="$APP_DB_USER" -v app_pass="$APP_DB_PASSWORD" -v db_name="$POSTGRES_DB" \
    -v owner_user="${MIGRATE_DB_USER:-$POSTGRES_USER}" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L', :'app_user', :'app_pass')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user')
\gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', :'db_name', :'app_user') \gexec
SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'app_user') \gexec
SELECT format('REVOKE CREATE ON SCHEMA public FROM %I', :'app_user') \gexec
SELECT format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I', :'owner_user', :'app_user') \gexec
SELECT format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO %I', :'owner_user', :'app_user') \gexec
SQL
fi

if [ -n "${BACKUP_DB_USER:-}" ] && [ -n "${BACKUP_DB_PASSWORD:-}" ] && [ "${BACKUP_DB_USER}" != "${POSTGRES_USER}" ]; then
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -v bk_user="$BACKUP_DB_USER" -v bk_pass="$BACKUP_DB_PASSWORD" -v db_name="$POSTGRES_DB" \
    -v owner_user="${MIGRATE_DB_USER:-$POSTGRES_USER}" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L', :'bk_user', :'bk_pass')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'bk_user')
\gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', :'db_name', :'bk_user') \gexec
SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'bk_user') \gexec
SELECT format('REVOKE CREATE ON SCHEMA public FROM %I', :'bk_user') \gexec
SELECT format('GRANT SELECT ON ALL TABLES IN SCHEMA public TO %I', :'bk_user') \gexec
SELECT format('GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO %I', :'bk_user') \gexec
SELECT format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT SELECT ON TABLES TO %I', :'owner_user', :'bk_user') \gexec
SELECT format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT SELECT ON SEQUENCES TO %I', :'owner_user', :'bk_user') \gexec
SQL
fi
