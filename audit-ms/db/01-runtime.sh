#!/bin/sh
(
set -eu
psql --no-psqlrc --set=ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv app_password AUDIT_DB_APP_PASSWORD
\getenv migration_password AUDIT_DB_MIGRATION_PASSWORD
BEGIN;
CREATE ROLE audit_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD :'app_password';
CREATE ROLE audit_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD :'migration_password';
REVOKE ALL ON DATABASE audit_db FROM PUBLIC;
GRANT CONNECT ON DATABASE audit_db TO audit_app, audit_migrator;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO audit_app;
GRANT USAGE, CREATE ON SCHEMA public TO audit_migrator;
COMMIT;
SQL
)
