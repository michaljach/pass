#!/usr/bin/env bash

set -euo pipefail

DB_NAME="${DB_NAME:-pass}"
DB_USER="${DB_USER:-pass_app}"
DB_PASS="${DB_PASS:?DB_PASS is required}"

export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y postgresql postgresql-contrib

systemctl enable postgresql
systemctl start postgresql

sudo -u postgres psql -v ON_ERROR_STOP=1 <<SQL
DO
\$\$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${DB_USER}') THEN
    CREATE ROLE ${DB_USER} LOGIN PASSWORD '${DB_PASS}';
  ELSE
    ALTER ROLE ${DB_USER} WITH LOGIN PASSWORD '${DB_PASS}';
  END IF;
END
\$\$;
SQL

sudo -u postgres psql -v ON_ERROR_STOP=1 <<SQL
SELECT format('CREATE DATABASE %I OWNER %I', '${DB_NAME}', '${DB_USER}')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = '${DB_NAME}')
\gexec
SQL

PG_MAIN_DIR="$(ls -d /etc/postgresql/*/main 2>/dev/null | head -n 1 || true)"
if [[ -n "${PG_MAIN_DIR}" ]]; then
  PG_CONF="${PG_MAIN_DIR}/postgresql.conf"
  HBA_CONF="${PG_MAIN_DIR}/pg_hba.conf"

  sed -i "s/^#listen_addresses =.*/listen_addresses = 'localhost'/" "${PG_CONF}"
  cp "${HBA_CONF}" "${HBA_CONF}.bak"
  cat > "${HBA_CONF}" <<'EOF'
local   all             postgres                                peer
local   all             all                                     scram-sha-256
host    all             all             127.0.0.1/32            scram-sha-256
host    all             all             ::1/128                 scram-sha-256
EOF
fi

systemctl restart postgresql
