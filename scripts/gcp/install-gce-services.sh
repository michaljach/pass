#!/usr/bin/env bash

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: run as root (sudo)" >&2
  exit 1
fi

if ! id -u pass >/dev/null 2>&1; then
  useradd --system --create-home --home-dir /home/pass --shell /usr/sbin/nologin pass
fi

install -d -o pass -g pass -m 0755 /opt/pass
install -d -o root -g root -m 0755 /etc/pass

if [[ ! -x /usr/local/bin/cloud-sql-proxy ]]; then
  curl -fsSL "https://storage.googleapis.com/cloud-sql-connectors/cloud-sql-proxy/v2.14.2/cloud-sql-proxy.linux.amd64" -o /usr/local/bin/cloud-sql-proxy
  chmod +x /usr/local/bin/cloud-sql-proxy
fi

install -m 0644 infra/gcp/systemd/cloud-sql-proxy.service /etc/systemd/system/cloud-sql-proxy.service
install -m 0644 infra/gcp/systemd/pass-api.service /etc/systemd/system/pass-api.service

if [[ ! -f /etc/pass/cloud-sql-proxy.env ]]; then
  install -m 0640 infra/gcp/env/cloud-sql-proxy.env.example /etc/pass/cloud-sql-proxy.env
fi

if [[ ! -f /etc/pass/pass-api.env ]]; then
  install -m 0640 infra/gcp/env/pass-api.env.example /etc/pass/pass-api.env
fi

chown root:pass /etc/pass/cloud-sql-proxy.env /etc/pass/pass-api.env

systemctl daemon-reload

echo "Installed systemd units."
echo "Next: edit /etc/pass/cloud-sql-proxy.env and /etc/pass/pass-api.env"
echo "Then run:"
echo "  systemctl enable --now cloud-sql-proxy"
echo "  systemctl enable --now pass-api"
