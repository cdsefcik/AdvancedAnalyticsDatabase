#!/usr/bin/env bash
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo 'Run with sudo'; exit 1; fi
id database-server &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin database-server
install -d -o database-server -g database-server -m 0700 /var/lib/database
install -d -o database-server -g database-server -m 0700 /etc/database-server
# Development certificate, self-signed, valid for loopback IP.
if [[ ! -e /etc/database-server/server.key || ! -e /etc/database-server/server.crt ]]; then
  openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 365 \
    -keyout /etc/database-server/server.key \
    -out /etc/database-server/server.crt \
    -subj '/CN=localhost' -addext 'subjectAltName=IP:127.0.0.1,DNS:localhost'
fi
chown database-server:database-server /etc/database-server/server.{key,crt}
chmod 0600 /etc/database-server/server.key
chmod 0644 /etc/database-server/server.crt
install -o root -g root -m 0755 ./server_secure /usr/local/bin/database-server
printf 'Server installed. Run initial setup interactively:\n  sudo -u database-server /usr/local/bin/database-server\n'
printf 'Trust the public certificate on the client after verifying its fingerprint:\n  /etc/database-server/server.crt\n'
