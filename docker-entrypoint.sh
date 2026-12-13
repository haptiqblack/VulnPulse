#!/bin/sh
set -eu
umask 077

DATA_DIR="${DATA_DIR:-/data}"
PORT="${PORT:-8080}"
PUID="${PUID:-1000}"
PGID="${PGID:-1000}"
LOG_LEVEL="${LOG_LEVEL:-info}"
FORWARDED_ALLOW_IPS="${FORWARDED_ALLOW_IPS:-127.0.0.1}"

# Image runs as non-root appuser (1000:1000) by default (or via Compose user: "${PUID}:${PGID}").
# When launched explicitly with --user 0, adjust ownership on DATA_DIR and drop privileges via setpriv.
if [ "$(id -u)" = "0" ]; then
  if [ "$PGID" != "1000" ]; then
    groupmod -o -g "$PGID" appuser 2>/dev/null || true
  fi
  if [ "$PUID" != "1000" ]; then
    usermod -o -u "$PUID" appuser 2>/dev/null || true
  fi
  mkdir -p "$DATA_DIR"
  chown -R "${PUID}:${PGID}" "$DATA_DIR"
  exec setpriv --reuid="$PUID" --regid="$PGID" --clear-groups \
    /opt/venv/bin/uvicorn app.main:app \
    --host 0.0.0.0 \
    --port "$PORT" \
    --log-level "$LOG_LEVEL" \
    --proxy-headers \
    --forwarded-allow-ips "$FORWARDED_ALLOW_IPS" \
    --no-access-log
fi

mkdir -p "$DATA_DIR"
exec /opt/venv/bin/uvicorn app.main:app \
  --host 0.0.0.0 \
  --port "$PORT" \
  --log-level "$LOG_LEVEL" \
  --proxy-headers \
  --forwarded-allow-ips "$FORWARDED_ALLOW_IPS" \
  --no-access-log
