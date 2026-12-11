#!/usr/bin/env sh
# Create persistent folders owned by the container user (UID/GID 10001).
# Run once from the repository root before `docker compose up -d`.
set -eu
APP_UID="${APP_UID:-10001}"
APP_GID="${APP_GID:-10001}"
mkdir -p data logs
if [ "$(id -u)" -eq 0 ]; then
  chown -R "$APP_UID:$APP_GID" data logs
else
  sudo chown -R "$APP_UID:$APP_GID" data logs
fi
chmod 750 data logs
[ -f .env ] || { cp .env.example .env; chmod 600 .env; echo "Created .env from .env.example - fill it in."; }
echo "data/ and logs/ ready (owner $APP_UID:$APP_GID)."
