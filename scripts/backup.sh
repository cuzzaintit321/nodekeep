#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p nodekeep-backups
stamp=$(date -u +%Y%m%dT%H%M%SZ)
target="nodekeep-backups/nodekeep-${stamp}.sqlite3"

cleanup() {
  docker compose exec -T operator rm -f /data/backup.sqlite3 >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker compose exec -T operator python -c 'import sqlite3;src=sqlite3.connect("/data/nodekeep.sqlite3");dest=sqlite3.connect("/data/backup.sqlite3");src.backup(dest);dest.close();src.close()'
docker compose cp operator:/data/backup.sqlite3 "$target"
chmod 600 "$target"
echo "Saved $target"
