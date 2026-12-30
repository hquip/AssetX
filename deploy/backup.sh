#!/usr/bin/env bash
set -euo pipefail
directory=/data/assetx-postgres-backups
install -d -m 700 "$directory"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
backup="$directory/assetx-$stamp.dump"
umask 077
docker exec assetx-postgres pg_dump -U assetx -d assetx -Fc > "$backup.partial"
docker exec -i assetx-postgres pg_restore --list < "$backup.partial" > /dev/null
docker exec -i assetx-postgres pg_restore --file=/dev/null < "$backup.partial"
mv "$backup.partial" "$backup"
sha256sum "$backup" > "$backup.sha256"
find "$directory" -maxdepth 1 -type f -name 'assetx-*.dump*' -mtime +14 -delete
echo "backup=$backup"
