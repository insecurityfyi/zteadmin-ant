#!/usr/bin/env bash
# Nightly VisCon1 database backup, run by linkwatch-backup.timer as the deploy user (or by hand):
#   ~/zteadmin-ant/deploy/backup-db.sh
# Writes ~/backups/linkwatch-<weekday>.dump (pg_dump -Fc), so the last 7 days are kept.
# Restore one:  podman exec -i linkwatch-db pg_restore -U linkwatch -d linkwatch --clean --if-exists < ~/backups/linkwatch-Mon.dump
# These stay on the same server: copy them somewhere else now and then (scp, or your NAS's backup task).
set -euo pipefail
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
DIR="${LW_BACKUP_DIR:-$HOME/backups}"
mkdir -p "$DIR"; chmod 700 "$DIR"
umask 077
OUT="$DIR/linkwatch-$(date +%a).dump"
podman exec linkwatch-db pg_dump -U linkwatch -d linkwatch -Fc > "$OUT.tmp"
mv "$OUT.tmp" "$OUT"
echo "Backed up to $OUT ($(du -h "$OUT" | cut -f1))"
