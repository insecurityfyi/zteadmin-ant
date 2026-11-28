#!/usr/bin/env bash
# Load an export.sh file onto the NEW server (after bootstrap-new.sh). Run as root:
#
#   sudo bash restore.sh ~aperrego/viscon1-old-20261201-0200.tar               # rehearsal: data in, app left stopped
#   sudo bash restore.sh ~aperrego/viscon1-old-...-final.tar --force --start   # cutover: replace the rehearsal data, start
#   sudo bash restore.sh ~aperrego/viscon1-old-...-nss.tar                     # an NSS-only export (export.sh --nss-only)
#
# Options:
#   --domain vc1.perrego.net   the new name (default). LW_PUBLIC_URL is set to https://<domain>.
#   --start                    build and start the app at the commit the old server ran, turn on the timers
#   --force                    replace a database (or NSS volume) that already has data, e.g. from a rehearsal
#   --no-alias                 don't serve the old name on this server
#
# What it does: checks the file's checksums, installs the old secrets (so every stored credential still
# decrypts) and SSH keys, restores the database into a fresh linkwatch-db and checks every table's row
# count, imports the NSS volume, adds the old name's certificate and an nginx alias for the old name
# (API, pollers and NSS feeds served as before; browsers redirected to the new name), and with --start
# builds and starts the app. Running it again is safe; it stops before overwriting data unless --force.
set -euo pipefail
trap 'echo "!! restore.sh stopped at line $LINENO: $BASH_COMMAND" >&2' ERR

TAR=""
NEW_DOMAIN=vc1.perrego.net
START=0
FORCE=0
ALIAS=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) NEW_DOMAIN="$2"; shift ;;
    --start) START=1 ;;
    --force) FORCE=1 ;;
    --no-alias) ALIAS=0 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; exit 1 ;;
    *) TAR="$1" ;;
  esac
  shift
done
[[ $EUID -eq 0 ]] || { echo "Run as root (sudo)." >&2; exit 1; }
[[ -f "$TAR" ]] || { echo "Give the export file: restore.sh /path/to/viscon1-...tar" >&2; exit 1; }
HERE="$(cd "$(dirname "$0")/.." && pwd)"      # .../deploy

umask 077
WORK="$(mktemp -d /root/viscon1-restore.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
echo "==> Unpacking and checking $TAR"
tar xf "$TAR" -C "$WORK"
(cd "$WORK" && sha256sum --quiet -c SHA256SUMS) || { echo "!! Checksums don't match; copy the file again." >&2; exit 1; }
# shellcheck disable=SC1091
. "$WORK/manifest.env"
echo "    from $EXPORT_HOST at $EXPORT_TIME (final=$FINAL), commit ${COMMIT:0:12}"

U="$DEPLOY_USER"
id "$U" >/dev/null 2>&1 || { echo "!! User $U doesn't exist; run bootstrap-new.sh first." >&2; exit 1; }
HOME_DIR="$(getent passwd "$U" | cut -d: -f6)"
UIDN="$(id -u "$U")"
cd /
loginctl enable-linger "$U"
for _ in $(seq 1 20); do [[ -S "/run/user/$UIDN/bus" ]] && break; sleep 1; done
asu() { sudo -u "$U" -H env XDG_RUNTIME_DIR="/run/user/$UIDN" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UIDN/bus" "$@"; }
psql_q() { asu podman exec linkwatch-db psql -U linkwatch -d "${2:-linkwatch}" -XAtF $'\t' -v ON_ERROR_STOP=1 -c "$1"; }

nss_import() {
  [[ -f "$WORK/nss.tar" ]] || return 0
  echo "==> NSS log volume"
  asu systemctl --user stop linkwatch-web.service 2>/dev/null || true
  if asu podman volume exists linkwatch-nss; then
    used="$(asu podman volume inspect linkwatch-nss --format '{{.Mountpoint}}' | xargs -I{} find {} -mindepth 1 -maxdepth 1 | head -1)"
    if [[ -n "$used" && "$FORCE" == 0 ]]; then
      echo "!! linkwatch-nss already has data here. Add --force to replace it." >&2; exit 1
    fi
  else
    asu podman volume create linkwatch-nss >/dev/null
  fi
  asu podman volume import linkwatch-nss - < "$WORK/nss.tar"
  echo "    imported ($NSS_SIZE)"
}

if [[ "${NSS_ONLY:-0}" == 1 ]]; then
  nss_import
  echo "Done (NSS-only file)."; exit 0
fi

echo "==> 1/7 Secrets and SSH keys"
CFG="$HOME_DIR/.config/linkwatch"
if [[ -f "$CFG/linkwatch.env" ]] && ! cmp -s "$CFG/linkwatch.env" "$WORK/home/config-linkwatch/linkwatch.env"; then
  # Keep the previous copy unless it is only an earlier restore of the same server (same secret key).
  if ! grep -qxF "$(grep '^LW_SECRET_KEY=' "$WORK/home/config-linkwatch/linkwatch.env")" "$CFG/linkwatch.env"; then
    cp -a "$CFG" "$CFG.before-restore-$(date +%Y%m%d-%H%M%S)"
    echo "    Saved the secrets that were here to $CFG.before-restore-*"
  fi
fi
install -d -m 700 -o "$U" -g "$U" "$HOME_DIR/.config" "$CFG"
for f in "$WORK"/home/config-linkwatch/*; do
  install -m 600 -o "$U" -g "$U" "$f" "$CFG/$(basename "$f")"
done
sed -i -E "s#^LW_PUBLIC_URL=.*#LW_PUBLIC_URL=https://$NEW_DOMAIN#" "$CFG/linkwatch.env"
grep -q '^LW_PUBLIC_URL=' "$CFG/linkwatch.env" || echo "LW_PUBLIC_URL=https://$NEW_DOMAIN" >> "$CFG/linkwatch.env"
echo "    LW_PUBLIC_URL=https://$NEW_DOMAIN"
if [[ -f "$WORK/home/authorized_keys" ]]; then
  install -d -m 700 -o "$U" -g "$U" "$HOME_DIR/.ssh"
  touch "$HOME_DIR/.ssh/authorized_keys"
  added=0
  while IFS= read -r line; do
    [[ -z "$line" || "$line" == \#* ]] && continue
    grep -qxF "$line" "$HOME_DIR/.ssh/authorized_keys" || { echo "$line" >> "$HOME_DIR/.ssh/authorized_keys"; added=$((added+1)); }
  done < "$WORK/home/authorized_keys"
  chown "$U": "$HOME_DIR/.ssh/authorized_keys"; chmod 600 "$HOME_DIR/.ssh/authorized_keys"
  restorecon -R "$HOME_DIR/.ssh" 2>/dev/null || true
  echo "    SSH keys from the old server: $added added"
fi

echo "==> 2/7 Unit files"
[[ -d "$HOME_DIR/zteadmin-ant/.git" ]] || { echo "!! $HOME_DIR/zteadmin-ant is missing; run bootstrap-new.sh first." >&2; exit 1; }
asu mkdir -p "$HOME_DIR/.config/containers/systemd" "$HOME_DIR/linkwatch/quadlet"
asu cp "$HOME_DIR/zteadmin-ant/deploy/quadlet/"* "$HOME_DIR/linkwatch/quadlet/"
asu cp "$HOME_DIR/zteadmin-ant/deploy/quadlet/"* "$HOME_DIR/.config/containers/systemd/"
asu cp "$HOME_DIR/zteadmin-ant/deploy/deploy.sh" "$HOME_DIR/linkwatch/deploy.sh"
asu systemctl --user daemon-reload

echo "==> 3/7 Database"
asu systemctl --user stop linkwatch-web.service 2>/dev/null || true
asu systemctl --user start linkwatch-db.service
for i in $(seq 1 60); do
  asu podman exec linkwatch-db pg_isready -U linkwatch -d postgres -q 2>/dev/null && break
  [[ $i == 60 ]] && { echo "!! The database didn't come up:" >&2; asu journalctl --user -u linkwatch-db -n 30 --no-pager >&2; exit 1; }
  sleep 2
done
NEW_PG="$(asu podman exec linkwatch-db postgres --version | awk '{print $NF}')"
[[ "${NEW_PG%%.*}" == "${PG_VERSION%%.*}" ]] || echo "    Note: dump is from PostgreSQL $PG_VERSION, this one is $NEW_PG (restoring into a newer major version is fine)"
TABLES="$(psql_q "select count(*) from information_schema.tables where table_schema='public'" 2>/dev/null || echo 0)"
if [[ "$TABLES" != 0 ]]; then
  [[ "$FORCE" == 1 ]] || { echo "!! The database here already has $TABLES tables. Add --force to replace it with this export." >&2; exit 1; }
  echo "    Replacing the existing database (--force)"
  psql_q "drop database if exists linkwatch with (force)" postgres
  psql_q "create database linkwatch owner linkwatch" postgres
fi
# The volume may have been created with another password (e.g. a first bootstrap); make it match db.env.
DB_PASS="$(sed -n 's/^POSTGRES_PASSWORD=//p' "$CFG/db.env")"
asu podman exec -i linkwatch-db psql -U linkwatch -d postgres -Xq -v ON_ERROR_STOP=1 -v pw="$DB_PASS" \
  >/dev/null <<<"alter role linkwatch with password :'pw';"
asu podman exec -i linkwatch-db pg_restore -U linkwatch -d linkwatch --no-owner --exit-on-error < "$WORK/db.dump"
echo "    Checking row counts"
bad=0
while IFS=$'\t' read -r t n; do
  got="$(psql_q "select count(*) from public.\"$t\"" 2>/dev/null || echo missing)"
  if [[ "$got" != "$n" ]]; then echo "    !! $t: export had $n rows, here $got" >&2; bad=1; fi
done < "$WORK/table-counts.tsv"
if [[ "$bad" == 1 && "$FINAL" == 1 ]]; then
  echo "!! Row counts differ from the final export; not continuing." >&2; exit 1
elif [[ "$bad" == 1 ]]; then
  echo "    (A rehearsal export is taken while the app runs, so small differences in busy tables are expected.)"
fi
echo "    $(wc -l < "$WORK/table-counts.tsv") tables restored ($(psql_q 'select count(*) from pollers where not revoked') pollers, $(psql_q 'select count(*) from devices' 2>/dev/null || echo '?') devices)"

nss_import

echo "==> 4/7 Certificate for the old name ($OLD_DOMAIN)"
if [[ "$ALIAS" == 1 && "$OLD_DOMAIN" != "$NEW_DOMAIN" ]]; then
  if [[ -e "/etc/letsencrypt/live/$OLD_DOMAIN/fullchain.pem" ]]; then
    echo "    already here"
  else
    mkdir -p "$WORK/le"
    tar xzf "$WORK/letsencrypt.tgz" -C "$WORK/le"
    src="$WORK/le/letsencrypt"
    [[ -d "$src/live/$OLD_DOMAIN" ]] || { echo "!! The export has no certificate for $OLD_DOMAIN." >&2; exit 1; }
    mkdir -p /etc/letsencrypt/{archive,live,renewal,accounts}
    cp -a "$src/archive/$OLD_DOMAIN" /etc/letsencrypt/archive/
    cp -a "$src/live/$OLD_DOMAIN" /etc/letsencrypt/live/
    cp -a "$src/renewal/$OLD_DOMAIN.conf" /etc/letsencrypt/renewal/
    cp -an "$src/accounts/." /etc/letsencrypt/accounts/       # the account that renews it; never overwrites
    for f in options-ssl-nginx.conf ssl-dhparams.pem; do
      [[ -e "/etc/letsencrypt/$f" ]] || cp -a "$src/$f" /etc/letsencrypt/ 2>/dev/null || true
    done
    restorecon -R /etc/letsencrypt 2>/dev/null || true
    echo "    added; it renews here once $OLD_DOMAIN's DNS points at this server"
  fi
  openssl x509 -in "/etc/letsencrypt/live/$OLD_DOMAIN/fullchain.pem" -noout -enddate | sed 's/^/    /'
else
  echo "    skipped"
fi

echo "==> 5/7 nginx"
NEW_CONF="/etc/nginx/conf.d/$NEW_DOMAIN.conf"
grep -q "ssl_certificate" "$NEW_CONF" 2>/dev/null \
  || echo "    !! $NEW_CONF has no TLS yet. Point $NEW_DOMAIN here and run bootstrap-new.sh again with your email."
if [[ "$ALIAS" == 1 && "$OLD_DOMAIN" != "$NEW_DOMAIN" ]]; then
  ALIAS_CONF="/etc/nginx/conf.d/$OLD_DOMAIN.conf"
  [[ -f "$ALIAS_CONF" ]] && cp -a "$ALIAS_CONF" "/root/$(basename "$ALIAS_CONF").before-restore"
  sed -e "s/__OLD_DOMAIN__/$OLD_DOMAIN/g" -e "s/__NEW_DOMAIN__/$NEW_DOMAIN/g" \
    "$HOME_DIR/zteadmin-ant/deploy/nginx/old-name-alias.conf.template" > "$ALIAS_CONF"
  restorecon "$ALIAS_CONF" 2>/dev/null || true
  if ! nginx -t 2>/dev/null; then
    nginx -t || true
    rm -f "$ALIAS_CONF"
    echo "!! nginx rejected the alias for $OLD_DOMAIN; removed it. Fix the error above and run again." >&2; exit 1
  fi
  echo "    $OLD_DOMAIN: /api and /healthz served here; everything else redirects to https://$NEW_DOMAIN"
fi
systemctl reload nginx
systemctl enable --now certbot-renew.timer >/dev/null 2>&1 || true

echo "==> 6/7 Old crontab and nightly backup"
if [[ -f "$WORK/home/crontab" ]] && ! crontab -l -u "$U" >/dev/null 2>&1; then
  crontab -u "$U" "$WORK/home/crontab"
  echo "    installed the old crontab for $U:"; sed 's/^/      /' "$WORK/home/crontab"
fi
if ! grep -q pg_dump "$WORK/home/crontab" 2>/dev/null; then
  asu mkdir -p "$HOME_DIR/.config/systemd/user"
  asu cp "$HOME_DIR/zteadmin-ant/deploy/systemd/linkwatch-backup.service" "$HOME_DIR/zteadmin-ant/deploy/systemd/linkwatch-backup.timer" "$HOME_DIR/.config/systemd/user/"
  asu systemctl --user daemon-reload
  asu systemctl --user enable --now linkwatch-backup.timer
  echo "    nightly database backup timer on (~/backups, last 7 days)"
fi

echo "==> 7/7 App"
if [[ "$START" == 1 ]]; then
  asu bash -c "cd ~ && ~/zteadmin-ant/deploy/update.sh --skip-ci ${COMMIT}"
  if [[ "$TIMER_ENABLED" == 1 ]]; then
    asu bash -c "cd ~ && ~/zteadmin-ant/deploy/enable-auto-update.sh"
  fi
  curl -fsS --max-time 5 http://127.0.0.1:8080/healthz >/dev/null && echo "    healthy on 127.0.0.1:8080"
else
  echo "    Not started (rehearsal). Pulling the sidecar images and building the app image now so the cutover is quick."
  # Docker Hub limits anonymous pulls per address: fetch postgres and guacd (remote desktop) now, not mid-cutover.
  for img in $(sed -n 's/^Image=//p' "$HOME_DIR/zteadmin-ant/deploy/quadlet/"*.container | grep -v 'insecurityfyi/linkwatch'); do
    asu podman image exists "$img" || asu podman pull -q "$img" >/dev/null && echo "    have $img"
  done
  asu bash -c "cd ~/zteadmin-ant && git fetch --quiet origin && git -c advice.detachedHead=false checkout --quiet ${COMMIT} \
    && podman build --pull=newer -q -f Dockerfile.linkwatch -t ghcr.io/insecurityfyi/linkwatch:sha-${COMMIT:0:12} \
       --build-arg LW_BUILD=${COMMIT:0:12} --label org.opencontainers.image.revision=${COMMIT} . >/dev/null" \
    && echo "    built sha-${COMMIT:0:12}"
fi

echo
echo "Restore finished. Check everything with: sudo bash $HERE/migrate/verify.sh --domain $NEW_DOMAIN"
[[ "$START" == 1 ]] || echo "Rehearsal only: the app is stopped. At cutover, run this again with the final export, --force --start."
