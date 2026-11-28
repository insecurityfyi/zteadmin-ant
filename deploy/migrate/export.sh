#!/usr/bin/env bash
# Pack up everything VisCon1 needs to move to a new server. Run as root on the OLD server:
#
#   sudo bash export.sh                 # rehearsal: copy while the app keeps running
#   sudo bash export.sh --final         # cutover: stops the app and the auto-update timer first (nginx answers 502
#                                       # until forward-old.sh points it at the new server)
#   sudo bash export.sh --final --nss   # also the Zscaler Cloud NSS log volume (can be large; see the size it prints)
#   sudo bash export.sh --nss-only      # only the NSS volume, to copy a big one ahead of the cutover
#
# Options: --user aperrego  --domain utilz.perrego.net  --out DIR (default ~deploy-user/viscon1-migrate)
#
# Writes one file, <out>/viscon1-<host>-<time>.tar (mode 600, owned by the deploy user), holding:
#   db.dump              pg_dump -Fc of the linkwatch database
#   table-counts.tsv     row count of every table, which restore.sh checks against
#   home/                ~/.config/linkwatch (db.env, linkwatch.env: LW_SECRET_KEY decrypts every stored
#                        credential, keep this file private), authorized_keys, crontab, deployed commit
#   letsencrypt.tgz      /etc/letsencrypt (the old name's certificate keeps working on the new server)
#   nginx/               the live nginx site file, for reference
#   reference/           sshd, firewall, fail2ban, listening ports, enabled units: not restored, for comparing
#   nss.tar              with --nss: the linkwatch-nss volume
#   manifest.env, SHA256SUMS
# Copy it to the new server without leaving a copy on your laptop:
#   scp -3 aperrego@OLD:viscon1-migrate/<file>.tar aperrego@NEW:
set -euo pipefail
trap 'echo "!! export.sh stopped at line $LINENO: $BASH_COMMAND" >&2' ERR

DEPLOY_USER=aperrego
DOMAIN=utilz.perrego.net
OUT=""
FINAL=0
NSS=0
NSS_ONLY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --final) FINAL=1 ;;
    --nss) NSS=1 ;;
    --nss-only) NSS=1; NSS_ONLY=1 ;;
    --user) DEPLOY_USER="$2"; shift ;;
    --domain) DOMAIN="$2"; shift ;;
    --out) OUT="$2"; shift ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
  shift
done

[[ $EUID -eq 0 ]] || { echo "Run as root (sudo)." >&2; exit 1; }
HOME_DIR="$(getent passwd "$DEPLOY_USER" | cut -d: -f6)"
UIDN="$(id -u "$DEPLOY_USER")"
OUT="${OUT:-$HOME_DIR/viscon1-migrate}"
cd /
asu() { sudo -u "$DEPLOY_USER" -H env XDG_RUNTIME_DIR="/run/user/$UIDN" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UIDN/bus" "$@"; }
psql_q() { asu podman exec linkwatch-db psql -U linkwatch -d linkwatch -XAtF $'\t' -c "$1"; }

asu podman container exists linkwatch-db || { echo "!! The linkwatch-db container isn't there for $DEPLOY_USER." >&2; exit 1; }

NSS_PATH="$(asu podman volume inspect linkwatch-nss --format '{{.Mountpoint}}' 2>/dev/null || true)"
NSS_SIZE="$( [[ -n "$NSS_PATH" ]] && du -sh "$NSS_PATH" 2>/dev/null | cut -f1 || echo none)"
echo "==> NSS log volume: ${NSS_SIZE}"

umask 077
WORK="$(mktemp -d /root/viscon1-export.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK"/{home,nginx,reference}

TIMER_ENABLED=0
asu systemctl --user is-enabled --quiet linkwatch-update.timer 2>/dev/null && TIMER_ENABLED=1
if [[ "$FINAL" == 1 ]]; then
  echo "==> Final export: stopping the auto-update timer and the web app (database stays up for the dump)"
  asu systemctl --user stop linkwatch-update.timer 2>/dev/null || true
  asu systemctl --user stop linkwatch-web.service
  echo "    VisCon1 is now offline on this server. Bring it back here with: systemctl --user start linkwatch-web (as $DEPLOY_USER)"
fi

if [[ "$NSS_ONLY" == 0 ]]; then
  echo "==> Database dump"
  asu podman exec linkwatch-db pg_dump -U linkwatch -d linkwatch -Fc > "$WORK/db.dump"
  PG_VERSION="$(asu podman exec linkwatch-db postgres --version | awk '{print $NF}')"
  echo "    $(du -h "$WORK/db.dump" | cut -f1), PostgreSQL $PG_VERSION"

  echo "==> Row counts"
  psql_q "select table_name, (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from public.%I', table_name), false, true, '')))[1]::text
          from information_schema.tables where table_schema='public' and table_type='BASE TABLE' order by 1" > "$WORK/table-counts.tsv"
  echo "    $(wc -l < "$WORK/table-counts.tsv") tables; pollers: $(psql_q 'select count(*) from pollers where not revoked')"

  echo "==> Secrets, keys, crontab, deployed commit"
  cp -a "$HOME_DIR/.config/linkwatch" "$WORK/home/config-linkwatch"
  [[ -f "$HOME_DIR/.ssh/authorized_keys" ]] && cp "$HOME_DIR/.ssh/authorized_keys" "$WORK/home/authorized_keys"
  crontab -l -u "$DEPLOY_USER" > "$WORK/home/crontab" 2>/dev/null || rm -f "$WORK/home/crontab"
  COMMIT="$(cat "$HOME_DIR/linkwatch/deployed-commit" 2>/dev/null || sudo -u "$DEPLOY_USER" git -C "$HOME_DIR/zteadmin-ant" rev-parse HEAD)"
  [[ -d "$HOME_DIR/.config/systemd/user" ]] && tar czf "$WORK/home/systemd-user.tgz" -C "$HOME_DIR/.config/systemd" user

  echo "==> TLS certificates and nginx"
  tar czf "$WORK/letsencrypt.tgz" -C /etc letsencrypt
  cp /etc/nginx/conf.d/*.conf "$WORK/nginx/" 2>/dev/null || true
  cp /etc/nginx/nginx.conf "$WORK/nginx/nginx.conf.main"
  certbot certificates 2>/dev/null | grep -E 'Certificate Name|Domains|Expiry' > "$WORK/reference/certificates.txt" || true

  echo "==> Reference copy of system settings (not restored)"
  {
    echo "# $(. /etc/os-release; echo "$PRETTY_NAME") $(uname -r)"
    sshd -T 2>/dev/null | grep -Ei '^(port|permitrootlogin|passwordauthentication|allowusers|maxauthtries) '
  } > "$WORK/reference/sshd.txt"
  cp -a /etc/ssh/sshd_config.d "$WORK/reference/" 2>/dev/null || true
  firewall-cmd --list-all > "$WORK/reference/firewall.txt" 2>&1 || true
  cp -a /etc/fail2ban/jail.d "$WORK/reference/" 2>/dev/null || true
  ss -tulpnH > "$WORK/reference/listening.txt" 2>&1 || true
  systemctl list-unit-files --state=enabled --no-pager > "$WORK/reference/enabled-units.txt" 2>&1 || true
  asu systemctl --user list-unit-files --no-pager > "$WORK/reference/user-units.txt" 2>&1 || true
  asu podman ps -a --format '{{.Names}} {{.Image}} {{.Status}}' > "$WORK/reference/containers.txt" 2>&1 || true
fi

if [[ "$NSS" == 1 ]]; then
  if [[ -n "$NSS_PATH" ]]; then
    echo "==> NSS log volume ($NSS_SIZE); this can take a while"
    asu podman volume export linkwatch-nss > "$WORK/nss.tar"
  else
    echo "    No linkwatch-nss volume; nothing to copy."
  fi
fi

cat > "$WORK/manifest.env" <<MAN
EXPORT_TIME=$(date -u +%FT%TZ)
EXPORT_HOST=$(hostname -f 2>/dev/null || hostname)
OLD_DOMAIN=$DOMAIN
DEPLOY_USER=$DEPLOY_USER
COMMIT=${COMMIT:-}
PG_VERSION=${PG_VERSION:-}
TIMER_ENABLED=$TIMER_ENABLED
FINAL=$FINAL
NSS_ONLY=$NSS_ONLY
NSS_SIZE=$NSS_SIZE
MAN
(cd "$WORK" && find . -type f ! -name SHA256SUMS -printf '%P\n' | sort | xargs -d '\n' sha256sum > SHA256SUMS)

mkdir -p "$OUT"
SUFFIX=""
if [[ "$FINAL" == 1 ]]; then SUFFIX="-final"; fi
if [[ "$NSS_ONLY" == 1 ]]; then SUFFIX="$SUFFIX-nss"; fi
NAME="viscon1-$(hostname -s)-$(date +%Y%m%d-%H%M)$SUFFIX.tar"
tar cf "$OUT/$NAME" -C "$WORK" .
chown -R "$DEPLOY_USER": "$OUT"; chmod 700 "$OUT"; chmod 600 "$OUT/$NAME"
echo
echo "Wrote $OUT/$NAME ($(du -h "$OUT/$NAME" | cut -f1))"
echo "It holds LW_SECRET_KEY: keep it off shared storage and delete it once the move is done."
echo "Copy it to the new server from your own computer:"
echo "  scp -3 $DEPLOY_USER@$(hostname -I | awk '{print $1}'):${OUT#"$HOME_DIR"/}/$NAME $DEPLOY_USER@NEW_SERVER:"
