# Moving VisCon1 to the new VPS (and to vc1.perrego.net)

| | Old server | New server |
| --- | --- | --- |
| OS | CentOS Stream 10 | AlmaLinux 10 |
| Address | `129.121.123.176` | `129.121.160.238` |
| Name | `utilz.perrego.net` | `vc1.perrego.net` (utilz keeps working as an alias) |
| DNS | Cloudflare, zone `perrego.net` | same |

Everything moves: the database (devices, history, users, integrations and their encrypted
credentials, poller enrollments and poller groups, speed test lanes and schedules, ISP labels,
map icons and ISP boxes, dashboards, alert rules, themes, push keys), the secrets file that
decrypts those credentials, the Zscaler Cloud NSS logs, SSH keys, and the Let's Encrypt
certificate for `utilz`. The Help section and the PDF user guide are part of the app image,
which the new server builds itself. Remote desktop (the `linkwatch-guacd` container) comes up
with the app; `verify.sh` checks the app can reach it. The one thing that doesn't move by itself
is the **network map layout you dragged into place**: browsers keep it per site name, so it needs
the copy in step 2.5. The new box is built with the security review's fixes already applied.

**Downtime:** about 10 to 15 minutes, between the final export (step 4.1) and the old server
forwarding to the new one (step 4.5). Nothing has to be repointed on the cutover day: pollers,
NSS feeds and bookmarks keep using `utilz`, which the new server answers too. Repointing them to
`vc1` happens afterwards, at your own pace (section 6).

**Rollback** is possible at every step until you stop the old server for good (section 7).

The scripts are in `deploy/migrate/`. Each one prints what it does, stops on the first error and
is safe to run again. `--help` on any of them shows its options.

| Script | Where | What |
| --- | --- | --- |
| `bootstrap-new.sh` | new, root | user, repo, packages, firewall, nginx, `vc1` certificate, hardening |
| `../harden-el10.sh` | new (and old), root | SSH keys only, no root login, dnf-automatic, Cockpit off, sysctl, journald cap |
| `export.sh` | old, root | one `.tar` with the database, secrets, keys, certificate, optional NSS logs |
| `restore.sh` | new, root | loads that `.tar`, checks row counts, adds the `utilz` alias, starts the app |
| `verify.sh` | new, root | PASS/WARN/FAIL for hardening, services, HTTPS for both names, DNS, pollers |
| `forward-old.sh` | old, root | old nginx forwards everything to the new server (and `--undo`) |
| `cloudflare-dns.py` | anywhere | show/change the A records with a Cloudflare API token |

---

## 1. Decide two things first

1. **Is `utilz` proxied in Cloudflare (orange cloud)?** Check in the dashboard, or
   `python3 deploy/migrate/cloudflare-dns.py show utilz.perrego.net`.
   - *DNS only (grey):* lower its TTL a day ahead (step 2.2). Clients that cached the old
     address keep reaching the old server for up to that long, which `forward-old.sh` covers.
   - *Proxied (orange):* changing the address takes effect at Cloudflare within seconds and
     clients never see the server's IP, so the TTL doesn't matter. Keep SSL/TLS mode on
     **Full (strict)**: the new server has a valid certificate for `utilz`.
2. **How big are the NSS logs?** As `aperrego` on the old server:
   `du -sh ~/.local/share/containers/storage/volumes/linkwatch-nss`.
   - Up to a few GB: include them in the final export (`--nss`), nothing is lost.
   - Larger: copy them a day ahead (`export.sh --nss-only`, step 3.4). Logs that arrive
     between that copy and the cutover stay on the old server; they're viewable there until
     you shut it down, or copy them once more at cutover if you'd rather have everything.

## 2. A day or two before

1. **Create `vc1`** pointing at the new server, **DNS only** (grey cloud): the certificate is
   issued over plain HTTP, which a proxied record can get in the way of. You can turn the proxy
   on later if you want it.
   ```sh
   export CF_API_TOKEN=...      # Cloudflare > My Profile > API Tokens > "Edit zone DNS", zone perrego.net
   python3 deploy/migrate/cloudflare-dns.py set vc1.perrego.net 129.121.160.238 --proxied off --ttl 300
   ```
2. **If `utilz` is DNS only:** lower its TTL to 60 seconds now, so the change in step 4.6 spreads
   quickly: `python3 deploy/migrate/cloudflare-dns.py ttl utilz.perrego.net 60`.
   Also check whether it has an **AAAA (IPv6)** record (`show` lists it). If it does, it has to
   move or be deleted at cutover too.
3. **Single sign-on (only if you use Entra sign-in):**
   - On the old server, in **Administration > Single sign-on**, copy the *Identifier (Entity ID)*
     it shows (`https://utilz.perrego.net/saml/metadata`) into the **Identifier (Entity ID)
     override** field and save. The entity ID otherwise follows the server's name, and keeping
     it means Entra's app registration needs no new identifier.
   - In Entra (**Enterprise applications > VisCon1 > Single sign-on > Basic SAML Configuration**),
     add the Reply URL `https://vc1.perrego.net/saml/acs`, tick it as **default**, keep the
     `utilz` one for now, and set the Sign on URL to `https://vc1.perrego.net/saml/login`.
4. **Provider firewall:** if the new VPS has a firewall in its control panel, allow TCP 22, 80, 443.
5. **Save your network map layouts** (only if you dragged devices into place on **Network map**
   or the layer views). Browsers keep those positions per site name, so `vc1` starts with the
   automatic layout. In each browser you use, open `https://utilz.perrego.net`, press F12, and in
   the **Console** run:
   ```js
   copy(JSON.stringify(Object.fromEntries(Object.entries(localStorage))))
   ```
   That puts the saved layouts on the clipboard; paste them into a text file. After the cutover
   (step 4.4), open `https://vc1.perrego.net` in the same browser, F12, Console, and run
   `const d = ` followed by the pasted text, then
   `for (const [k, v] of Object.entries(d)) localStorage.setItem(k, v); location.reload()`.
   Do the copy before step 4.1: after that, `utilz` redirects browsers to `vc1`.

## 3. Build the new server and rehearse

1. **Build it.** Log in as root on `129.121.160.238`:
   ```sh
   dnf -y install git
   git clone https://github.com/insecurityfyi/zteadmin-ant /root/zteadmin-ant
   bash /root/zteadmin-ant/deploy/migrate/bootstrap-new.sh aperrego vc1.perrego.net you@example.com
   passwd aperrego      # sudo needs it; SSH won't accept passwords
   ```
   (Until this branch is merged, clone with `-b claude/project-thread-urrojt` and run
   `bootstrap-new.sh` with `LW_REPO_BRANCH=claude/project-thread-urrojt` in front.)

   It copies root's SSH keys to `aperrego`, then turns off root and password logins. **Before
   closing the root session, check `ssh aperrego@129.121.160.238` works in a new window.** If
   root had no keys, the SSH lockdown is skipped with a message; add your key
   (`ssh-copy-id aperrego@129.121.160.238`) and run `sudo bash ~/zteadmin-ant/deploy/harden-el10.sh aperrego`.
   Add `--auto-reboot` there if you want a reboot on Sunday 04:30 whenever an update needs one.

2. **Rehearsal export** on the old server (the app keeps running):
   ```sh
   sudo bash ~/zteadmin-ant/deploy/migrate/export.sh
   ```
   (`git -C ~/zteadmin-ant pull` first, or copy `deploy/migrate/export.sh` across, so the
   script is there.)

3. **Copy and restore.** From your own computer, server to server (nothing stays on your laptop):
   ```sh
   scp -3 aperrego@129.121.123.176:viscon1-migrate/viscon1-*.tar aperrego@129.121.160.238:
   ```
   On the new server:
   ```sh
   sudo bash ~/zteadmin-ant/deploy/migrate/restore.sh ~/viscon1-<host>-<time>.tar
   sudo bash ~/zteadmin-ant/deploy/migrate/verify.sh
   ```
   The restore leaves the app **stopped**: if it ran now, it would poll your cloud integrations
   and send alerts (every poller would look offline) alongside the old server. It does pull the
   database and remote desktop images and build the app image, so the cutover doesn't wait on
   downloads (Docker Hub limits anonymous pulls per address, so getting them early also avoids
   hitting that limit mid-cutover). Expect verify to FAIL only on "linkwatch-web not running"
   and the app health check, and to WARN about DNS and pollers.

   Also compare the old nginx file with the new one, in case it has hand edits the repo's
   template doesn't: the export holds it under `nginx/`
   (`tar xf viscon1-*.tar ./nginx/utilz.perrego.net.conf -O | diff - /etc/nginx/conf.d/vc1.perrego.net.conf`;
   names and certificate lines will differ, that's expected).

4. **Big NSS logs only:** `sudo bash export.sh --nss-only` on the old server, copy, and
   `sudo bash restore.sh <file>-nss.tar` on the new one.

## 4. Cutover (about 15 minutes)

Have three terminals open: old server, new server, your computer (with `CF_API_TOKEN` set).

1. **Old server: final export.** This stops the app and the auto-update timer; from here until
   step 5, VisCon1 is offline.
   ```sh
   sudo bash ~/zteadmin-ant/deploy/migrate/export.sh --final --nss    # leave out --nss if you pre-copied big logs
   ```
2. **Your computer: copy it.**
   `scp -3 aperrego@129.121.123.176:viscon1-migrate/viscon1-*-final.tar aperrego@129.121.160.238:`
3. **New server: restore over the rehearsal and start.**
   ```sh
   sudo bash ~/zteadmin-ant/deploy/migrate/restore.sh ~/viscon1-*-final.tar --force --start
   ```
   It refuses to continue if any table's row count differs from the export.
4. **New server: verify.** `sudo bash ~/zteadmin-ant/deploy/migrate/verify.sh` should show no
   FAIL. Open `https://vc1.perrego.net` and sign in (users sign in again: logins belong to a name).
5. **Old server: forward to the new one.** Downtime ends here: anything still reaching the old
   address is passed to the new server.
   ```sh
   sudo bash ~/zteadmin-ant/deploy/migrate/forward-old.sh 129.121.160.238
   ```
6. **Your computer: move `utilz`.**
   ```sh
   python3 deploy/migrate/cloudflare-dns.py set utilz.perrego.net 129.121.160.238
   ```
   (or edit the A record in the dashboard; delete or move any AAAA record too).
7. **Watch the pollers come back.** `sudo bash verify.sh` on the new server lists every poller and
   when it last checked in. They reconnect on their own within about two minutes once the old app
   has stopped; pollers going through the old server's forwarding count too. You may see a short
   burst of **Poller offline** and **Poller group failover** alerts and event log entries: pollers
   reconnect one by one, and a group member that takes longer than the group's failover time has
   its devices carried by the members already back until it returns and the work is shared out
   again. Those alerts clear on their own; one
   that stays open after ten minutes means a poller that hasn't found the new server. Speed
   tests missed during the window simply run at their next scheduled turn. NSS feeds:
   **Administration › Zscaler log feeds › Receiving** should show new batches within a few minutes.

## 5. The next day or two

- `sudo bash verify.sh --renew-test` on the new server: both certificates must be able to renew
  (they can only once both names point at the new server).
- `sudo bash forward-old.sh --status` on the old server shows how much still arrives there.
  Once it's close to zero (a day after the DNS change is plenty), **stop nginx on the old
  server** (`sudo systemctl stop nginx`). Pollers still connected through it reconnect and find
  the new address. Don't power it off yet: it's the rollback.
- If `utilz` is DNS only, set its TTL back: `cloudflare-dns.py ttl utilz.perrego.net auto`.

## 6. Repoint everything to vc1 (no rush)

`utilz` keeps answering pollers, NSS feeds and the API on the new server; browsers on `utilz` are
redirected to `vc1`. Move each of these over when convenient. Who still uses `utilz`:
`sudo tail -f /var/log/nginx/utilz.perrego.net-alias.access.log` on the new server.

| What | How |
| --- | --- |
| **Pollers** | On each poller box: `curl -fsSL https://raw.githubusercontent.com/insecurityfyi/zteadmin-ant/main/deploy/install-poller.sh \| sudo bash -s -- --server https://vc1.perrego.net`. It keeps the poller's key (no new enrollment), its poller group membership and its speed test lanes, and remembers the new address for later updates. In a poller group, do one member at a time: the others carry its devices for the minute it restarts. |
| **Zscaler Cloud NSS feeds** | ZIA Admin Portal > Administration > Nanolog Streaming Service > Cloud NSS Feeds: edit each feed's **API URL** to `https://vc1.perrego.net/api/nss/ingest`. The token header stays the same. **Administration › Zscaler log feeds** in VisCon1 shows the new URL. |
| **Entra sign-in** | After step 2.3, nothing more. Once everyone signs in on `vc1`, remove the `utilz` Reply URL in Entra. |
| **Phone app and notifications** | Notifications keep arriving on the old app. To move: open `https://vc1.perrego.net`, add it to the home screen again, turn on notifications in the new app, then delete the old icon. |
| **Bookmarks, password manager** | `utilz` redirects, so these can wait; update them when you notice. |
| **GitHub Actions deploy** (only if you use it) | Set the `VPS_HOST` repository variable to `129.121.160.238` (the workflow otherwise defaults to the old address) and update the `VPS_SSH_KNOWN_HOSTS` secret from `ssh-keyscan -t ed25519 129.121.160.238`. |
| **Anything that allow-lists the server's IP** | Firewalls or SaaS consoles that allow `129.121.123.176` (for example API access restricted by source IP): add `129.121.160.238`. |

When the alias log stays quiet, retire `utilz` on the new server:
```sh
sudo rm /etc/nginx/conf.d/utilz.perrego.net.conf && sudo nginx -t && sudo systemctl reload nginx
sudo certbot delete --cert-name utilz.perrego.net
```
then delete the `utilz` record in Cloudflare. Keeping the alias for a few weeks costs nothing.

## 7. Rollback

| When | What to do |
| --- | --- |
| Before step 4.1 | Nothing has changed on the old server. Stop here. |
| Between 4.1 and 4.5 (new server won't come up) | Old server, as `aperrego`: `systemctl --user start linkwatch-web linkwatch-update.timer`. It's back exactly as before. |
| After 4.5/4.6 (problems on the new server) | 1. `cloudflare-dns.py set utilz.perrego.net 129.121.123.176`. 2. Old server: `sudo bash forward-old.sh --undo`, then as `aperrego`: `systemctl --user start linkwatch-web linkwatch-update.timer`. 3. New server, as `aperrego`: `systemctl --user stop linkwatch-web`. Pollers reconnect to the old server within minutes. Data the new server collected in between stays on it; if you need it back, run `export.sh --final --domain vc1.perrego.net` on the new server and `restore.sh --force --start --domain utilz.perrego.net --no-alias` on the old one. |
| After pollers were repointed to `vc1` | Do the row above, then re-run the poller installer on each repointed box with `--server https://utilz.perrego.net` (the old server has no certificate for `vc1`). This is why repointing waits until section 5 is done. |

## 8. Shutting down the old server

A week after the move, with section 5 done:

1. One last `sudo bash export.sh` on the old server, copied somewhere safe (your NAS), as an archive.
2. Delete the `viscon1-*.tar` files on both servers: they contain `LW_SECRET_KEY`, which decrypts
   every stored credential.
3. Cancel the old VPS.

## Notes

- **Nightly backups:** `restore.sh` turns on `linkwatch-backup.timer` (03:15, the last 7 days in
  `~/backups`) unless the old crontab already did a `pg_dump`. They stay on the same server; copy
  them off now and then.
- **Same database version:** both servers run the `postgres:16-alpine` image from the Quadlet file,
  so the dump restores as is.
- **The app version** on the new server is the commit the old one ran (`~/linkwatch/deployed-commit`),
  built locally. After that, the auto-update timer (if it was on before) deploys new commits on
  `main` once their tests pass, as before.
- **Security review items** now built in: SSH keys only, no root login, `AllowUsers aperrego`,
  `MaxAuthTries 3`; `dnf-automatic` applying security updates daily; Cockpit off and port 9090
  closed; firewall with only 22/80/443; fail2ban; network sysctls; journald capped at 1 GB.
  `sudo bash deploy/harden-el10.sh aperrego` applies the same to the old server, if it stays up
  for a while.
- `docs/install-centos9.md` describes the original single-server install and still says `utilz`
  and the old address; the steps themselves are unchanged.
