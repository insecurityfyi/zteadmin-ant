# zteadmin-ant

Two things live in this repository:

* **VisCon1** (`linkwatch/`): self-hosted network monitoring with
  outbound-only remote pollers. Runs on the CentOS Stream 10 VPS (9 also works) at
  `utilz.perrego.net` and updates from GitHub with `deploy/update.sh` on the VPS.
* **Zscaler Toolbox, ZIA module** (`app/`): the earlier ZIA console. Its
  OneAPI work now also powers VisCon1's Zscaler integration.

## VisCon1

**VisCon1** is short for **Visibility and Control One**. It was called Linkwatch until November 2026.

| Area | What it does |
| --- | --- |
| Layout | A top menu in the style of classic NMS consoles, or a left sidebar with icons: Overview (dashboard, event log, network map), Devices (by type, discovery), Ports, Health, Alerts, Map and Integrations. Seven colour themes (VisCon1 auto light/dark, Midnight NOC, Classic Light, Zscaler Blue, Graphite + Orange, Navy console, AS/400 phosphor green), each with its own VisCon1 logo. The theme and the menu style each have a site default under Administration and a personal choice under Your account. Navy console uses the sidebar and has its own starting dashboard; see [docs/dashboard-and-alert-rules.md](docs/dashboard-and-alert-rules.md). |
| Dashboard | A grid of widgets each user arranges for themselves: summary, traffic graph for any port, open alerts, devices by site, busiest ports, top devices by CPU, memory, latency or loss, a graph for any device, devices with problems, the event log, integrations, health sensors, the network map and free-text notes. Drag to move, pick a width, configure each widget; admins can make their layout the default for everyone. See [docs/dashboard-and-alert-rules.md](docs/dashboard-and-alert-rules.md). |
| Devices | SNMP v2c/v3 and ping: system info, CPU, memory, every interface with traffic, errors and utilization, graphs for 6 h to 1 year. Each device has Overview, Graphs, Ports, Health, Inventory, Neighbours, Events and Alerts tabs. CSV import, and bulk disable, enable or delete (for example all ping-only devices). |
| Ports and health | Every interface across all devices with filters for down, shut down and errors; a page per port with traffic, utilisation and error graphs. Health pages rank devices by CPU, memory, latency and packet loss. |
| Sensors and inventory | Temperatures, fans, power supplies, voltages and state sensors over SNMP (ENTITY-SENSOR-MIB, Cisco environment MIB, LM-SENSORS), disk and flash usage, and the hardware inventory (chassis, modules, serials) from ENTITY-MIB. Each sensor has a graph; Health pages list them network-wide. Alerts for hot or failed sensors and full storage. |
| System counters and custom OIDs | Every SNMP device also reports load average, processes, swap, TCP connections, retransmits and resets, IP and UDP errors and discards, interface discards and per-disk read/write rates. Any other OID can be added in the UI without code changes or redeploying pollers: type it or pick it from a searchable MIB (upload vendor MIBs; the standard ones are built in), scope it by device type, vendor (sysObjectID) or name, test it against a device, then graph it and alert on it. See [docs/custom-oids.md](docs/custom-oids.md). |
| Neighbours and map | LLDP and CDP neighbours per port, matched to devices VisCon1 already knows, plus UniFi and Meraki uplinks. Wireless access points are always drawn, on the switch port they plug into, with an AP icon, their status and client count; wireless mesh uplinks are dashed. The network map draws them with link colour by utilisation and each link's speed (10G, 2.5G, 1G...); drag nodes to arrange; admins' arrangement is saved on the server for everyone (per site), **Customise** gives a device its own label or icon, and **Lock layout** freezes the network, Layer 2 and Layer 3 maps so nothing can be moved or re-arranged until an admin unlocks it. A box seen by more than one source (SNMP and an API, an FQDN and a short name, two integrations) is drawn once, with every source listed in its tooltip; nothing is merged in the database. Switches, routers, firewalls, hypervisors and NAS boxes always appear, and API-only ones (Proxmox nodes, Palo Alto firewalls, Synology) are linked when a UniFi switch sees them on a port or an LLDP neighbour matches their address, MAC or name. The map uses a dark NOC look: glowing device rings coloured by status, with a symbol per role (router, switch, firewall, access point, server, hypervisor, storage...), and links that glow by load. Every link is labelled with its speed and, where counters exist, its live traffic each way (↑ towards the node above, ↓ towards the one below). Each gateway WAN runs to a circle for its ISP, found automatically (an IP range under Settings > Internet providers, else the ISP the gateway reports, else a cached RDAP lookup of the WAN's public address) or named per WAN under the map; WANs on the same ISP share a circle, with its speed and live throughput (UniFi WANs, Meraki uplinks, pfSense/VyOS gateways, or any port marked <b>Internet uplink</b>). Links no source can see can be drawn by hand under the map. |
| Path probes | Pollers run MTR-style traces (ICMP, UDP or TCP to a chosen port) to any target on a schedule. Each probe shows a hop-by-hop diagram grouped by network, with loss, latency and jitter at every hop and each hop's AS number and provider, plus latency and loss graphs, a history of route and provider changes, and alerts for loss, latency and network changes. The **Path map** shows every probe's latest run on one page, as a topology (one tree per poller, shared hops drawn once) or on a world map with hops placed by geo-IP (DB-IP City Lite or an uploaded GeoLite2 file, with an online fallback). See [docs/path-probes.md](docs/path-probes.md). |
| Speed tests | Pollers run librespeed-cli speed tests on a schedule (default every 6 hours with a random offset), on the default route or on one lane per WAN. Results (download, upload, latency, jitter, loss) are filed under the ISP they went out through, shown per ISP with history on the Speed tests page and the Speed tests by ISP dashboard widget, with Run now buttons and monthly data caps for metered links such as Starlink. See [docs/speedtest.md](docs/speedtest.md). |
| Event log | Device and port up/down, alerts opening and clearing, poller connections, integration failures and configuration changes, per device and network-wide; kept 180 days. |
| Discovery | Ping sweep plus SNMP probe with your saved credentials, scheduled scans with auto-add, and an option to skip hosts that answer ping but not SNMP. |
| MAC fingerprinting | Every MAC VisCon1 sees (interface MACs, ARP caches and switch forwarding tables over SNMP, the poller's own ARP cache during discovery, DHCP leases, UniFi clients) gets its vendor from the bundled IEEE OUI registry and a guess at what kind of device it is (printer, camera, UPS, NAS, virtual machine...). Discovery types ping-only hosts from it; each device has a **Hosts** tab listing what it has learned on each port; the map's **Show clients** adds hosts on SNMP switch access ports. Randomised (private) MACs are highlighted in amber everywhere they appear, since the device behind one can come back under another address. Burned-in MACs also tie SNMP devices to their API records; VRRP/HSRP/CARP virtual MACs never do. |
| Alerts | Built-in rules for device down, platform-reported problems, high CPU and memory, port down, port errors, bandwidth, hot or failed sensors, full storage, failing integrations, offline pollers and poller group failover, plus a **rule builder** for your own: any device, port or sensor metric, compared with a value for N polls, limited by type, site, data source or name patterns, with a live preview of what it would match. Email, Teams, Slack or webhook. |
| Pollers | Run on your LAN and only connect out (WebSocket over HTTPS). Results are buffered on disk if the link drops. Enrolled with a one-time token and revocable. **Poller groups** give high availability: two or three pollers at a site share its devices, and if one stops checking in its devices move to the others within a couple of minutes (event log entry and alert), then move back when it returns. See [docs/poller.md](docs/poller.md#high-availability-poller-groups). |
| SSH and remote desktop | Admins press **SSH** or **Remote desktop** on a device (or pick a host on the Pollers page) and a pop-out window opens with a terminal or the remote screen. The poller dials out for a reverse tunnel, so nothing connects in to the site, and it relays encrypted bytes only, never the login. SSH runs on the server with pinned host keys; RDP is drawn by an Apache Guacamole `guacd` container next to the app. Logins can be saved encrypted, and every session is in the audit log. See [docs/ssh.md](docs/ssh.md) and [docs/rdp.md](docs/rdp.md). |
| Integrations | **Zscaler** over OneAPI (ZIA locations and tunnels, ZPA App Connectors, ZDX app scores, Client Connector fleet, ZIA device groups and the devices in each, Zero Trust Branch sites, generative AI app usage and AI policy, with optional control of AI & ML rules, app sanctioning, ZIA activation and AI Guard; see [docs/zscaler-ai.md](docs/zscaler-ai.md)), **Zscaler Endpoint AI Security** (formerly SquareX: device fleet, AI activity and high-severity events, AI assistants, MCP servers, local models and AI extensions, policies, enrollment tokens and the audit log, with optional control of devices, tokens, policies, setting profiles and managed users; see [docs/zscaler-endpoint-ai.md](docs/zscaler-endpoint-ai.md)), **Netskope**, **Cato Networks**, **Prisma Access** and **Cloudflare Zero Trust** with read-only API credentials (sites and tunnels, private-access connectors, endpoint fleet, security rules, app and generative AI usage, DLP; one shared page layout; see [docs/sse.md](docs/sse.md)), **Cisco Meraki** (cloud); **Palo Alto PAN-OS**, **Fortinet FortiGate**, **Cisco Secure Firewall Threat Defense (FTD)** (through FDM, FMC or cdFMC, read-only: every managed firewall with health, interfaces with MACs and VLANs, site-to-site tunnels as alerting objects, remote access users, HA, default routes and ARP; see [docs/ftd.md](docs/ftd.md)), **SonicWall** (SonicOS 6.5/7 API: SSL VPN users, licences and security services, interfaces, HA; CPU, memory and connections over SNMP; see [docs/sonicwall.md](docs/sonicwall.md)), **pfSense** (REST API package: gateways with delay and loss, firewall states, DHCP leases, IPsec, OpenVPN and WireGuard, services, CARP; see [docs/pfsense.md](docs/pfsense.md)), **VyOS** (HTTPS API: interfaces, default gateways, IPsec, WireGuard, OpenVPN, DHCP leases; see [docs/vyos.md](docs/vyos.md)), **UniFi** (devices, ports, every client, per-SSID bandwidth, WAN; see [docs/unifi.md](docs/unifi.md)), **Proxmox VE** (called by a poller, inside your network: nodes, VMs, containers and storage, plus VM control from the Hypervisors menu; see [docs/proxmox.md](docs/proxmox.md)), **Synology NAS** (DSM Web API, called by a poller: pools, volumes and disks with SMART, UPS, shares and snapshots, packages, containers, VMs, Hyper Backup, users, Security Advisor; controls from the NAS menu; see [docs/synology.md](docs/synology.md)), **Starlink** (the dish's local API at 192.168.100.1, called by a poller, no login: online state or outage cause, latency, ping drops, throughput, obstruction, dish alerts and firmware, with optional reboot and stow; feeds the Starlink box on the map and the speed test cards; see [docs/starlink.md](docs/starlink.md)). A box that's also polled over SNMP (a Proxmox node, a Meraki MX/MS/MR) shows as one device with both data sets, matched on serial number, any of its LAN/WAN addresses or its name. |
| Hypervisors | Every Proxmox VM and container with live state, filters and per-node views. Admins can start, shut down, reboot, stop, pause, hibernate and resume guests; migrate (live), clone, snapshot and roll back, back up and restore, change CPU and memory, grow disks, convert to templates and delete; and start all, stop all, migrate all, reboot or shut down a node. Text consoles for containers, VMs with a serial port and node shells. Control is off until it's allowed on the integration; disruptive actions are confirmed (the worst need the VMID or node name typed), and everything is in the audit log. Proxmox tasks show their live log. See [docs/proxmox.md](docs/proxmox.md). |
| NAS | Synology storage, apps and backups on one page with tabs. Admins can reboot or shut down the NAS (name typed to confirm), start and stop packages, containers and VMs, run and cancel Hyper Backup tasks and data scrubbing, take and delete snapshots and run Security Advisor. Off until allowed on the integration, confirmed and audited like the Hypervisors actions. See [docs/synology.md](docs/synology.md). |
| Integration pages | Each integration has its own page under the Integrations menu: sync state and errors, the devices it reports, the things it reports that aren't devices (Zscaler locations and GRE tunnels, SSE sites, VPN tunnels, ZDX apps, Cloudflare zones and roll-ups, kept here and out of Devices and the maps, still alerting when down), and the vendor's telemetry with graphs. Zscaler has ZIA, ZPA, ZDX, Client Connector, Device groups, Zero Trust Branch and AI tabs; Netskope, Cato, Prisma Access and Cloudflare share Sites & tunnels, Private access, Users & devices, Policies, Apps & AI and DLP tabs, each listing what its API can't show; Meraki shows networks, uplinks with loss and latency, clients and licensing; PAN-OS and FortiGate show sessions, throughput, tunnels, VPN users, interfaces and licences; Proxmox shows nodes, guests and storage. |
| Integration pages | Each integration has its own page under the Integrations menu: sync state and errors, the devices it reports, the things it reports that aren't devices (Zscaler locations and GRE tunnels, SSE sites, VPN tunnels, ZDX apps, Cloudflare zones and roll-ups, kept here and out of Devices and the maps, still alerting when down), and the vendor's telemetry with graphs. Zscaler has ZIA, ZPA, ZDX, Client Connector, Device groups, Zero Trust Branch and AI tabs; Netskope, Cato, Prisma Access and Cloudflare share Sites & tunnels, Private access, Users & devices, Policies, Apps & AI and DLP tabs, each listing what its API can't show; Cloudflare also has Gateway (DNS, HTTP and network traffic, top blocked domains), Access (apps, logins, service token expiry), DEX & posture, Zones (SSL, traffic, WAF events) and Audit log tabs; Meraki shows networks, uplinks with loss and latency, clients and licensing; PAN-OS and FortiGate show sessions, throughput, tunnels, VPN users, interfaces and licences; Proxmox shows nodes, guests and storage. |
| Zscaler logs | ZIA web, firewall and DNS logs pushed by **Cloud NSS** feeds (JSON over HTTPS, token-authenticated) to `/api/nss/ingest`. **Logs › User activity** shows top users, apps, blocked activity and threats with a per-user drill-down and event search. Storage has a hard size cap (120 GB by default), and the oldest logs are removed first once it is full. See [docs/zscaler-cloud-nss.md](docs/zscaler-cloud-nss.md). |
| App and push alerts | VisCon1 installs as an app (PWA) on iPhone, iPad, Android, Windows, macOS, Linux and ChromeOS: its own icon and window, shortcuts to the dashboard, open alerts, map and devices, and an offline page when the server can't be reached. Each user can turn on **alert notifications** per device under **Your account › App and alert notifications**, with a minimum severity; a resolve replaces the alert's notification. Standard Web Push (VAPID), nothing to sign up for; see [docs/app.md](docs/app.md). |
| Help and user guide | A searchable **Help** section covering every page (the **?** button in the top bar opens the chapter for the page you're on), and the same guide to download as a PDF or a single HTML file. Everything is generated from the Markdown chapters in [linkwatch/server/help](linkwatch/server/help), so the pages, the search and the downloads always match the running version. |
| AI assistant | Ask about the network in plain English (*"Why is the Atlanta path slow?"*), answered by **your own model** (Ollama, Open WebUI or any OpenAI-compatible server; public AI services are refused). The model only gets read-only lookups (devices, alerts, events, path probes with their baselines, speed tests, pollers, Zscaler, FTD and other integration data), never credentials; everything sent to it is scrubbed of secrets, and every question is logged with the lookups it made under Administration > Assistant log. It **learns from the telemetry** without retraining: baselines of what's normal per probe and ISP, hourly and daily digests written by the model, lessons it proposes for an admin to confirm, notes and 👍 answers, all searchable by the model (Assistant > What it has learned). The model can run on the VisCon1 server itself (`deploy/enable-local-llm.sh`: Ollama with qwen3.5:4b in a capped container with no open port). See [docs/assistant.md](docs/assistant.md). |
| REST API | `/api/v1` with read-only or read-write keys; reference at `/api/docs` |
| Users and sign-in | Local accounts with admin or read-only roles and an audit log; **Microsoft Entra ID single sign-on** over SAML with roles from Entra app roles or groups (see [docs/entra-sso.md](docs/entra-sso.md)). |

```
linkwatch/server        FastAPI web app, PostgreSQL (SQLite for local runs), alerting
linkwatch/poller        the LAN poller (pysnmp, ping, local APIs, spool)
linkwatch/integrations  one module per platform, shared by server and poller
deploy/                 Quadlet units, nginx site, update.sh (+ auto-update timer), reset-password.sh, deploy.sh, bootstrap-centos9.sh
docs/                   install-centos9.md (VPS walkthrough, firewalld), poller.md
```

### Why the code still says `linkwatch`

Only the name people see changed. Everything a running server or poller depends on keeps the old name, so the
usual update (`deploy/update.sh`, the auto-update timer, Pollers > Update, or the `install-poller.sh` one-liner)
carries on with nothing to migrate:

* the Python package `linkwatch/` and `Dockerfile.linkwatch`
* container, volume, network and unit names: `linkwatch-poller`, `linkwatch-web`, `linkwatch-db`, `linkwatch-update.timer`, `linkwatch-poller-helper`
* the images on GHCR, the `LW_*` environment variables, `/var/lib/linkwatch`, the database name and the `lw_session` cookie
* the `install-poller.sh` script name and URL

**Logos:** each theme shows its own VisCon1 logo: the white one for Classic Light (and auto on a light device), the
blue one for the dark themes and Navy console, and the green one for AS/400 phosphor green. They are animated SVGs
that hold still when the device asks for reduced motion, with static SVG and PNG fallbacks for favicons and home-screen
icons. The originals are in `docs/brand/`; `python docs/brand/build.py && node docs/brand/render-png.js` rebuilds
`linkwatch/server/static/brand/`.

**Install on the VPS:** follow [docs/install-centos9.md](docs/install-centos9.md).
**Install a poller:** [docs/poller.md](docs/poller.md).

### Run it locally

```sh
python -m venv .venv && . .venv/bin/activate
pip install -r linkwatch/requirements-dev.txt
export LW_SECRET_KEY=$(python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
export LW_ADMIN_PASSWORD=changeme
uvicorn --factory linkwatch.server.app:create_app --port 8080       # http://localhost:8080
# in another shell, after creating a token on the Pollers page:
LW_SERVER=http://localhost:8080 LW_ENROLL_TOKEN=enr_... LW_DATA_DIR=./data/poller python -m linkwatch.poller
python -m pytest -q tests/linkwatch
```

### Server settings (environment)

| Variable | Default | |
| --- | --- | --- |
| `LW_SECRET_KEY` | (required) | Fernet key; encrypts stored credentials and signs sessions |
| `LW_ADMIN_PASSWORD` | (required to sign in) | Web UI password |
| `LW_DATABASE_URL` | `sqlite:///./data/linkwatch.db` | `postgresql+psycopg://user:pass@host/db` in production |
| `LW_PUBLIC_URL` | `http://localhost:8080` | Used in alert links and the poller install command |
| `LW_POLL_INTERVAL` | `300` | Seconds; can also be changed in Settings |
| `LW_RAW_DAYS` / `LW_HOURLY_DAYS` | `7` / `365` | Retention of 5-minute samples and hourly averages |
| `LW_GUACD` | `linkwatch-guacd:4822` | guacd for remote desktop; see [docs/rdp.md](docs/rdp.md) |

---

## Zscaler Toolbox (ZIA module)

A self-hosted console for Zscaler admins. It is being built one module at a
time; this first module covers **ZIA**. ZPA and ZDX come next.

## What the ZIA module does

| Page | What it shows | Where the data comes from |
| --- | --- | --- |
| Overview | Users seen and bandwidth over 7 days, actions per policy type, rules doing the most blocking, locations, configuration health | ZIA API + imported logs |
| Users | Users seen in the last 48 hours or 7 days, with traffic, blocks and isolations | Imported logs, matched to the ZIA user directory |
| Logs to rules | Each log line next to the rule that allowed, blocked, isolated or cautioned it: order, criteria, scope, last change | Imported logs joined to rules from the ZIA API |
| Policies | Every rule across URL filtering, cloud app control, cloud firewall, DNS control, IPS, SSL inspection, file type control, sandbox and DLP, with 7-day hit counts; rules with no hits are flagged | ZIA API + imported logs |
| Log import | Upload CSV exports from the ZIA portal (Web, Firewall or DNS Insights) | Portal exports |
| API setup | OneAPI (ZIdentity) or legacy API key, Z-Insights, retention | |

The module is **read-only**: it never changes ZIA policy.

### Why logs are imported

ZIA only sends per-transaction logs, with the rule that decided each one, through
Cloud NSS. Without NSS, the portal's Insights exports are the only way to get
them, so the toolbox imports those files. The importer also accepts NSS-style
JSON lines (`rulelabel`, `urlfilterrulelabel`, `dnsreqrulelabel`...), so an NSS
feed can be added later without changing the views.

To export: in the ZIA portal, open **Analytics > Web Insights** (or Firewall or
DNS Insights), switch to **Logs**, add the rule name columns (URL filter rule,
cloud app rule, DLP rule, firewall rule or DNS rule), pick the time range and
export to CSV. Times without a zone are read as UTC.

## Run it

```sh
cp .env.example .env        # set TOOLBOX_PASSWORD at least
docker compose up -d --build
open http://localhost:8080
```

It starts with a sample tenant so you can look around. Connect your tenant on
**API setup**, then press **Sync now** (it also syncs every
`TOOLBOX_SYNC_MINUTES`). Importing your first log file or completing a sync
replaces the sample data.

The compose file binds to `127.0.0.1` only. If you expose it, put it behind
TLS and set `TOOLBOX_PASSWORD` (HTTP basic auth, user `admin`).

### Connecting to ZIA

**OneAPI (recommended).** In ZIdentity, create an API client with the ZIA
resource and a read-only admin role. Enter your vanity domain (the `acme` in
`acme.zslogin.net`), client ID and secret. The toolbox requests tokens from
`https://<vanity>.zslogin.net/oauth2/v1/token` and calls
`https://api.zsapi.net/zia/api/v1`.

**Legacy API key.** For tenants not yet on ZIdentity: choose your ZIA cloud
and enter an admin username, password and the API key from
*Administration > API Key Management*.

Secrets are encrypted at rest with Fernet (`TOOLBOX_SECRET_KEY`, or a key
generated into the data volume) and never sent back to the browser.

### Z-Insights (experimental)

With OneAPI, the toolbox can pull the 7-day bandwidth trend from Z-Insights
(GraphQL at `https://api.zsapi.net/zins/graphql`). The built-in query follows
Zscaler's published examples but has **not yet been verified on a live tenant**;
you can override it on API setup. If it fails, the error shows under *Last sync*
and bandwidth falls back to imported logs.

## Develop

```sh
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest -q
TOOLBOX_DATA_DIR=./data uvicorn --factory app.main:create_app --reload --port 8080
```

```
app/
  zia/        API auth (OneAPI, legacy), client with paging and 429 backoff,
              policy endpoints and rule normalisation, Z-Insights
  services/   sync, log import, page view models, settings, sample tenant
  templates/  server-rendered pages
tests/        pytest + respx (no network)
```
