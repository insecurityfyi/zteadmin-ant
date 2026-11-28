---
title: Integrations
summary: Connect vendor platforms over their APIs: Zscaler, Endpoint AI, SSE clouds, Cloudflare, Meraki, firewalls, UniFi, Proxmox and Synology.
keywords: integration, api, zscaler, oneapi, zia, zpa, zdx, client connector, zero trust branch, ai, ai guard, endpoint ai, squarex, netskope, cato, prisma access, cloudflare, gateway, access, dex, meraki, pan-os, palo alto, fortigate, fortinet, sonicwall, pfsense, vyos, unifi, proxmox, synology, sync, control actions
---
# Integrations

An **integration** reads a vendor platform over its API. Cloud APIs (Zscaler, Meraki, Netskope, Cloudflare and so
on) are called from the VisCon1 server. On-site APIs (UniFi, Proxmox, Synology, firewalls) are called by a poller,
so they stay inside your network.

## Add an integration (admins)

1. Open **Integrations > Manage integrations** (or **Connect an integration** if there are none yet).
2. Under **Add an integration**, pick the platform. Each card says whether it runs on a poller or the server.
3. Fill in the address and API credentials. For on-site platforms choose the **Poller** that can reach it (or a
   [poller group](pollers.md#poller-groups-and-failover), so another member runs it if that poller goes offline), and untick
   **Verify TLS** if it uses a self-signed certificate.
4. Leave **Allow control actions** off unless you want admins to change things on that platform from VisCon1
   (offered for Proxmox, Synology, Zscaler AI policy and Endpoint AI).
5. Press **Test**, then **Save**.

Use read-only API credentials wherever the platform offers them.

## Integration pages

Each integration has its own page under the **Integrations** menu. The coloured dot shows its state: green
*Connected*, amber *Partly working* (one area failed, the rest synced), red *Failing*, grey *Not synced yet*. The page
shows the last sync and any error, the objects it reports, and the vendor's telemetry with graphs. **Sync now**
collects it again straight away.

Objects an integration reports become devices, so they appear in the device list, on the map, and in alerts. A
failing integration opens the built-in **Integration failing** alert.

## What each platform shows

| Platform | Highlights |
| --- | --- |
| **Zscaler** (OneAPI) | ZIA locations and tunnels, ZPA App Connectors, ZDX app scores, Client Connector fleet, Zero Trust Branch sites, and an **AI** tab with generative AI app usage, AI & ML policy, DLP rules covering AI, and AI Guard |
| **Zscaler Endpoint AI Security** | Device fleet, AI activity and high-severity events, AI assistants, MCP servers, local models and AI browser extensions, policies, enrollment tokens and audit log |
| **Netskope**, **Cato Networks**, **Prisma Access** | One shared layout: Overview, Sites & tunnels, Private access, Users & devices, Policies, Apps & AI, DLP |
| **Cloudflare Zero Trust** | The shared tabs plus Gateway (DNS, HTTP and network traffic, top blocked domains), Access (apps, logins, service token expiry), DEX & posture, Zones (SSL, traffic, WAF events) and Audit log |
| **Cisco Meraki** | Networks, uplinks with loss and latency, clients and licensing |
| **Palo Alto PAN-OS**, **Fortinet FortiGate** | Sessions, throughput, tunnels, VPN users, interfaces and licences |
| **SonicWall** | SSL VPN users, licences and security services, interfaces, HA |
| **pfSense** | Gateways with delay and loss, firewall states, DHCP leases, IPsec, OpenVPN, WireGuard, services, CARP |
| **VyOS** | Interfaces, default gateways, IPsec, WireGuard, OpenVPN, DHCP leases |
| **UniFi Network** | Devices, ports, every client, per-SSID bandwidth and WAN; powers the [Wireless](wireless.md) menu |
| **Proxmox VE** | Nodes, VMs, containers and storage; powers the [Hypervisors](hypervisors-and-nas.md) menu |
| **Synology NAS** | Pools, volumes, disks, shares, packages, containers, backups; powers the [NAS](hypervisors-and-nas.md) menu |

SSE pages end each tab with **Not available through the vendor's API**, listing what the vendor console has but the
API doesn't.

## Control actions

Some integrations can change things: Proxmox guests, Synology packages and backups, Zscaler AI & ML rules and app
sanctioning, and Endpoint AI devices and policies. The same safety rails apply to all of them:

- Control is off until **Allow control actions** is ticked on the integration. It is checked on every request.
- Only admins see the buttons, and the server refuses anyone else.
- Every action asks for confirmation. The most disruptive ones need the object's name typed in.
- Every action, whether it worked or not, is written to the audit log and the event log.

### Zscaler AI tab

The **AI** tab shows which generative AI apps people use (users, data uploaded and downloaded, risk, sanctioned
state), how ZIA's AI & ML rules treat each app, and which DLP rules cover AI. Usage comes from Z-Insights, which runs
24 to 48 hours behind, so it covers the 7 days ending yesterday. With control actions allowed, admins can change AI &
ML rules and app sanctioning, activate ZIA changes, and manage AI Guard objects.

### Endpoint AI Security

The integration adds one device, **Endpoint AI fleet**, which turns to warning when there were high or critical AI
events in the last 24 hours, so you can alert on it. With control allowed, admins can revoke or delete devices, manage
enrollment tokens, and create, edit, enable or disable policies and setting profiles.
