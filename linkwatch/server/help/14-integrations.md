---
title: Integrations
summary: Connect vendor platforms over their APIs: Zscaler, Endpoint AI, SSE clouds, Cloudflare, Meraki, firewalls, UniFi, Proxmox, Synology and Starlink.
keywords: integration, api, zscaler, oneapi, zia, zpa, zdx, client connector, zero trust branch, ai, ai guard, endpoint ai, squarex, netskope, cato, prisma access, cloudflare, gateway, access, dex, meraki, pan-os, palo alto, fortigate, fortinet, cisco, ftd, firepower, secure firewall, fdm, fmc, cdfmc, sonicwall, pfsense, vyos, unifi, proxmox, synology, starlink, dish, satellite, obstruction, stow, reboot dish, 192.168.100.1, sync, control actions
---
# Integrations

An **integration** reads a vendor platform over its API. Cloud APIs (Zscaler, Meraki, Netskope, Cloudflare and so
on) are called from the VisCon1 server. On-site APIs (UniFi, Proxmox, Synology, Starlink, firewalls) are called by a poller,
so they stay inside your network.

## Add an integration (admins)

1. Open **Integrations > Manage integrations** (or **Connect an integration** if there are none yet).
2. Under **Add an integration**, pick the platform. Each card says whether it runs on a poller or the server.
3. Fill in the address and API credentials. For on-site platforms choose the **Poller** that can reach it (or a
   [poller group](pollers.md#poller-groups-and-failover), so another member runs it if that poller goes offline), and untick
   **Verify TLS** if it uses a self-signed certificate.
4. Leave **Allow control actions** off unless you want admins to change things on that platform from VisCon1
   (offered for Proxmox, Synology, Starlink, Zscaler AI policy and Endpoint AI).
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
| **Zscaler** (OneAPI) | ZIA locations and tunnels, ZPA App Connectors, ZDX app scores, Client Connector fleet, ZIA device groups with the devices in each, Zero Trust Branch sites, and an **AI** tab with generative AI app usage, AI & ML policy, DLP rules covering AI, and AI Guard |
| **Zscaler Endpoint AI Security** | Device fleet, AI activity and high-severity events, AI assistants, MCP servers, local models and AI browser extensions, policies, enrollment tokens and audit log |
| **Netskope**, **Cato Networks**, **Prisma Access** | One shared layout: Overview, Sites & tunnels, Private access, Users & devices, Policies, Apps & AI, DLP |
| **Cloudflare Zero Trust** | The shared tabs plus Gateway (DNS, HTTP and network traffic, top blocked domains), Access (apps, logins, service token expiry), DEX & posture, Zones (SSL, traffic, WAF events) and Audit log |
| **Cisco Meraki** | Networks, uplinks with loss and latency, clients and licensing |
| **Palo Alto PAN-OS**, **Fortinet FortiGate** | Sessions, throughput, tunnels, VPN users, interfaces and licences |
| **Cisco Secure Firewall (FTD)** | Through FDM, FMC or cdFMC: every managed firewall with health, interfaces, site-to-site tunnels (each one alerts when it goes down), remote access users, HA, default routes and ARP. See [Cisco FTD](integrations.md#cisco-secure-firewall-ftd) |
| **SonicWall** | SSL VPN users, licences and security services, interfaces, HA |
| **pfSense** | Gateways with delay and loss, firewall states, DHCP leases, IPsec, OpenVPN, WireGuard, services, CARP |
| **VyOS** | Interfaces, default gateways, IPsec, WireGuard, OpenVPN, DHCP leases |
| **UniFi Network** | Devices, ports, every client, per-SSID bandwidth and WAN; powers the [Wireless](wireless.md) menu |
| **Proxmox VE** | Nodes, VMs, containers and storage; powers the [Hypervisors](hypervisors-and-nas.md) menu |
| **Synology NAS** | Pools, volumes, disks, shares, packages, containers, backups; powers the [NAS](hypervisors-and-nas.md) menu |
| **Starlink** | The dish's online state or outage cause, latency, ping drops, throughput, obstruction, dish alerts and firmware, with reboot and stow; feeds the Starlink box on the [map](network-map.md#starlink-on-the-map) and the [speed test](speed-tests.md#starlink-dish-status) cards. See [Starlink](integrations.md#starlink) |

SSE pages end each tab with **Not available through the vendor's API**, listing what the vendor console has but the
API doesn't.

## Control actions

Some integrations can change things: Proxmox guests, Synology packages and backups, rebooting and stowing a Starlink
dish, Zscaler AI & ML rules and app sanctioning, and Endpoint AI devices and policies. The same safety rails apply to all of them:

- Control is off until **Allow control actions** is ticked on the integration. It is checked on every request.
- Only admins see the buttons, and the server refuses anyone else.
- Every action asks for confirmation. The most disruptive ones need the object's name typed in.
- Every action, whether it worked or not, is written to the audit log and the event log.

### Zscaler AI tab

The **AI** tab shows which generative AI apps people use (users, data uploaded and downloaded, risk, sanctioned
state), how ZIA's AI & ML rules treat each app, and which DLP rules cover AI. Usage comes from Z-Insights, which runs
24 to 48 hours behind, so it covers the 7 days ending yesterday. With control actions allowed, admins can change AI &
ML rules and app sanctioning, activate ZIA changes, and manage AI Guard objects.

### Sync progress

While a cloud integration syncs, its page shows a progress bar: the step it is on (for Zscaler, each product such as
ZIA, Client Connector or device groups), how many steps are done, a detail such as how many devices have been read so
far or a Zscaler rate-limit wait, and the time so far. **Sync now** runs in the background, so you can stay on the page
or leave it; the page reloads with the new data when the sync finishes, and afterwards shows how long the last sync
took, step by step. Scheduled syncs show the same bar, and the Integrations list says which integrations are syncing.
Integrations that run on a poller don't report progress.

### Zscaler Device groups tab

Neither the ZIA nor the Client Connector portal lists which devices are in which device group. The **Device groups**
tab does: every ZIA device group (predefined OS groups, No Client Connector, Cloud Browser Isolation and any custom
groups), with the devices in each, and a table of every device with its groups, owner, OS and model. When the
**Client Connector** option is on too, each device is matched by hostname to Client Connector for its agent version,
registration state and last seen time. It needs **ZIA** turned on, and is refreshed with the rest of the integration.

A group that ZIA returns without device names is filled by matching its group type and OS, and is marked
**inferred**. Device groups in the Client Connector portal (used for app profiles) aren't in Zscaler's public API.

### Endpoint AI Security

The integration adds one device, **Endpoint AI fleet**, which turns to warning when there were high or critical AI
events in the last 24 hours, so you can alert on it. With control allowed, admins can revoke or delete devices, manage
enrollment tokens, and create, edit, enable or disable policies and setting profiles.

### Starlink

The Starlink integration reads the dish's own local API at `192.168.100.1`. It needs no account, password or API key,
but the poller you pick must be able to reach that address. That's the only setup step that takes any thought.

**1. Give the poller a route to 192.168.100.1.** The dish always answers on that address, whatever mode the Starlink
router is in. Pick whichever matches your network:

- **Your gateway has Starlink as a WAN** (bypass mode, the usual setup with UniFi, pfSense or VyOS). Add a static
  route on the gateway for `192.168.100.1/32` out the Starlink WAN, so any poller on the LAN reaches it:
  - **UniFi**: **Settings > Routing > Static Routes > Create**. Destination `192.168.100.1/32`, type **Interface**,
    interface: the Starlink WAN.
  - **pfSense**: **System > Routing > Static Routes > Add**. Destination `192.168.100.1/32`, gateway: the Starlink
    WAN's DHCP gateway. Automatic outbound NAT then translates it out that WAN.
  - **VyOS**: `set protocols static route 192.168.100.1/32 dhcp-interface eth2` (the Starlink WAN), then `commit; save`.
    Your source NAT rule for that WAN covers the traffic.
- **The speed test poller already has a Starlink VLAN** (lane `ens192.30` in
  [Option 1](speed-tests.md#option-1-one-poller-one-vlan-per-isp-recommended)). If the gateway's policy route sends
  everything from that VLAN out Starlink (destination *any*, not just *Internet*), add a host route on the poller
  host instead: `nmcli con mod isp-starlink +ipv4.routes "192.168.100.1/32 10.0.30.1"` (your VLAN 30 gateway), then
  `nmcli con up isp-starlink`.
- **The poller is on the Starlink router's own Wi-Fi or LAN** (not bypass mode). Nothing to do: the router already
  routes to the dish. You can also fill in **Starlink router address** (`192.168.1.1`) for the router's status and a
  router reboot button.

Check it from the poller host: `podman exec linkwatch-poller python -m linkwatch.integrations.starlink` (or
`docker exec`). It prints the dish's firmware, state, latency and drops, or says what failed.

**2. Add the integration.** **Integrations > Manage integrations > Starlink**. Pick that poller, leave **Dish address**
as `192.168.100.1`, and set **ISP name on the map and speed tests** to the name your Starlink WAN already has on the
map and speed test page (`Starlink Satellite` by default). Tick **Allow control actions** only if admins should be
able to reboot or stow the dish. Press **Test**, then **Save**.

**What you get.** The integration page shows the dish's state, latency, ping drops over the last 15 minutes, how much
of the sky is obstructed, throughput, dish alerts (thermal throttling, motors stuck, mast not vertical, slow Ethernet,
water detected and others), firmware and software update state, with latency, drop and throughput graphs. The dish
is also a device, **Starlink dish**, that turns red with the outage cause (*Obstructed*, *No satellites*, *Stowed*...)
and amber when it raises an alert, so the usual *Device down* and *Platform reports a problem* alerts cover it. Three
more rules watch link quality: **Starlink obstructed**, **Starlink dropping packets** and **Starlink latency high**
(see [Alerts](alerts.md#built-in-rules)). Add the **Starlink** widget to a dashboard for the same figures at a glance.

**Controls.** With control allowed, admins get **Reboot dish** (type the integration's name to confirm), **Stow dish**
and **Unstow dish**, and **Reboot router** when a router address is set. Stowing lays the dish flat for moving it or
clearing snow; Starlink internet stops until you unstow it.

**What it can't do.** The dish's API doesn't need a login, but changing Wi-Fi names, passwords or other router
settings does need the Starlink app's signed login, so VisCon1 doesn't offer them. If the dish can't be reached at
all (unplugged, or the route is missing), the integration shows as failing and the *Integration failing* alert opens.

### Cisco Secure Firewall (FTD)

Pick **Managed by** to match how the firewall is run: **FDM** (its own web page; one firewall), **FMC** (an on-prem
management center; every FTD it manages becomes a device) or **cdFMC** (the cloud management center in Security Cloud
Control, signed in with an API token). Use a read-only user. Only these FTDs and FMC domain narrow what an FMC
integration reads.

- Each site-to-site tunnel is its own *VPN tunnel* object, so a tunnel going down raises the usual device-down alert.
- A firewall turns amber when its HA peer isn't healthy, when the interface of a default route is down, or when FMC
  health is yellow or red.
- With FDM you also get interface traffic, CPU, memory and connections. FMC can't read those from a firewall, so add
  the FTDs over SNMP too; each stays one device.
- Interface MACs and the ARP table feed MAC fingerprinting, interface addresses feed the subnet and VLAN maps, and VTI
  tunnel interfaces let path probes show a *confirmed IPsec* overlay.

