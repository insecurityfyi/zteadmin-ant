---
title: Getting started
summary: What VisCon1 is, signing in, roles, finding your way around and getting help.
keywords: introduction, overview, login, sign in, password, sso, microsoft, entra, roles, admin, read-only, viewer, menu, sidebar, theme, search
---
# Getting started

**VisCon1** (Visibility and Control One) is a network monitoring portal. Small programs called **pollers** run inside
your network, collect SNMP, ping and API data from your devices, and send it out to the VisCon1 server over an
outbound HTTPS connection. Nothing has to connect *in* to your sites. The portal turns that data into dashboards,
graphs, maps, alerts and reports, and gives admins tools such as SSH and remote desktop consoles, speed tests and
hypervisor control.

This guide is for people who use VisCon1 day to day. It is the same text as the in-app **Help** pages, so the
downloaded copy always matches the version of VisCon1 you got it from.

## Signing in

Open the portal address your administrator gave you (for example `https://utilz.example.net`).

- **Sign in with Microsoft** appears when single sign-on is turned on. Use your normal work account; Microsoft
  checks your password, MFA and any Conditional Access rules. Your VisCon1 role comes from the app role or group
  your administrator assigned you in Microsoft Entra ID.
- **Sign in with a password** is for local accounts. Your administrator may limit password sign-in to a break-glass
  admin account once single sign-on works.

After eight wrong passwords within 15 minutes from one address, sign-in from that address is paused for 15 minutes.

To sign out, open your user menu (your name at the top right) and press **Sign out**. Signing out of VisCon1 does
not sign you out of Microsoft.

## Roles: admin and read-only

| Role | Can do |
| --- | --- |
| **Admin** | Everything: add and change devices, integrations, pollers, alert rules and settings; run speed tests and path probes on demand; open SSH and remote desktop consoles; use control actions (Proxmox, Synology, Zscaler) where they are allowed. |
| **Read-only** | See every page, graph, map and alert; arrange their own dashboard; change their own password, theme and menu; turn on alert notifications on their own devices. Buttons that change things are hidden. |

If you expect a button that you can't see, you are probably signed in with a read-only account. The role is shown
at the top of your user menu.

## Finding your way around

The **menu** lists the main sections:

| Section | What's in it |
| --- | --- |
| Overview | Your dashboard, the event log and the network map |
| Devices | Every device, devices by type, devices that are down, adding devices and Discovery |
| Ports | Every interface, ports that are down, ports with errors, the busiest ports |
| Health | CPU, memory, latency, loss, temperature, fans, power, storage, load and TCP/IP, disk I/O and custom OID values |
| Paths | Path probes: hop-by-hop traces to targets you care about |
| Speed tests | Scheduled internet speed tests per ISP |
| Alerts | Open, acknowledged and resolved alerts, alert rules and notifications |
| Wireless | Wi-Fi dashboard and clients (shown when a UniFi integration exists) |
| Map | The network map, with Layer 3 (subnets) and Layer 2 (VLANs) views |
| Hypervisors | Proxmox virtual machines (shown when a Proxmox integration exists) |
| NAS | Synology storage, apps and backups (shown when a Synology integration exists) |
| Integrations | A page per connected platform, and **Manage integrations** |
| Logs | Zscaler Cloud NSS user activity and event search |

At the top right:

- **Search devices** finds a device by host name, IP address, platform or serial number. Press Enter to search.
- The **pollers chip** (for example *2/2 pollers*) shows how many pollers are connected. Green means all of them,
  amber some, red none. Click it to open the Pollers page.
- **Install app** appears when your browser can install VisCon1 as an app. See [The app and alert notifications](app-and-notifications.md).
- **Help** (the question mark) opens this guide. On most pages it opens the chapter about that page.
- Your **user menu** has Your account, Pollers, Settings, Discovery, Administration (admins) and Sign out. The
  VisCon1 version and build are at the bottom of it.

### Menu style and themes

VisCon1 has a **top menu** in the style of classic network consoles, or a **left sidebar** with icons. It also has
seven colour themes: VisCon1 (follows your device's light or dark setting), Midnight NOC, Classic Light, Zscaler
Blue, Graphite + Orange, Navy console and AS/400 phosphor green. Your administrator sets the defaults under
**Administration > Appearance**; you can choose your own under **Your account > Theme and menu**. On screens narrower
than 900 px the sidebar turns into the top menu.

## Using Help

- **Search** at the top of every Help page searches the whole guide as you type. Results are ranked by how well
  the title and text match, and each shows the passage that matched. Press Enter to open the first result, or use the
  arrow keys to pick one.
- Each chapter has a list of its sections on the side.
- **Download the user guide** on the Help home page gives you the whole guide as a **PDF** or as a single **HTML**
  file you can keep, print or send. Both are generated from the same text as these pages, so they always match the
  version of VisCon1 you downloaded them from.

## Words used in this guide

| Term | Meaning |
| --- | --- |
| Poller | A small container that runs on your network, polls devices and APIs, and sends results to VisCon1 over outbound HTTPS. |
| Device | Anything VisCon1 monitors: a switch, router, firewall, server, access point, hypervisor node, NAS, or an object an integration reports. |
| Integration | A connection to a vendor platform's API (Zscaler, UniFi, Proxmox, Synology, Meraki, Cloudflare and others). |
| Lane | In speed tests, one path out to the internet that a poller tests: the default route, a VLAN interface or a source address. |
| Source of truth | The poller whose speed test results the Speed tests page and dashboard widget show by default. |
| Poll | One round of collecting data from a device. The default interval is every 300 seconds (5 minutes). |
