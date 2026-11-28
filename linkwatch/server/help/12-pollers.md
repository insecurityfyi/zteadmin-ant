---
title: Pollers
summary: Install, name, update, reload, revoke and reset the pollers that collect data inside your network.
keywords: high availability, ha, group, failover, poller, install, enroll, token, update, reload config, rename, naming scheme, revoke, factory reset, spool, offline, container, podman, docker
---
# Pollers

A **poller** is a small container that runs on your network. It polls devices over SNMP and ping, calls on-site APIs
(UniFi, Proxmox, Synology, firewalls), runs path probes and speed tests, and relays SSH and remote desktop sessions.
It only ever connects **out** to VisCon1 over HTTPS; nothing connects in to your site.

If the connection drops, the poller keeps polling and stores results on disk, then sends them in order when it
reconnects, so graphs have no gaps. One poller comfortably handles about 150 devices at a 5-minute interval.

## The Pollers page

**Pollers** (in your user menu, the sidebar, or the pollers chip at the top) lists every poller with its status,
version, last cycle time and the result of its last command.

> **Tip:** if a poller's **Last cycle** time gets close to the poll interval, add a second poller and move some
> devices to it.

## Add a poller (admins)

1. Press **Add poller**. VisCon1 shows a one-time enrollment token and a ready-made install command.
2. Run the command as root on a Linux host at the site (any machine with Podman or Docker).
3. The poller enrolls, appears on the page as connected, and is ready to have devices assigned to it.

The poller needs outbound HTTPS to VisCon1, and SNMP (UDP 161), ping and HTTPS to the devices and APIs it polls.

## Commands (admins)

Use the buttons on a poller, or tick several (or **Select all connected**) and use the bar at the top.

| Command | What it does |
| --- | --- |
| **Reload config** | Sends the poller its devices, credentials, APIs and probes again and checks it holds the same numbers. |
| **Update** | Has the poller's host pull the latest image and restart the container. The result shows the version it came back with. |
| **Rename** | Changes the poller's name. |
| **Revoke** | Cuts the poller off immediately. |
| **Factory reset** | After you type its name, the poller deletes its key, its stored results and its update state, and waits to be enrolled again. Its record is removed; its devices are left without a poller. |

### Poller names

**Settings > Poller names** sets a base name such as `poller-hq`. Every poller enrolled after that is named
`poller-hq.1`, `poller-hq.2` and so on. Existing pollers keep their names; use **Rename** to bring them into the
scheme.

## Poller groups and failover

Put two or three pollers at the same site into a **poller group** and they share the polling. If one of them goes
offline, the others take over its devices within a couple of minutes, and give them back when it returns.

### Set up a group (admins)

1. Install two or three pollers at the site, each on a different host (ideally on different hypervisors or power).
   Every member must be able to reach all of the group's devices.
2. On **Pollers**, open **New poller group**. Give it a name (for example the site), tick the member pollers, and
   choose **Fail over after** (90 seconds by default, 30 to 3600).
3. Tick **Also move the devices and local APIs assigned straight to these pollers into the group** to bring the
   members' existing devices in. Otherwise only devices you assign to the group from now on use it.
4. Press **Create group**. The devices are shared out straight away.

To put a single device or local API in the group, edit it and pick the group in the **Poller** list, under
**Poller groups (shared, with failover)**. CSV import offers the groups too. A scan from a member poller in
[Discovery](devices.md) adds the devices it finds to the group.

A poller can be in one group at a time. Edit a group to rename it, change its failover time or change its members.

### How the work is shared

- The group's devices are spread evenly across its members. The device page shows which member polls it now under
  **Collected by**, with a **group** tag.
- Local APIs (UniFi, Proxmox, Synology, firewalls) assigned to the group run on one member, preferring one whose
  image supports that integration.
- The Pollers page shows each group with its members, how many devices each is polling, and which are offline or
  failed over.

### What happens when a member goes offline

1. For the first part of the failover time nothing moves, so a quick restart or an update doesn't shuffle devices.
2. Once the member has been gone longer than **Fail over after**, its devices and local APIs move to the members
   that are still connected. Those members poll the moved devices straight away instead of waiting for their next
   cycle.
3. The move is written to the [event log](event-log.md) and the **Poller group failover** alert opens.
4. When the member reconnects, it takes its share of devices back, the alert clears and the event log says so.
   Local APIs stay where they are, so a short outage doesn't move them back and forth.

Results the offline member stored while it was disconnected are still accepted for the times nobody else polled
the device, so the graphs keep what it saw.

If every member of a group is offline nothing can move. The **Poller offline** alert fires for each one and the
failover alert says the group's devices aren't being polled.

### What stays on one poller

Some features belong to one box and don't move:

| Feature | Why it stays |
| --- | --- |
| Path probes | Each probe measures from the pollers you picked for it. Pick two members to keep measuring if one goes. |
| Speed tests | Lanes use one host's own WAN interfaces. Each member keeps its own schedule. |
| Discovery scans | A scan runs on the poller you chose for it. |
| SSH and remote desktop | A device's **SSH** and **Remote desktop** buttons go through whichever member polls it now. A session that is open when its poller goes offline ends; open it again. The box on a poller's card always uses that poller. |
| Zscaler log intake | Cloud NSS feeds send logs straight to VisCon1, not through a poller, so nothing changes. |

### Remove a group

**Delete group** under a group's **Edit** keeps every device on the poller polling it now, without failover. The
pollers themselves are not changed.

## SSH and remote desktop through a poller

Each connected poller can open a console to any host it can reach. See [SSH and remote desktop](remote-access.md).
