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

> **Coming soon:** pollers at the same site can be put in a group that shares the polling and takes over if one of
> them goes offline. This section will describe how to set up a group, how devices are shared between its pollers,
> and what happens during a failover, once the feature is released.

## SSH and remote desktop through a poller

Each connected poller can open a console to any host it can reach. See [SSH and remote desktop](remote-access.md).
