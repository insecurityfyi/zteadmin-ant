---
title: Event log and audit log
summary: What happened on the network and who changed what in VisCon1.
keywords: event log, events, history, up, down, audit, audit log, changes, who, sign-ins
---
# Event log and audit log

## Event log

**Overview > Event log** records what happened on the network: devices and ports going up and down, alerts opening
and clearing, pollers connecting and disconnecting, integration failures, path network changes, speed test caps and
configuration changes. Filter it by kind, or open a device's **Events** tab to see just that device. Events are kept
for 180 days.

## Audit log (admins)

**Administration > Audit log** records sign-ins and every change made in the web UI: who did it, from which address,
and what changed. Control actions (SSH and remote desktop sessions, Proxmox and Synology actions, Zscaler policy
changes, poller commands) are audited too, whether they worked or failed. The last 200 entries are shown; entries are
kept for a year.
