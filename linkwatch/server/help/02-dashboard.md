---
title: Dashboard
summary: Arrange your own grid of widgets, change the time range and set a default layout for everyone.
keywords: overview, starlink widget, home, widgets, customise, customize, layout, grid, navy console, status cards, health score, traffic graph, note
---
# Dashboard

The **Overview > Dashboard** page is the first page you see after signing in. It is a grid of widgets that each
person arranges for themselves. Read-only users can arrange theirs too.

## Customise your dashboard

1. Click **Customise** at the top right.
2. **Add a widget…** puts a new widget at the end of the grid.
3. Move a widget by dragging its ⠿ handle, or with the ← and → buttons.
4. The width menu sets ¼, ⅓, ½, ⅔ or full width.
5. **Settings** on a widget chooses what it shows, for example the port for a traffic graph or the metric for *Top
   devices*. **✕** removes the widget.
6. Every change is saved as you make it. Click **Done** when you're finished.

**Reset** goes back to the default layout.

Admins also get **Make default for everyone**. Everyone who hasn't customised their own dashboard then sees that
layout. Without a site default, VisCon1 uses its built-in layout.

## Time range

The **Last 24 hours** menu next to Customise changes the time range of every graph on the page at once.

## Widgets

| Widget | Shows | Settings |
| --- | --- | --- |
| Status cards | Total devices (and how many were added in the last 7 days), online with a percentage, offline devices and critical alerts, average latency and bandwidth now, with trend lines | |
| Network traffic | Inbound and outbound traffic summed over every monitored port | Routers and firewalls only; tall (two rows) |
| Overall health | A 0 to 100 score: the share of devices up (a device needing attention counts half), less 5 for each open critical alert and 2 for each warning. 90 and above is Good, 70 and above is Fair, lower is Poor | |
| Devices | Every device with status, IP, site, poller, CPU and memory bars and last poll; down devices first; searchable | Rows per page |
| Summary | Devices up, open alerts, ports, busiest port and slowest poll cycle | |
| Traffic graph | In and out traffic for one port | Port (blank means the busiest port) |
| Open alerts | Open and acknowledged alerts, worst first | All or critical only, rows |
| Devices by site | A coloured tile per device, grouped by site | |
| Busiest ports | Highest utilisation at the last poll | Rows |
| Top devices | Devices ranked by CPU, memory, latency or loss | Metric, site, rows |
| Device graph | CPU and memory, latency and loss, or total traffic for one device | Device, graph |
| Devices with problems | Down (and optionally warning) devices, longest first | Down only, rows |
| Event log | The latest events | Kind, rows |
| Integrations | Sync state and object count for each integration | |
| Health sensors | Sensors in alarm, then the highest readings | Sensor type, rows |
| Network map | The neighbour map | Site, height |
| Speed tests by ISP | The latest download, upload, latency, jitter and loss per ISP, with a history graph | Graph (download, upload, latency or loss), show graph, poller (blank means the source of truth) |
| Starlink | Each Starlink dish: online or the outage cause, latency, ping drops, obstruction and throughput, with a latency and drops graph | Show graph |
| Note | Your own text. Links are clickable | Text |

The **Speed tests by ISP** widget shows the results of the [source of truth](speed-tests.md#source-of-truth) poller
unless you pick another poller in its settings.

## Navy console starting layout

With the **Navy console** theme, anyone who hasn't customised their dashboard, and whose admin hasn't set a site
default, starts from status cards, a tall network traffic graph, overall health, the highest CPU and the device
table. These widgets can be added to the dashboard in any theme.
