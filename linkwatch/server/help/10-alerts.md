---
title: Alerts and notifications
summary: Work with open alerts, tune the built-in rules, build your own rules, and choose where alerts are sent.
keywords: alerts, starlink obstructed, starlink drops, starlink latency, alarm, acknowledge, ack, resolved, history, rule, rule builder, built-in rules, threshold, severity, critical, warning, info, notification, email, teams, slack, webhook, smtp
---
# Alerts and notifications

## Working with alerts

The **Alerts** menu shows the count of open alerts. Its pages are:

- **Open**: alerts that are happening now, worst first.
- **Acknowledged**: alerts someone has acknowledged. They stay until the condition clears.
- **History**: alerts resolved in the last 7 days.

Press **Acknowledge** on an open alert to show the team you are on it. To clear the whole list at once, press
**Acknowledge all** at the top of the **Open** page and confirm. It acknowledges only the alerts listed on the page,
so an alert that opens while you are looking stays open. Acknowledging doesn't silence the condition;
the alert resolves by itself when the condition stops. Every alert opening, acknowledged and clearing is written to
the event log (**Alerts > Alert events**).

The **Alerts per day** graph shows critical alerts and warnings over time.

## Built-in rules

VisCon1 comes with these rules. Under **Built-in rules**, admins can change each rule's threshold, the number of polls
it must hold for, and its severity, or turn it off.

| Rule | Opens when | Default |
| --- | --- | --- |
| Device down | No ping and no SNMP or API answer, or the platform reports it offline | critical, 2 polls |
| Platform reports a problem | An integration reports the object as alerting or degraded | warning |
| High CPU | CPU above the threshold | 85%, 3 polls, warning |
| High memory | Memory above the threshold | 90%, 3 polls, warning |
| Port down | A port marked **Alert if down** is enabled but its link is down | critical |
| Port errors | In or out errors per poll above the threshold | 100, warning |
| High bandwidth | Port utilisation above the threshold | 85%, 2 polls, warning |
| Sensor problem | A sensor reports warning or critical, or a temperature is above the threshold | 70 °C, 2 polls, warning |
| Storage nearly full | A disk or flash volume is fuller than the threshold | 90%, warning |
| Integration failing | An API integration could not sync | warning |
| Poller offline | A poller hasn't been heard from for three poll intervals | critical |
| Poller group failover | A member of a [poller group](pollers.md#poller-groups-and-failover) is offline and the others are polling its devices | warning |
| Path loss, Path latency, Path changed networks | See [Path probes](path-probes.md#alerts) | |
| Wi-Fi weak signal | A wireless client's signal is below the threshold | -75 dBm, warning |
| Wi-Fi high retries | A client retries more than the threshold share of its frames | warning |
| Wi-Fi channel congested | A radio's channel utilisation is above the threshold | warning |
| Starlink obstructed | The Starlink dish reports more of its sky view obstructed than the threshold | 2%, 3 polls, warning |
| Starlink dropping packets | Starlink ping drops over the last 15 minutes are above the threshold | 5%, 2 polls, warning |
| Starlink latency high | Starlink's average latency over the last 15 minutes is above the threshold | 100 ms, 3 polls, warning |

## Your own rules (admins)

**Alerts > Your rules > New rule** opens the rule builder. A rule reads as a sentence:

*When a* **port** *has* **utilisation** **above** **80** % *for* **3** *polls in a row, raise a* **warning**.

| Object | Metrics |
| --- | --- |
| Device | Status (up, down, warn, unknown), CPU %, memory %, latency ms, packet loss %, uptime in minutes, ports down |
| Port | Utilisation %, inbound Mb/s, outbound Mb/s, errors per poll, link state, admin state |
| Health sensor | Reading (in the sensor's unit), status (ok, warn, crit) |

**Applies to** narrows the rule by device type, site, data source (SNMP, ping or an integration) and name patterns
for the device, port or sensor. Patterns are comma-separated and use `*` and `?`, for example `core-*` or
`Te1/1/*`; plain text matches anywhere in the name. Leave a field empty to include everything.

The **Right now** panel shows which objects would alert with the current data (ignoring the poll count), so you can
tune a rule before you save it.

### How rules behave

- Rules are checked on every poll or integration sync, and use the same notifications, event log and Acknowledge
  button as the built-in rules.
- An alert opens once the condition has held for the set number of polls in a row, and clears by itself when it
  stops holding.
- CPU, memory and port metrics aren't checked while a device is down, so one outage doesn't open a pile of alerts.
  Status, latency and loss still are.
- Editing a rule resets its poll count. Deleting a rule clears its open alerts.

### Examples

| Rule | Settings |
| --- | --- |
| Uplinks running hot | Port, utilisation, above 70, 3 polls; port name `uplink, Te*` |
| Something rebooted | Device, uptime, below 10, 1 poll; type Firewall |
| Hot inlet air | Health sensor, reading, at or above 35, 2 polls; sensor type temperature, sensor name `inlet` |
| Core switch losing links | Device, ports down, above 2, 1 poll; device name `core-*` |
| A branch firewall is down | Device, status, is, down, 1 poll, critical; device name `*-fw*` |

## Where alerts are sent (admins)

**Settings > Where alerts are sent** (also **Alerts > Notifications**) holds the targets:

- **Teams**, **Slack** or a generic **webhook**: paste the webhook URL.
- **Email**: the SMTP server, sign-in and the addresses to send to (comma separated).

Each target has **Send alerts of at least** (info, warning or critical) and a **Send test** button. Alerts are sent
when they open and when they resolve.

To get alerts as notifications on your phone or computer, see [The app and alert notifications](app-and-notifications.md).
Every user can turn those on for themselves.
