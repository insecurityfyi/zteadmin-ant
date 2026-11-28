---
title: Ports and health
summary: Find busy, down or erroring interfaces, mark internet uplinks, and rank devices by CPU, memory, latency and sensors.
keywords: ports, interfaces, utilisation, utilization, errors, discards, down, shut down, busiest, internet uplink, wan, alert if down, health, cpu, memory, latency, packet loss, temperature, fans, power, sensors, storage, disk, load, tcp
---
# Ports and health

## Ports

**Ports > All ports** lists every interface on every device. The menu has quick filters:

- **Down**: ports whose link is down while the port is enabled.
- **With errors**: ports with input or output errors since the last poll.
- **Busiest**: sorted by utilisation at the last poll.

Click a port for its own page, with traffic, utilisation, error and discard graphs for 6 hours up to 1 year.

### Port buttons (admins)

| Button | What it does |
| --- | --- |
| **Alert if down** | Raises a *Port down* alert when this port's link goes down. Turn it on for uplinks and server ports, and leave it off for desk ports that go down every evening. |
| **Internet uplink** | Draws this port to its ISP's circle on the network map, with its speed and live traffic. Use it for a WAN port that no integration reports, such as a firewall polled only over SNMP. |

## Health

The **Health** menu ranks every device by one measure, worst first. Each row links to the device and its graph.

| Page | Shows |
| --- | --- |
| Processors, Memory | CPU and memory use from SNMP or the integration |
| Latency, Packet loss | From the pollers' pings |
| Temperature, Fans, Power, Component state | Hardware sensors from ENTITY-SENSOR-MIB, the Cisco environment MIB and LM-SENSORS |
| Storage | Disk and flash use (hrStorage) |
| Load and TCP/IP | Load average, processes, swap, TCP connections, retransmits and resets, IP and UDP errors |
| Disk I/O | Read and write rates per disk |
| Custom OID values | Every value from your [custom OIDs](custom-oids.md) |

A sensor that reports a problem (a failed fan, a hot inlet, a full disk) opens the built-in **Sensor problem** or
**Storage** alert. You can write your own rules on any sensor reading; see [Alerts and notifications](alerts.md).
