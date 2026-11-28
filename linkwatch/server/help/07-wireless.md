---
title: Wireless
summary: The Wi-Fi dashboard for access points, radios, SSIDs and clients, and the UniFi clients and switch port views.
keywords: wireless, wifi, wi-fi, unifi, access point, ap, radio, channel, ssid, client, signal, rssi, snr, retries, roaming, sticky, interference, utilization, directly attached, switch ports
---
# Wireless

The **Wireless** menu appears once a UniFi Network integration exists. It has the **Wireless dashboard**, a
**Problems only** view, **Wi-Fi & clients**, and **Map with clients**.

## Wireless dashboard

The top row of cards summarises the whole Wi-Fi network:

| Card | What it means |
| --- | --- |
| Wi-Fi clients | Clients now, split by band |
| Average signal | Mean signal strength, and the share of clients at the "good" level or better |
| Average SNR | Signal-to-noise ratio; higher is better |
| Average retries | The share of frames that had to be sent again. High retries mean interference or weak signal |
| Weak signal | Clients below the good signal level |
| Congested radios | Radios whose channel is busier than the warning level |
| Sticky clients | Clients that stayed on a weak access point for 3 or more polls while a better one served their SSID |
| Access points up | APs up out of the total |
| AP reboots | Seen when an AP's uptime goes back to zero |
| Connection failures | Authentication, association and DHCP failures in the last hour, and roams (when the controller shares its event log) |

The page explains the thresholds it uses for "good" at the top.

Below the cards:

- **Channels**: the busiest radio on each channel; bar height is utilisation and the number underneath is the client
  count. Click a channel to filter the page to it.
- **Radios**: one row per access point radio with band, channel, clients, utilisation, interference, noise floor,
  transmit power, retries and drops.
- **SSIDs**: clients, bandwidth, signal, retries and failures per SSID.
- **Wi-Fi clients**: every client with SSID, AP, band, channel, signal, SNR, rates, retries, roams and UniFi's
  experience score.

Use the filters at the top (access point, channel, SSID, band) to narrow everything. Graphs follow the most specific
filter. **Problems only** shows just what needs attention.

## Wi-Fi & clients (UniFi)

This page lists every UniFi client and switch port.

- The client list opens on **Directly attached**: Wi-Fi clients on a UniFi AP, wired clients that are the only MAC on
  a switch port, and desk phones with the PC plugged into them. Press **All MACs** to see everything, each tagged with
  why it isn't direct (behind an uplink, behind a UniFi device, behind a desk phone, shared port, behind a neighbour,
  learned by the gateway).
- **Switch ports** shows what is plugged into every port: a client's name and IP, an uplink, another UniFi device, an
  LLDP neighbour, or the MACs sharing the port. Filter to direct clients, ports in use, or all ports.
- **SSIDs** shows clients and bandwidth per SSID with graphs.
- Each client has its own bandwidth and signal graphs.
