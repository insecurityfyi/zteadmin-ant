---
title: Network map
summary: The live topology from LLDP, CDP and integrations, ISP clouds, Wi-Fi clients, and the Layer 3 and Layer 2 views.
keywords: mac, vendor, randomised mac, starlink, dish, map, topology, lldp, cdp, neighbours, links, isp, wan, cloud, internet, layer 3, subnets, layer 2, vlan, clients, access points, drag, manual link, noc
---
# Network map

**Map** (also **Overview > Network map**) draws your network from what VisCon1 can see:

- LLDP and CDP neighbours polled over SNMP,
- uplinks reported by integrations (UniFi, Meraki),
- boxes seen on UniFi switch ports, and
- links you draw by hand.

A box seen by more than one source (SNMP and an API, or under two names) is drawn once, with every source listed in
its tooltip.

## Reading the map

- **Devices** are glowing rings coloured by status, with a symbol for the role: router, switch, firewall, access
  point, server, hypervisor, storage.
- **Links** are labelled with their speed (10G, 2.5G, 1G…) and, where counters exist, live traffic each way
  (↑ towards the node above, ↓ towards the one below).
- **Link colour** shows the busier direction's utilisation: green under 50%, amber 50 to 80%, red over 80%, grey when
  there is no traffic data. Dashed grey is a wireless mesh link; dashed red is down.
- **Access points** are always drawn on the switch port they plug into, with their status and client count.
- **ISP circles.** Each gateway WAN runs to a circle for its ISP, with the WAN's speed and live throughput. WANs on
  the same ISP share a circle.

Drag nodes to arrange them; positions are remembered. Scroll or pinch to zoom. Pick a **Site** to draw one site.

## Show clients

Tick **Show clients** to add Wi-Fi and wired clients from UniFi, and wired hosts that SNMP switches learned on
access ports (a port with one or two MACs, none of them a monitored device). Client links are coloured by signal:
green at -67 dBm or better, amber down to -75 dBm, red weaker. Hover a client for its vendor, a guess at its kind and
its MAC. Clients with a randomised (private) MAC have a dashed amber ring: the same device may come back under another
address.

## Naming the ISPs

The ISP for each WAN is found automatically, in this order:

1. an IP range you labelled under **Settings > Internet providers** (shared with speed test provider labels),
2. the ISP the gateway reports,
3. an online lookup of the WAN's public address.

To override it, type a name in **ISP on the map** for that WAN in the table under the map. WANs with the same name
share a circle. To add a WAN that isn't listed, open its port and turn on **Internet uplink**.

## Starlink on the map

With the [Starlink integration](integrations.md#starlink) added, the Starlink ISP box shows the dish's live latency
and ping drops under its name, turns red during an outage and amber when the dish raises an alert. Hover for the
obstruction figure and any dish alerts; click it to open the dish's page. The box is matched by the
**ISP name on the map and speed tests** set on the integration (`Starlink Satellite` by default), so name the
Starlink WAN the same way here.

## Links drawn by hand

For boxes that send no LLDP and that no integration can place, such as a firewall or hypervisor on a non-UniFi
switch, add a link under the map: **From device**, **From port**, **To device**, **To port**.

## Layer 3: subnets

Below the main map, **Layer 3: subnets** draws each subnet as a bubble, with its VLAN when the interface is a VLAN
interface. Routers, firewalls and layer 3 switches connect to every subnet they have an address in, and the link
shows that address (the gateway). Monitored boxes hang off the subnet their address is in. Tick **Every host** to
draw hosts that are only counted otherwise. Addresses come from SNMP and from pfSense, VyOS, PAN-OS, FortiGate and
SonicWall integrations.

## Layer 2: VLANs

**Layer 2: VLANs** draws each VLAN as a bubble with its name, number, subnet and SSIDs when known. Switches connect
to the VLANs they carry, and the link names the access ports (or says *tagged* for trunks). Routers and firewalls
connect to the VLANs they route, access points to the VLANs their clients are on, and hosts to the VLAN of their
address. Tick **Show clients** to add clients. VLANs come from SNMP (Q-BRIDGE-MIB or Cisco VTP), firewall VLAN
interfaces and UniFi.

Both layer views have **Fit** (zoom to show everything) and **Re-arrange** (lay the bubbles out again).

## Nothing on the map?

Turn on LLDP (or CDP) on your switches, routers and firewalls. VisCon1 reads neighbours over SNMP on every poll.
UniFi uplinks appear after the next sync.
