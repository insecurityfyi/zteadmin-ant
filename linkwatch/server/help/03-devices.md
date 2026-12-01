---
title: Devices and discovery
summary: Add devices one at a time, in bulk or by scanning; read the device page; pause, edit and delete devices.
keywords: device, add device, mac, oui, vendor, fingerprint, randomised mac, private mac, arp, fdb, hosts, snmp, snmpv2c, snmpv3, ping, csv, import, bulk, discovery, scan, credentials, site, type, add snmp, merge, disable, delete, inventory, neighbours, lldp, cdp
---
# Devices and discovery

A **device** is anything VisCon1 monitors. Devices come from three places:

- **SNMP and ping**, polled by one of your pollers. These give interface traffic, CPU, memory, sensors, inventory and
  LLDP/CDP neighbours.
- **Integrations**, which report the devices their platform knows about (UniFi access points, Meraki switches,
  Proxmox nodes and so on).
- **Both.** A box polled over SNMP and also seen by an integration shows as **one** device with both sets of data,
  matched on serial number, any of its addresses or its name.

## The device list

**Devices > All devices** lists everything. Use the filters at the top, or the menu's **By type** and **Down** links.
The search box at the top of every page searches host names, IP addresses, platforms and serial numbers.

### Bulk actions (admins)

Tick devices, then choose from **With ticked devices…**:

- **Disable** stops polling and alerting but keeps the history.
- **Enable** turns them back on.
- **Add SNMP** polls integration devices over SNMP as well (see below).
- **Delete with their history** removes them for good.

For example, to remove every ping-only device, filter the list by source, tick all and choose Delete.

## Add a device (admins)

**Devices > Add device**:

| Field | What to enter |
| --- | --- |
| Hostname | The name to show. |
| IP address or DNS name | How the poller reaches it. |
| Type | Switch, Router, Firewall, Server, Access point and so on. The type drives the map icon and alert scoping. |
| Site | Pick an existing site or type a new one. |
| Poller | The poller that can reach the device, or a [poller group](pollers.md#poller-groups-and-failover) to share it across several pollers with failover. |
| SNMP credentials | A saved set of SNMPv2c or SNMPv3 credentials, or **None (ping only)**. |
| Ping it every cycle | On by default. Gives latency and loss. |
| Remote access | Which of SSH and Remote desktop the device page offers. **Automatic** follows the operating system. |

SNMP credentials are saved once under **Settings > SNMP credentials** and reused for every device.

### Import from CSV

**Devices > Import from CSV** takes a file with the columns `hostname,ip,site,type,snmp_profile`. Choose the poller (or
poller group) for these devices and the default SNMP credentials to use for rows without a `snmp_profile`.

### Add SNMP to an integration device

A device that only comes from an integration (for example a Meraki switch or a Proxmox node) has an **Add SNMP**
button on its page. Pick the poller and SNMP credentials and VisCon1 also polls it over SNMP, for interface traffic,
sensors and LLDP. The API data stays on the same device. To do several at once, tick them in the device list and
choose **Add SNMP**. If the box already exists as a separate SNMP device, you can merge the two: the graphs, events
and alerts move onto the SNMP device.

## Discovery

**Devices > Discovery** finds devices for you.

1. Fill in **Addresses to scan** (ranges or subnets) and **Poller that can reach them**, then press **Scan now**.
2. Each address that answers ping is probed over SNMP with your saved credentials, from the top of
   **SNMP credential order**. Put the set most of your devices use first: scans get faster and fewer failed SNMPv3
   attempts reach your devices.
3. Tick what you want in the results and press **Add selected**.

**Saved scans** run on a schedule. Set one to *Add everything new that answers* to add new devices automatically.
**Hosts that only answer ping** can be skipped, so printers and phones that don't speak SNMP stay out.

### MAC addresses and vendors

The results show each host's **MAC address and vendor** when VisCon1 can find the MAC: from the poller's own ARP
cache (hosts on the poller's subnets, when the poller runs with host networking, the default), else from the ARP
tables of routers and switches it polls, pfSense and VyOS DHCP leases, or UniFi's client list. The vendor comes from
the IEEE OUI registry built into VisCon1; nothing is looked up online.

A host that answers ping but not SNMP is typed from its vendor where that is clear: Brother, Lexmark or Xerox are
printers, Hikvision, Axis or Dahua cameras, APC or Eaton UPS cards, Synology or QNAP NAS boxes, VMware or Proxmox
virtual machines. You can still change the type before adding. A grey tag next to the vendor is that guess.

A MAC marked **randomised** (amber) is a private, locally administered address. Phones, tablets and laptops pick
one per Wi-Fi network and may change it, so the same device can show up again under another MAC. These addresses
have no vendor. They are highlighted wherever MACs are listed: discovery results, the Hosts tab, UniFi and wireless
client lists, and the map (a dashed amber ring).

## The device page

Click a device to open its page. The top shows its status, address, poller and, for admins, **Edit**, **SSH** and
**Remote desktop** buttons. The tabs are:

| Tab | What it shows |
| --- | --- |
| Overview | System information, CPU, memory, latency and loss, open alerts and recent events |
| Graphs | Every graph for the device, for 6 hours up to 1 year |
| Ports | Every interface with state, speed, traffic, utilisation and errors, as a list or as graphs |
| Health | Sensors (temperature, fans, power, voltage, state), storage, load and TCP/IP, disk I/O and custom OID values |
| Inventory | Chassis, modules and serial numbers from ENTITY-MIB |
| Neighbours | LLDP and CDP neighbours on each port, and the devices that see this one |
| Hosts | Every MAC the device has learned: the port it is on (from the forwarding table, BRIDGE-MIB or Q-BRIDGE-MIB), its address (from the ARP cache), vendor and a guess at its kind, with randomised MACs highlighted. Ports with more than two MACs are probably uplinks. Cisco IOS keeps one forwarding table per VLAN, which isn't read |
| Events | This device's event log, filterable by kind |
| Alerts | This device's open and past alerts |

Graph history is kept at full detail for 7 days, then as hourly averages for a year. Counters (traffic, errors) need
two polls to work out a rate, so a new device shows no traffic for the first few minutes.

## Edit, pause or delete a device

**Edit** on the device page changes its name, address, type, site, poller, credentials and remote access setting.
**Pause monitoring and alerts for this device** stops polling while keeping the history, for example during
maintenance. Devices that come only from an integration can have only their site and monitoring changed.
