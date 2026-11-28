---
title: Custom OIDs and MIBs
summary: Poll any extra SNMP value without code changes, pick it from a searchable MIB, test it, graph it and alert on it.
keywords: oid, custom oid, mib, snmp, walk, table, gauge, counter, state, text, vendor, sysobjectid, upload mib, test
---
# Custom OIDs and MIBs

Every SNMP device is already asked for system information, CPU, memory, every interface, load, TCP/IP counters,
disk I/O, storage, hardware sensors, inventory and LLDP/CDP neighbours. When you need something else, add a
**custom OID**. Pollers get the change within seconds, with no code change and no poller update.

## Add a custom OID (admins)

Open **Health > Custom OIDs and MIBs > Add custom OID**.

1. **OID or MIB name.** Type a numeric OID (`1.3.6.1.4.1.12356.101.4.1.8.0`), a name (`ifHCInUcastPkts` or
   `IF-MIB::ifHCInUcastPkts`), or search the MIBs and click a result. Picking from a MIB fills in the read mode,
   value type, unit and state names from the MIB itself. A scalar gets `.0` added for you.
2. **Read.** *One value* reads a single OID. *Table column* walks a column and makes one reading per row; **Name
   each row from** picks another column (such as `ifName` or `dskPath`) to label the rows.
3. **Value type.**
   - *Gauge*: the value as read, times the multiplier.
   - *Counter*: the change per second between polls, times the multiplier (use 8 to turn bytes into bits).
   - *State*: numbers that mean something, such as `1=up, 2=down`. With **Healthy values** set, any other value
     marks the reading critical and opens the **Sensor problem** alert.
   - *Text*: shown as text, with no graph.
4. **Which devices.** Limit it by device type, vendor (a sysObjectID prefix such as `1.3.6.1.4.1.9` for Cisco) and
   device name or IP patterns. Empty fields mean every SNMP device.
5. **Test** reads the OID from a device you choose, right now, through its poller, and shows the raw values before
   you save.

## Where the values show

Each value becomes a health sensor of type *custom OID*. It is graphed on the device's **Health** tab, listed under
**Health > Custom OID values**, available in the dashboard's *Health sensors* widget, and usable in alert rules
(**Health sensor**, sensor type *custom OID*, sensor name matching the custom OID's name).

Changing a custom OID's OID or read mode clears its old readings. Deleting one deletes its history.

## MIB files

The standard MIBs are built in. Upload vendor MIBs on the **Custom OIDs and MIBs** page to make their objects
searchable by name. Pollers never load MIB files themselves; they only ever use numeric OIDs sent from the server.

> **Tip:** Pollers need a recent image to read custom OIDs. Older pollers keep polling everything else and are listed
> in a warning on the Custom OIDs page. Update them from the [Pollers](pollers.md) page.
