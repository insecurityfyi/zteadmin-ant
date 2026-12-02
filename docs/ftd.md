# Cisco Secure Firewall Threat Defense (FTD)

VisCon1 reads Cisco FTD firewalls (formerly Firepower Threat Defense) over their REST APIs. It only reads: it never
deploys, changes policy or clears anything. The integration is called by a poller, so it stays inside your network.

An FTD is managed in one of three ways. Pick the matching **Managed by** option:

| Managed by | Use it when | One integration covers |
| --- | --- | --- |
| **FDM** (Secure Firewall Device Manager) | You manage the firewall on its own web page | That one firewall |
| **FMC** (Firewall Management Center, on-prem) | A management center pushes policy to your FTDs | Every FTD the FMC manages, or the ones you name |
| **cdFMC** (cloud-delivered FMC in Security Cloud Control, formerly CDO) | Your FMC is the cloud one | Every FTD it manages, or the ones you name |

An FTD managed by an FMC has its FDM API turned off, so connect the FMC instead.

## What you get

| | FDM | FMC / cdFMC |
| --- | --- | --- |
| Model, serial, software, VDB and intrusion rule versions, uptime | Yes | Yes, plus FMC health per firewall and access policy |
| Interfaces: hardware name, logical name, address, VLAN, zone, description | Yes | Yes (settings, plus the live addresses from `show ip`, so DHCP-learned WAN addresses are right) |
| Interface MACs, state and traffic counters, with graphs | Yes (`show interface`) | No: FMC can't run `show interface` remotely. Add SNMP |
| CPU, memory and connection count, with graphs | Yes | No: add SNMP |
| Site-to-site VPN tunnels, up or down, with bytes | Yes (`show vpn-sessiondb l2l`, plus configured peers with no session shown as down) | Yes (FMC 7.1 and newer: live tunnel status for every VPN topology) |
| Remote access (Secure Client / AnyConnect) users | Yes | Yes |
| HA (failover) state | Yes (`show failover`) | Yes: HA pairs and which unit is active, plus `show failover` per firewall |
| Default routes and their interface | Yes | Yes |
| ARP table | Yes | Yes |
| Smart licences | Yes, where offered | – |

### How it feeds the rest of VisCon1

- **Devices and alerts.** Each FTD is a Firewall device. Each site-to-site tunnel is a *tunnel* object on the
  integration's page (not in Devices or on the maps); a tunnel going down still raises the normal down alert and shows in
  the alert list. A firewall goes amber (warn) when
  its HA peer isn't healthy (for example *Active / Failed*), when the interface of a default route is down, or when FMC
  reports its health as yellow or red.
- **One device with SNMP.** If you also poll the FTD over SNMP, VisCon1 shows both on one device (matched on serial
  number, any interface address, or name).
- **MAC fingerprinting.** The firewall's interface MACs identify it in switch forwarding tables and LLDP. Its ARP table
  feeds the *where was this MAC seen* lookups and the vendor fingerprinting of hosts behind it, like an ARP cache read
  over SNMP.
- **Network map.** Interface addresses and VLANs appear on the Layer 3 (subnets) and Layer 2 (VLANs) maps. Default
  routes appear as WAN links to the ISP cloud, with traffic when the FDM counters or SNMP give it.
- **Path overlays.** VTI tunnel interfaces (`Tunnel1` and so on) are recorded as IPsec, including their usual
  169.254.x.x inside addresses. When a path probe's traceroute answers from a VTI subnet, the probe shows a
  *confirmed IPsec* overlay naming the firewall and tunnel.

## FDM setup

1. On the firewall, in FDM: **Device > System Settings > Management Access**. Make sure HTTPS is allowed from the
   poller's address on the interface the poller reaches (the management interface or a data interface).
2. Create a user with the **Read-Only** role for VisCon1, for example `viscon1`: a local user (on versions that offer
   local users, in FDM or in the API Explorer under *User* with the `READ_ONLY` role), or a RADIUS user mapped to the
   Read-Only role under **Device > System Settings > Management Access > AAA**. Don't reuse your own account: FDM
   allows a limited number of API sessions per user.
3. In VisCon1: **Integrations > Connect an integration > Cisco Secure Firewall (FTD)**.
   - **Managed by:** FDM.
   - **Address:** the firewall's management IP, with `:port` if HTTPS management isn't on 443.
   - **Username / Password:** the read-only user.
   - **Poller:** a poller that can reach the firewall.
   - Untick **Verify TLS** if the firewall still uses its self-signed certificate.
4. **Test**, then **Save**.

Each sync signs in (`POST /api/fdm/latest/fdm/token`), reads, and revokes its token straight away.

If the show-command panels (interfaces, CPU, VPN) say they're unavailable but the rest works, the user's role can't
use the FDM CLI console endpoint on that version. Try a user with the Read-Write role; VisCon1 still only reads.

## FMC setup

1. In FMC: **System (gear) > Configuration > REST API Preferences**. Make sure **Enable REST API** is ticked.
2. **System > Users > Users > Create User**. Name it, for example, `viscon1`, give it a long random password, and the
   **Security Analyst (Read Only)** role or a custom role with read access to Devices, VPN and Health. Don't reuse a
   person's account: if the same user signs in to the web UI and the API, FMC signs one of them out.
3. For a multi-domain FMC, give the user access to the domain you want to read.
4. In VisCon1: **Integrations > Connect an integration > Cisco Secure Firewall (FTD)**.
   - **Managed by:** FMC.
   - **Address:** the FMC's address.
   - **Username / Password:** the user above.
   - **FMC domain:** blank for Global, or the domain name (for example `Global/Branches` or `Branches`).
   - **Only these FTDs:** blank for all, or a comma-separated list of device names.
   - **Poller:** a poller that can reach the FMC (it doesn't need to reach the firewalls).
5. **Test**, then **Save**.

FMC allows 120 API requests a minute per user. A sync makes about 12 requests per firewall, so a large FMC takes a
little longer: when FMC answers *429 Too Many Requests*, VisCon1 waits and carries on. If you only care about some
firewalls, list them under **Only these FTDs**. FMC also runs one show command per device at a time, on FTD 6.6 and
newer.

## cdFMC setup

1. In Security Cloud Control: **Administration > User Management**, add an **API-only user** with a read-only role,
   and **Generate API Token**. Copy the token.
2. In VisCon1, choose **Managed by:** cdFMC.
   - **Address:** your region's API base URL, for example `https://api.us.security.cisco.com/firewall/v1/cdfmc`
     (`eu`, `apj`, `au`, `in` for other regions). Older tenants can use `https://<tenant>.app.us.cdo.cisco.com`.
   - **API token:** the token. Leave the user name and password blank.
3. **Test**, then **Save**. The poller needs outbound HTTPS to that host.

## Add SNMP for CPU, memory and traffic (FMC and cdFMC)

In FMC: **Devices > Platform Settings**, edit the policy for your FTDs, **SNMP**: enable it, add a v3 user (or a v2c
community) and a host entry for the poller's address on the interface it reaches. Deploy. Then in VisCon1 add each FTD
under **Devices > Add device** with the same IP, or use **Discovery**. On the next sync the integration attaches to
that device.

## Troubleshooting

| You see | Do this |
| --- | --- |
| "No FDM API at this address (HTTP 404)" | The FTD is managed by an FMC (FDM is off), or the address is wrong. Pick FMC or cdFMC |
| "The firewall refused the sign-in" | Check the user and password, and that HTTPS management is allowed from the poller |
| "The FMC refused the sign-in (HTTP 401)" | Wrong password, the user is locked, or REST API is turned off under REST API Preferences |
| "No domain named ..." | The message lists the domains this user can see. Use one of those names |
| "Not offered by this FMC version: Tunnel status" | Live tunnel status needs FMC 7.1 or newer. Topologies still show |
| Interfaces, CPU or memory missing with FMC | Expected: FMC can't run those show commands. Add SNMP |
| Firewall amber with "HA Active / peer Failed" | The standby unit is down or not in sync. Check **Devices > Device Management** in FMC, or `show failover` |

## What it calls

FDM (`/api/fdm/latest`): `POST /fdm/token` (sign in and revoke), `GET /operational/systeminfo/default`,
`GET /devicesettings/default/devicehostnames`, `GET /devices/default/interfaces`,
`GET /devices/default/s2sconnectionprofiles`, `GET /license/smartlicenses`, and `POST /action/command` for
`show version`, `show cpu usage`, `show memory`, `show conn count`, `show interface`, `show failover`, `show arp`,
`show route`, `show vpn-sessiondb l2l` and `show vpn-sessiondb anyconnect`.

FMC and cdFMC: `POST /api/fmc_platform/v1/auth/generatetoken` and `revokeaccess` (FMC), `GET /api/fmc_platform/v1/info/domain`
(cdFMC), `GET /api/fmc_platform/v1/info/serverversion`, and under `/api/fmc_config/v1/domain/{domain}`:
`devices/devicerecords`, each device's `physicalinterfaces`, `subinterfaces`, `etherchannelinterfaces`,
`vlaninterfaces`, `virtualtunnelinterfaces` and `operational/commands` (`show ip`, `show version`, `show failover`,
`show arp`, `show route`, `show vpn-sessiondb anyconnect`), `devicehapairs/ftddevicehapairs`, `policy/ftds2svpns` and
`health/tunnelstatuses`.
