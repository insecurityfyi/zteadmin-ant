# Scheduled speed tests

Pollers can run internet speed tests on a schedule and send the results to VisCon1. Each result records download,
upload, latency, jitter and packet loss, and is filed under the ISP it went out through. The **Speed tests** page
(`/speedtests`) and the **Speed tests by ISP** dashboard widget show the latest result and the history for each ISP.

## How a test runs

- The poller image includes [librespeed-cli](https://github.com/librespeed/speedtest-cli) (LGPL-3.0), built from its
  tagged source when the image is built. Ookla's `speedtest` CLI is not used because its licence doesn't allow it to be
  redistributed in an image.
- Download and upload come from librespeed-cli. By default it uses the nearest public LibreSpeed server. You can pin
  server IDs (from `librespeed-cli --list`) or give the URL of a servers JSON file for a LibreSpeed server you host.
  Pinning one server keeps results comparable over time. Results are never shared with librespeed.org.
- Latency, jitter and packet loss come from 20 ICMP pings to the same server, sent right after the test. If ICMP isn't
  allowed in the container, latency and jitter come from librespeed's HTTP round trip and loss is left blank.
- Lanes run one after another, never at the same time, so they don't compete for the uplink.

## Settings (per poller)

Open **Speed tests**, then **Settings** under a poller.

| Setting | Default | Notes |
|---|---|---|
| Run on a schedule | off | "Run now" works whether or not this is on. |
| How often | every 6 hours | 1 to 24 hours. |
| Random offset | ± 20 minutes | Moves each run a little so tests don't always land on the same minute. |
| Order | all lanes back to back | Or **take turns**: one lane per run, so with 3 lanes every 6 hours an ISP is tested every 2 hours and each ISP still once every 6 hours. Lanes never overlap either way. |
| Lanes | the default route | Up to 4. Pick them from the poller's **Interfaces** table, or type them in Settings. Each binds to an interface (`ens192.20`), a source address, or `default`. Only the listed lanes are tested. See "Testing each ISP" below. |
| Paused | off | Per lane: keeps its settings and history but stops testing it, including Run now. |
| Length | 10 seconds per direction | 5 seconds is a light test for metered links. |
| Monthly cap (GB) | none | Per lane. See "Data caps" below. |
| Download only | off | Skips the upload half, which roughly halves the data used on asymmetric links. |

**Source of truth:** above the poller list, pick the poller whose results the dashboard widget and the Speed tests
page show by default. Other pollers keep testing, and you can still view their results with the poller filter (or the
widget's Poller setting).

The poller saves when it last ran, so restarting or updating it doesn't trigger an extra test. A poller that has never
run a test starts its first one 2 to 15 minutes after the schedule is turned on.

## Which ISP a result belongs to

Each test records the public address the test server saw. If the server doesn't report one, the poller asks
`https://www.cloudflare.com/cdn-cgi/trace` over the same lane. VisCon1 then looks up the network (AS) that announces
the address (RIPEstat, cached for 30 days, the same lookup path probes use) and names the provider from it:
`SPACEX-STARLINK` reads Starlink, `CHARTER` reads Spectrum, `ZSCALER` reads Zscaler.

The first of these that gives an answer is used:

1. The ISP name typed for the lane in the poller's settings.
2. Your label for an address or range, such as `203.0.113.0/24 = Brightspeed Fiber`.
3. Your label for a network, such as `AS22616 = Zscaler` (every Zscaler egress address) or
   `AS14593 = Starlink Satellite`.
4. The map: a gateway WAN whose address is that public address.
5. The network (AS) that announces the address.
6. The address lookup the map uses (RDAP).
7. The network owner the speed test server reported, if it reports one.

Set labels under **Provider labels** on the Speed tests page. The *Detected addresses* table lists every public
address seen in the last 90 days with its network, and lets you label the address or its whole network in one step.
Address ranges are shared with **Settings > Internet providers**, so the map uses them too. Saving labels relabels
every stored result, and results that are still unknown are retried each time the page opens.

If traffic leaves through a cloud security service such as Zscaler, the address belongs to that service, so the
result is labelled Zscaler rather than the ISP underneath. Label the lane in the poller settings if you want the ISP's
name instead.

## Testing each ISP

A speed test only measures the WAN that the poller's traffic leaves by. With three WANs on the gateway (for example
Brightspeed Fiber, Spectrum Business and Starlink Satellite on zlabcgwm), a single lane on the default route measures
whichever WAN the gateway picks for it, usually the primary or the one load balancing chose. There are four ways to
measure each ISP.

### 1. One poller, one VLAN per ISP (source of truth)

A single poller with a VLAN interface per ISP gives the cleanest results: each VLAN's traffic leaves by one WAN, and
the poller binds each lane to its VLAN, so a test can't take another path.

1. **Gateway.** Create a VLAN per ISP (for example VLAN 10, 20 and 30) and send each one out its WAN with a policy
   route: on UniFi, *Settings > Routing > Policy-Based Routes*, source = that network, interface = that WAN. Leave
   these networks out of any Zscaler tunnel or forwarding rule, so the tests measure the ISP itself. Turn on the kill
   switch if you'd rather see a failed test than a result from a different WAN when one is down.
2. **Switch.** Tag VLANs 10, 20 and 30 on the poller host's port.
3. **Poller host.** Add a VLAN interface per ISP on the trunk NIC. Each needs an address and a gateway on its VLAN.
   Give them a higher route metric than the main LAN connection, so the host's normal traffic (and the poller's
   connection to VisCon1) keeps using the main LAN:

   ```sh
   nmcli con add type vlan con-name isp-brightspeed ifname ens192.10 dev ens192 id 10 \
         ipv4.method auto ipv4.route-metric 210 ipv6.method disabled
   nmcli con add type vlan con-name isp-spectrum ifname ens192.20 dev ens192 id 20 \
         ipv4.method auto ipv4.route-metric 220 ipv6.method disabled
   nmcli con add type vlan con-name isp-starlink ifname ens192.30 dev ens192 id 30 \
         ipv4.method auto ipv4.route-metric 230 ipv6.method disabled
   ```

   Use `ipv4.method manual ipv4.addresses 10.0.20.5/24 ipv4.gateway 10.0.20.1` for static addresses. Keep the gateway:
   a lane bound to an interface uses that interface's default route, and without one the test can't leave.
   Check each path from the host:

   ```sh
   curl --interface ens192.20 -s https://www.cloudflare.com/cdn-cgi/trace | grep ip=
   ```

   Each should print an address of the right ISP.
4. **Poller.** The poller container uses host networking, so it sees the VLAN interfaces directly. Binding to an
   interface needs no extra capabilities on Linux 5.7 or later (CentOS Stream 9 runs 5.14). Update the poller so it
   has interface binding.
5. **VisCon1.** Open **Speed tests**. Under the poller, the **Interfaces** table lists the interfaces the poller
   reported when it connected. Press **Detect ISPs** to see the public address each one reaches the internet from and
   the provider that owns it (no speed test runs, just a few hundred bytes per interface). Tick the interfaces to test,
   check or change the ISP names, tick **Run on a schedule** and **Source of truth for speed tests**, and press
   **Use as lanes**. Two or more lanes take turns automatically.

   Or set the lanes by hand: set this poller as the **Source of truth**, then in its **Settings**:
   - Lane 1: `ens192.10`, ISP `Brightspeed Fiber`
   - Lane 2: `ens192.20`, ISP `Spectrum Business`
   - Lane 3: `ens192.30`, ISP `Starlink Satellite`, a monthly cap, 5-second tests, download only if you like
   - Order: **take turns**, so the ISPs are tested one after another through the interval
   - Turn on **Run on a schedule** and save, then press **Run this lane** on each to check it.

Don't add a `default` lane on this poller if its normal route goes through Zscaler.

### 2. One lane per WAN, routed by source address

Give the poller host one extra address per WAN, and have the gateway route each address out its own WAN.

1. On the poller host, add secondary addresses on its LAN interface (the poller uses host networking, so it can bind
   to them directly). For example, with NetworkManager on CentOS:

   ```sh
   nmcli con mod "System eth0" +ipv4.addresses 192.168.10.21/24 +ipv4.addresses 192.168.10.22/24 +ipv4.addresses 192.168.10.23/24
   nmcli con up "System eth0"
   ```

2. On the gateway, add a policy route for each address:
   - **UniFi** (Cloud Gateway / UDM): *Settings > Routing > Policy-Based Routes* (called *Traffic Routes* on older
     versions). Source: the device or IP `192.168.10.21`, destination: Internet, interface: the WAN for that ISP.
     Turn off the kill switch if you want the test to fall back to another WAN when that one is down. Leave it on if
     you'd rather see the failure.
   - **pfSense / OPNsense**: a LAN firewall rule that passes traffic with source `192.168.10.21` and sets *Gateway*
     (under Advanced) to that WAN's gateway. Put it above the default LAN rule.
   - **VyOS**: `set policy route PBR rule 10 source address 192.168.10.21` and
     `set policy route PBR rule 10 set table 11`, a static default route in table 11 via that WAN, then apply the
     policy to the LAN interface.
3. On the Speed tests page, add a lane for each address and type its ISP name.

Source-address binding needs no extra container privileges.

### 3. A poller per WAN

If the gateway can't route by source, run a small poller (a Raspberry Pi is enough) on a network segment or VLAN
whose traffic always leaves by one WAN, and turn speed tests on for it.

### 4. Use the default route and let the label follow

If you only care about whichever WAN is active, keep one lane with no ISP name. Each result is labelled by the public
address it came from, so after a failover the results move to the backup ISP on the chart.

## Data caps (Starlink and other metered links)

A test downloads and uploads as fast as the link allows for the test length. As a rough guide, a 10-second test uses
about 0.4 GB on a 300 Mbps link and about 2 GB on a gigabit link. Every 6 hours, that's roughly 50 GB or 240 GB a month.

For a capped or metered lane:

- Set **Monthly cap (GB)**. VisCon1 adds up the data each lane used this calendar month (UTC). When a lane reaches its
  cap, its scheduled tests stop until the 1st of next month, an event is logged, and Run now is refused for that lane.
  The poller also skips a test that would go over the remaining budget, based on the size of its last test.
- Use the **5 second** length and **Download only**.
- Schedule tests less often, such as every 12 or 24 hours.

The Pollers table on the Speed tests page shows each lane's data this month, the average per test, and an estimate
for a month at the current schedule.

## Run now

**Run now** on the page header runs every lane on every poller (or the poller chosen in the filter). Each poller and
lane also has its own button, and the dashboard widget has one too. Results arrive in about a minute. Only admins see
these buttons.

## Data kept

Results are kept for 400 days.
