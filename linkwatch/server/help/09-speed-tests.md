---
title: Speed tests
summary: Scheduled internet speed tests per ISP, VLAN lanes, taking turns, pausing lanes, the source of truth, provider labels and data caps.
keywords: detect isps, use as lanes, interfaces, dropdown, speed test, speedtest, bandwidth, download, upload, latency, jitter, packet loss, isp, wan, librespeed, lane, lanes, vlan, interface, ens192, source address, take turns, rotate, pause, paused, source of truth, provider labels, asn, starlink, spectrum, brightspeed, zscaler, data cap, metered, monthly cap, run now, policy route, policy-based routing
---
# Speed tests

Your pollers can run internet speed tests on a schedule. Each result records **download**, **upload**, **latency**,
**jitter** and **packet loss**, and is filed under the **ISP** it went out through. Open **Speed tests** in the menu,
or add the **Speed tests by ISP** widget to your dashboard.

## The Speed tests page

From top to bottom:

1. **A card per ISP** with the latest download and upload in Mbps, latency, jitter and loss, the 7-day average,
   how many tests there were, which poller and lane ran it, and how the ISP was identified. Loss of 2% or more is
   shown in red.
2. **Download, Upload, Latency and Loss graphs**, one line per ISP. Use **24h**, **7d**, **30d** or **90d** at
   the top to change the range.
3. **Provider labels**: the public addresses tests came from, and your own names for addresses and networks.
4. **Pollers**: one panel per poller with its lanes, the last result of each, the data used this month and, for
   admins, the **Settings**.
5. **Latest 30 tests**: every recent result with its public address, network (AS), data used and test server.
   Tests started by hand are tagged *manual*. Failed and skipped tests show why.

The **poller menu** at the top chooses whose results to show: the source of truth (marked in the list), one poller,
or **All pollers**.

## How a test runs

- The poller runs **librespeed-cli** against the nearest public LibreSpeed server, or the servers you choose.
  Results are never shared with librespeed.org.
- Latency, jitter and loss come from 20 pings to the same server right after the test. If pings aren't allowed,
  latency and jitter come from the HTTP round trip and loss is left blank (hover the latency in the history table to
  see which was used).
- **Lanes never run at the same time**, so they don't compete for the uplink.
- A poller that has never run a test starts its first one 2 to 15 minutes after the schedule is turned on.
  Restarting or updating a poller doesn't trigger an extra test.
- Results are kept for 400 days.

## Quick setup: pick lanes from the poller's interfaces (admins)

The fastest way to test each ISP is to let VisCon1 find them:

1. Open **Speed tests**. Under the poller, the **Interfaces** table lists the network interfaces the poller reported
   when it connected (name, address and link state), for example `ens192.10`, `ens192.20` and `ens192.30`.
2. Press **Detect ISPs**. The poller checks the public address each interface reaches the internet from, and
   VisCon1 names the provider that owns it. No speed test runs; it uses a few hundred bytes per interface.
3. Tick the interfaces to test, and check or change the ISP names.
4. Tick **Run on a schedule** and, if this poller should be the one the page and widget show, **Source of truth for
   speed tests**.
5. Press **Use as lanes**. Each ticked interface becomes a lane with its ISP name. Two or more lanes take turns
   automatically.

The lane fields in **Settings** also suggest the interface names the poller reported. If you don't see the
**Interfaces** table, update the poller from the [Pollers](pollers.md) page so it can report its interfaces.

## Turn on scheduled tests (admins)

1. Open **Speed tests** and find the poller under **Pollers**.
2. Press **Settings** under it.
3. Tick **Run speed tests on a schedule**.
4. Choose **How often** and a **Random offset**.
5. Add one or more **lanes** (leave the first one as `default` to test the poller's normal route).
6. Press **Save**, then **Run now** to check it straight away. Results arrive in about a minute.

### Settings reference

| Setting | Default | What it does |
| --- | --- | --- |
| Run speed tests on a schedule | Off | **Run now** works whether this is on or not. |
| How often | Every 6 hours | Every hour, 2, 3, 4, 6, 8 or 12 hours, or once a day. |
| Random offset | ± 20 minutes | None, ± 10, 20 or 30 minutes, or ± 1 hour. Moves each run a little so tests don't always land on the same minute. |
| Order | All lanes back to back | Or **take turns**: one lane per run. See below. |
| Test servers | Nearest public server | Server IDs from `librespeed-cli --list`. Pinning one server makes results comparable over time. |
| Your own server list | None | The URL of a LibreSpeed servers JSON file, for a server you host. |
| Lanes | The default route | Up to 4. See below. |

Each **lane** has:

| Lane setting | What it does |
| --- | --- |
| Interface or source address | `default` for the poller's normal route, a VLAN interface name such as `ens192.20`, or an IP address on the poller host such as `192.168.10.21`. Two lanes can't use the same one. |
| ISP name | The name to file results under. Leave it empty to detect the ISP automatically. |
| Length | 5 seconds (light), 10 seconds or 15 seconds per direction. |
| Monthly cap (GB) | Stops scheduled tests on this lane for the rest of the month once it has used this much. See [Data caps](speed-tests.md#data-caps-for-starlink-and-other-metered-links). |
| Download only | Skips the upload half, which roughly halves the data a test uses. |
| Paused | Keeps the lane's settings and history but stops testing it, including Run now. |

Only the lanes listed are tested. At least one lane must be un-paused; to stop everything, untick **Run speed tests on
a schedule** instead.

## Lanes: testing each ISP

A speed test only measures the WAN the poller's traffic leaves by. With three ISPs on the gateway, a single
`default` lane measures whichever WAN the gateway picks for it, usually the primary. **Lanes** let one poller test
each ISP separately: each lane is bound to an interface or source address whose traffic the gateway sends out one
particular WAN.

There are four ways to set this up. The first is the most reliable.

### Option 1: one poller, one VLAN per ISP (recommended)

Each ISP gets its own VLAN. The gateway sends each VLAN out its own WAN, and the poller binds each lane to its VLAN
interface, so a test can't take another path.

1. **Gateway.** Create a VLAN per ISP (for example VLAN 10, 20 and 30). Send each one out its WAN with a policy
   route. On UniFi this is **Settings > Routing > Policy-Based Routes**: source is that network, interface is that
   WAN. Leave these networks out of any Zscaler tunnel or forwarding rule, so the tests measure the ISP itself. Turn
   on the kill switch if you'd rather see a failed test than a result from a different WAN when one is down.
2. **Switch.** Tag VLANs 10, 20 and 30 on the poller host's switch port.
3. **Poller host.** Add a VLAN interface per ISP on the trunk network card. Each needs an address and a gateway on
   its VLAN, and a higher route metric than the main LAN connection, so normal traffic (including the poller's
   connection to VisCon1) keeps using the main LAN:

   ```sh
   nmcli con add type vlan con-name isp-brightspeed ifname ens192.10 dev ens192 id 10 \
         ipv4.method auto ipv4.route-metric 210 ipv6.method disabled
   nmcli con add type vlan con-name isp-spectrum ifname ens192.20 dev ens192 id 20 \
         ipv4.method auto ipv4.route-metric 220 ipv6.method disabled
   nmcli con add type vlan con-name isp-starlink ifname ens192.30 dev ens192 id 30 \
         ipv4.method auto ipv4.route-metric 230 ipv6.method disabled
   ```

   For static addresses use `ipv4.method manual ipv4.addresses 10.0.20.5/24 ipv4.gateway 10.0.20.1`. Keep the
   gateway: a lane bound to an interface uses that interface's default route, and without one the test can't leave.
   Check each path from the host; each should print an address belonging to the right ISP:

   ```sh
   curl --interface ens192.20 -s https://www.cloudflare.com/cdn-cgi/trace | grep ip=
   ```

4. **Poller.** The poller uses host networking, so it sees the VLAN interfaces directly. Update it from the Pollers
   page if it is older than the release that added interface lanes.
5. **VisCon1.** The quickest way is the poller's **Interfaces** table: press **Detect ISPs**, tick the three VLAN
   interfaces, check the ISP names, tick **Run on a schedule** and **Source of truth for speed tests**, and press
   **Use as lanes** (see [Quick setup](speed-tests.md#quick-setup-pick-lanes-from-the-poller-s-interfaces-admins)).
   Or set the lanes by hand: set this poller as the **Source of truth**, then in its **Settings**:
   - Lane 1: `ens192.10`, ISP `Brightspeed Fiber`
   - Lane 2: `ens192.20`, ISP `Spectrum Business`
   - Lane 3: `ens192.30`, ISP `Starlink Satellite`, a monthly cap, 5-second tests, and download only if you like
   - Order: **take turns**
   - Tick **Run speed tests on a schedule**, press **Save**, then press **Run this lane** on each lane to check it.

> **Tip:** Don't add a `default` lane on this poller if its normal route goes through Zscaler. That lane would
> measure Zscaler, not an ISP.

### Option 2: one source address per WAN

Give the poller host one extra address per WAN and have the gateway route each address out its own WAN.

1. Add secondary addresses to the poller host's LAN interface, for example
   `nmcli con mod "System eth0" +ipv4.addresses 192.168.10.21/24 +ipv4.addresses 192.168.10.22/24`, then
   `nmcli con up "System eth0"`.
2. Add a policy route on the gateway for each address:
   - **UniFi**: **Settings > Routing > Policy-Based Routes** (*Traffic Routes* on older versions). Source: the IP,
     destination: Internet, interface: that ISP's WAN.
   - **pfSense / OPNsense**: a LAN firewall rule passing traffic from that source address with **Gateway** (under
     Advanced) set to that WAN's gateway, above the default LAN rule.
   - **VyOS**: a `policy route` rule matching the source address that sets a routing table whose default route goes
     out that WAN, applied to the LAN interface.
3. Add a lane for each address and type its ISP name.

### Option 3: a poller per WAN

If the gateway can't route by source, run a small poller (a Raspberry Pi is enough) on a network segment whose
traffic always leaves by one WAN, and turn on speed tests for it.

### Option 4: the default route, labelled automatically

If you only care about whichever WAN is active, keep one `default` lane with no ISP name. Each result is labelled
by the public address it came from, so after a failover the results move to the backup ISP on the chart.

## Take turns

**Order** decides how lanes share the schedule:

- **All lanes back to back, every interval**: every lane is tested at each run, one after another.
- **One lane at a time, taking turns across the interval**: each run tests only the next lane. With 3 lanes every
  6 hours, a test runs every 2 hours, each ISP in turn, and each ISP is still tested once every 6 hours.

Taking turns spreads the load and gives you a result from *some* ISP more often. Lanes never overlap either way.
**Run now** always tests every un-paused lane, whatever the order.

## Pause a lane

Tick **Paused** on a lane and save. The lane keeps its settings and history, shows a *paused* tag, and isn't tested
on the schedule or by Run now. Use it while an ISP is being repaired, or to save data on a metered link for a while,
without losing the lane's setup. Untick it to resume.

## Source of truth

When several pollers run speed tests, their results would mix on the page and the widget. Above the poller list,
**Source of truth** picks the one poller whose results the **Speed tests** page and the **Speed tests by ISP**
dashboard widget show by default. Usually this is the poller with a VLAN lane per ISP.

- Other pollers keep testing. Pick them in the page's poller menu (or the widget's **Poller** setting) to see their
  results, or choose **All pollers**.
- The source of truth is tagged on its panel and in the poller menu.
- Choose **None: show results from every poller** to mix all pollers again.

## Which ISP a result belongs to

Each test records the public address the test server saw. VisCon1 looks up the network (AS) that announces it and
names the provider: `SPACEX-STARLINK` reads Starlink, `CHARTER` reads Spectrum, `ZSCALER` reads Zscaler. The first of
these that gives an answer is used:

1. the **ISP name typed for the lane** in the poller's settings;
2. your **label for an address or range**, such as `203.0.113.0/24 = Brightspeed Fiber`;
3. your **label for a network**, such as `AS22616 = Zscaler` or `AS14593 = Starlink Satellite`;
4. a **gateway WAN on the map** whose address is that public address;
5. the **network (AS)** that announces the address;
6. the address lookup the map uses;
7. the network owner the speed test server reported.

Each card on the page says which of these named it (for example *ISP typed for this lane*).

> **Note:** If traffic leaves through a cloud security service such as Zscaler, the public address belongs to that
> service, so the result is labelled Zscaler rather than the ISP underneath. Type the ISP name on the lane if you
> want the ISP's name instead, or better, keep speed test VLANs out of the tunnel (Option 1).

### Provider labels

Under **Provider labels** on the Speed tests page:

- **Detected addresses** lists every public address seen in the last 90 days with its network and how it is named
  now. Admins can type a provider name and apply it to **every address in that AS** or **this address only**, then
  press **Save**.
- **Your labels** is the full list, one per line: `IP or range = name` or `AS number = name`. An address label wins
  over a network label, and a name typed on a lane wins over both. Address ranges are shared with **Settings >
  Internet providers**, so the network map uses them too.
- **Look up again** looks up every address again and reapplies your labels. Saving labels also relabels every stored
  result.

## Starlink dish status

With the [Starlink integration](integrations.md#starlink) added, the Starlink ISP's card on this page gets a
**Dish now** line under its results: online or the outage cause, latency, ping drops and obstruction right now, and any
dish alert. The **Speed tests by ISP** dashboard widget shows the same line. It is matched by the integration's
**ISP name on the map and speed tests**, so use the same name as the lane's ISP (`Starlink Satellite`). A slow speed
test next to a high obstruction figure or ping drops usually means the dish's view of the sky, not the network.

The dish's own figures don't use your data cap. Reading them is a few kilobytes a minute on the local link.

## Data caps for Starlink and other metered links

A test downloads and uploads as fast as the link allows for the test length. As a rough guide, a 10-second test uses
about 0.4 GB on a 300 Mbps link and about 2 GB on a gigabit link. Every 6 hours, that's roughly 50 GB or 240 GB a
month.

For a capped or metered lane:

- Set **Monthly cap (GB)**. VisCon1 adds up what the lane used this calendar month (UTC). When it reaches the cap,
  its scheduled tests stop until the 1st of next month, an event is logged, the lane shows *paused until next month*,
  and Run now is refused for it. The poller also skips a test that would go over the remaining budget, based on the
  size of its last test.
- Use the **5 seconds (light)** length and **Download only**.
- Test less often, for example every 12 or 24 hours, or use **take turns**.

Each poller's table shows each lane's **Data this month** (with a bar against the cap that turns amber at 80% and red
at 100%) and **At this schedule**: the average per test and an estimate for a month. It warns when the estimate is over
the cap.

## Run now

Admins can start tests by hand:

- **Run now** in the page header runs every lane on every poller, or on the poller chosen in the menu.
- **Run now** on a poller's panel runs all of its lanes.
- **Run this lane** runs one lane (shown when a poller has more than one lane).
- The dashboard widget has a Run now button too.

Each test uses a few hundred MB on a fast link, so VisCon1 asks before running. Results arrive in about a minute.

## Troubleshooting

| What you see | What to do |
| --- | --- |
| *This poller's image can't run speed tests yet* | Update the poller from the [Pollers](pollers.md) page, or run the update command shown on the host. |
| A lane shows **Failed** | Hover or read the message under it. A lane bound to an interface with no default route can't leave: give the VLAN interface a gateway. Check the path with `curl --interface <name> https://www.cloudflare.com/cdn-cgi/trace`. |
| Every lane shows the same ISP | The gateway isn't routing each VLAN or address out its own WAN. Check the policy routes, and that the networks aren't sent into a Zscaler tunnel. |
| Results are labelled **Zscaler** | Traffic left through Zscaler. Exclude the speed test networks from the tunnel, or type the ISP name on the lane. |
| An ISP shows as **Unknown ISP** or a network name you don't recognise | Label its address or AS under **Provider labels**. Results still unknown are looked up again each time the page opens. |
| *Paused until next month* | The lane reached its monthly cap. Raise the cap, or wait for the 1st (UTC). |
| A skipped test in the history | The poller skipped it because it would go over the cap. |
| No results at all | Check the poller is connected (the pollers chip), that **Run speed tests on a schedule** is ticked, and press **Run now**. |
