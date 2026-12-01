# Path probes

A path probe traces the route from a poller to a target, hop by hop, the way `mtr` does. Use it to watch the path to a SaaS service, a branch firewall, your ISP's gateway or a DNS resolver, and to see where loss or latency comes from and which providers carry the traffic.

Open **Paths** in the menu.

## Create a probe

Only admins can create or change probes. Click **New probe** and fill in:

| Field | What it does |
| --- | --- |
| Name | What the probe is called in the list and in alerts. |
| Target | A host name or IP address. The poller resolves names itself, so a name can resolve differently at each site. |
| Protocol | **ICMP** works like ping. **TCP** sends SYNs to the port you choose (443 by default) and **UDP** sends datagrams, so the trace follows the same firewall rules and load balancers as real application traffic. |
| Port | Required for TCP, optional for UDP. |
| Packets per hop | One packet a second, so 10 packets take about 10 seconds. More packets give steadier loss figures. |
| Schedule | From every minute to every hour. |
| Pollers | Each poller you pick runs the trace from its own network. Pick several to compare sites. |
| Alert thresholds | Loss (%) and latency (ms) at the target. They override the built-in rules for this probe. Leave them empty to use the rules. |

The first result arrives within a minute. **Run now** on the probe page asks the pollers to run it straight away.

## The probe page

- **Status cards**: loss at the target, average, best and worst latency, jitter, the number of hops, and how many public networks the path crosses.
- **Hop by hop**: a diagram of the path from the poller to the target.
  - Hops are grouped in coloured bands by network: the AS number and provider, or *Private network* or *Carrier-grade NAT* for addresses with no public AS.
  - Every hop shows its address, average latency, jitter and loss.
  - `+N ms` on a link is the latency that hop adds.
  - Green means no loss. Red means loss that carries on to the target, which is real loss.
  - Amber with a dashed ring means loss at that hop only. The router is limiting its own replies, and traffic through it is fine.
  - A grey dashed hop didn't reply at all, which is common and harmless when later hops answer.
- **Hops table**: every hop with its network, prefix, provider, loss, packets sent, and last, average, best, worst, standard deviation and jitter in ms.
- **Graphs**: latency (average, worst and jitter) and loss at the target, for 6 hours to 30 days.
- **Path changes**: each run whose path differed from the run before. **View path** shows the diagram for that run.
  - A *route change* means a hop answered from a different address. Load-balanced networks do this often.
  - A *network change* means the path now crosses different AS numbers, for example a new transit provider. A network change is also written to the event log under **Paths**.

With more than one poller, a tab for each poller shows its own path.

## Path map

**Path probes > Path map** (`/probes/map`) shows the latest run of every probe from every poller on one page, filtered by poller if you like, and refreshes every minute.

- **Topology** (default): one tree per poller. Hops that several paths share (your gateway, your ISP's first routers) are drawn once with a badge for the number of paths, and the paths branch where they part. Network bands, loss colours and tunnel labels match the probe page.
- **Geographic**: hops on a world map, in the city their address is registered to. Scroll to zoom, drag to pan, **Fit** to reset. Cities too close to show separately at the current zoom are one bubble with a hop count (click to zoom in); with room, a city opens into its separate hops. Paths are coloured by poller; the selected one is bright, with `+N ms` on long links and tunnels dashed.
- The side panel lists the probes, the selected path's hops and the selected hop's loss, sent, last, avg, best, worst, StDev and jitter, its location and how it was placed, and the other paths through it.

### Geo-IP

Public hops are placed with, in order:

1. a **city database** on the server (MaxMind DB format) under **Settings > Geo-IP**: **Download DB-IP City Lite** fetches DB-IP's free monthly file (about 130 MB, CC BY 4.0) and refreshes it monthly; **Upload** takes any `.mmdb` or `.mmdb.gz` city file, such as MaxMind GeoLite2 City. It lives in `LW_GEOIP_DIR` (`/var/lib/linkwatch/geoip`, the `linkwatch-geoip` volume, in the container);
2. an **online lookup** of addresses the file doesn't have, with RIPEstat's `maxmind-geo-lite` data call, cached for 30 days. Turn it off under **Settings > Geo-IP**. Like the AS lookups, only public hop addresses are sent.

Private, CGNAT and silent hops sit with the hop before them, or with the poller for the first hops. A poller is placed by the public address it connects from (if that can't be placed either, by its first placed hop).

## Alerts

There are three built-in rules under **Alerts > Built-in rules**. You can change their thresholds, run counts and severity, or turn them off.

| Rule | Opens when | Default |
| --- | --- | --- |
| Path loss | Loss at the target is above the threshold for the set number of runs in a row | 20 %, 2 runs, warning |
| Path latency | Average latency to the target is above the threshold for the set number of runs in a row | 150 ms, 3 runs, warning |
| Path changed networks | The path crosses different AS numbers than on the run before. It clears once the path holds for the set number of runs | 3 runs, info |

A run that fails, for example because the poller can't run `mtr`, doesn't count as loss. Pausing or deleting a probe, or removing a poller from it, clears its alerts.

## Networks and providers

The server looks up the origin AS and holder of every public hop address with RIPEstat (`stat.ripe.net`). Results are cached for 30 days. Private, CGNAT, loopback and link-local addresses are never sent.

Only the hop addresses are sent. If the server can't reach RIPEstat, it stops trying for 10 minutes. Networks show as *Looking up…* until a lookup works, and the rest of the probe keeps working.

## Poller requirements

Probes run `mtr` inside the poller container, and its packet helper needs the `NET_RAW` capability.

- The install script already starts the poller with `--cap-add=NET_RAW` and `--network host`.
- On Podman's default bridge network the first hop is the bridge gateway, 10.88.0.1, not your LAN router. Host networking (the install script's default) starts the trace at your real gateway. Run the install command again with no arguments to move an older poller onto the host's network; it keeps its key.
- If you run the container by hand, add `--cap-add=NET_RAW` (in a Quadlet `.container` file, `AddCapability=NET_RAW`).
- Pollers on an image from before path probes show **needs update** when you pick pollers. Update them with the one-line command on the Pollers page. The poller keeps its key.

## Retention

Each run is kept for 30 days.
