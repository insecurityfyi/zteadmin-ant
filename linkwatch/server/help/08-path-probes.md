---
title: Path probes
summary: MTR-style hop-by-hop traces from your pollers to any target, with loss, latency, providers and route changes.
keywords: path, probe, path map, map, geographic, geo-ip, geoip, city, location, topology, mtr, traceroute, trace, hop, latency, loss, jitter, asn, provider, route change, network change, icmp, tcp, udp, overlay, tunnel, ipsec, gre, wireguard, tls, vpn, mtu, pmtu, zscaler, sse
---
# Path probes

A path probe traces the route from a poller to a target, hop by hop, the way `mtr` does. Use it to watch the path
to a SaaS service, a branch firewall, your ISP's gateway or a DNS resolver, and to see where loss or latency comes
from and which providers carry the traffic. Open **Paths** in the menu.

## Create a probe (admins)

Click **New probe** and fill in:

| Field | What it does |
| --- | --- |
| Name | What the probe is called in the list and in alerts. |
| Target | A host name or IP address. Each poller resolves names itself, so a name can resolve differently at each site. |
| Protocol | **ICMP** works like ping. **TCP** sends SYNs to the port you choose (443 by default) and **UDP** sends datagrams, so the trace follows the same firewall rules and load balancers as real application traffic. |
| Port | Required for TCP, optional for UDP. |
| Packets per hop | One packet a second, so 10 packets take about 10 seconds. More packets give steadier loss figures. |
| Schedule | From every minute to every hour. |
| Pollers | Each poller you pick runs the trace from its own network. Pick several to compare sites. |
| Alert thresholds | Loss (%) and latency (ms) at the target for this probe. Leave them empty to use the built-in rules. |

The first result arrives within a minute. **Run now** on the probe page runs it straight away.

## Reading a probe

- **Status cards**: loss at the target, average, best and worst latency, jitter, the number of hops, and how many
  public networks the path crosses.
- **Hop by hop**: a diagram of the path. Hops are grouped in coloured bands by network (AS number and provider, or
  *Private network* / *Carrier-grade NAT*). Each hop shows its address, latency, jitter and loss, and `+N ms` on a
  link is the latency that hop adds.
  - **Green**: no loss.
  - **Red**: loss that carries on to the target. This is real loss.
  - **Amber with a dashed ring**: loss at that hop only. The router is limiting its own replies; traffic through it is
    fine.
  - **Grey dashed**: the hop didn't reply at all, which is common and harmless when later hops answer.
- **Hops table**: every hop with network, prefix, provider, loss, packets and latency statistics.
- **Graphs**: latency (average, worst, jitter) and loss at the target, for 6 hours to 30 days.
- **Path changes**: each run whose path differed from the one before. A *route change* means a hop answered from a
  different address (common on load-balanced networks). A *network change* means the path now crosses different AS
  numbers, such as a new transit provider; it is also written to the event log. **View path** shows that run.

With more than one poller, each has its own tab.

## Path map

**Path map** (the button on the Path probes page) shows the latest run of every probe from every poller on one
page, with the same hop details as the probe page. Pick a poller at the top to show only its paths. It refreshes
every minute.

- **Topology** (the default) stacks each poller's paths into one tree. A hop that several paths go through, such as
  your gateway or your ISP's first router, is drawn once with a small badge saying how many paths share it, and the
  paths branch off where they part. Hops are grouped in the same network bands as the probe page, use the same loss
  colours, and tunnels show as dashed teal links with their label (a `?` means inferred).
- **Geographic** puts each hop on a world map in the city its address is registered to. Scroll or use **+** and
  **−** to zoom, drag to move, and **Fit** to see everything again. When a city's hops would overlap another
  city's, they are drawn as one bubble with the number of hops; click it to zoom in, and once there is room the
  bubble opens into separate hops. Paths are coloured by poller, and the selected path is drawn bright with the
  latency each long link adds.

Click a hop or a probe to select it. The panel on the right shows the selected path's hops, any tunnels, and the
selected hop's loss, packets sent, last, average, best and worst latency, standard deviation and jitter, where it
was placed and how, and which other paths cross it. **Open probe** goes to its full page.

### Where hops are placed

A public hop is placed by geo-IP: first the city database on the server, then an online lookup (RIPEstat's copy of
MaxMind GeoLite, cached for 30 days). Set either up under **Settings › Geo-IP**: download DB-IP's free *IP to City
Lite* file with one button (refreshed monthly), or upload a MaxMind DB city file (`.mmdb`), such as GeoLite2 City.

Private, CGNAT and silent hops have no location of their own, so they sit with the hop before them, or with the
poller for the first hops. A poller is placed by the public address it connects to VisCon1 from. Geo-IP shows where
an address is registered, which is usually but not always where the router is: backbone routers and anycast
addresses (such as 1.1.1.1 and 8.8.8.8) can show up in the provider's home city.

## Overlays and tunnels

The **Overlays and tunnels** panel shows where the path's traffic is inside a tunnel: IPsec, GRE, WireGuard, a TLS
VPN (OpenVPN, SSL VPN, Client Connector's Z-Tunnel), or a tunnel to an SSE service such as Zscaler. Each one is also
drawn as an outlined tube along the links in the hop diagram, solid when confirmed and dashed when inferred.

A traceroute can't see inside a tunnel. The whole tunnel looks like one hop, and the ISP hops underneath it are
hidden, so overlays are found from the clues they leave:

| Clue | Confidence | What it means |
| --- | --- | --- |
| A hop answers from the subnet of a tunnel interface on a device VisCon1 polls (pfSense `ipsec1`/`gre0`/`wg0`/`ovpnc1`, VyOS `vti0`/`tun0`/`wg0`, Cisco `Tunnel1`...) or from a ZIA GRE tunnel's internal range | Confirmed | The trace crossed that tunnel. |
| The poller host routes the target out of a tunnel interface (needs host networking, the default) | Confirmed | The tunnel starts on the poller itself. |
| The path MTU is cut by an amount that matches a known encapsulation | Likely | GRE takes 24 bytes (1476), IPsec about 52 to 73 (around 1430), WireGuard 60 or 80 (1420), and 1400 is the size Zscaler and most vendors recommend for GRE and IPsec tunnels. The router that reported the smaller MTU marks where the tunnel starts. |
| The path goes from a private hop straight into an SSE provider (Zscaler, Netskope, Cato, iboss, Forcepoint, Prisma Access, Cloudflare) with no ISP hops in between | Likely | The ISP part is hidden in a tunnel from the firewall, or in the SSE client's tunnel. |
| Two private hops many milliseconds apart before any public hop | Possible | A site-to-site tunnel or a private WAN such as MPLS. |

PPPoE (MTU 1492) is shown for information only: it's the internet line itself, not a tunnel over it.

The path MTU is measured by the poller on each run, the way `tracepath` does it: UDP packets with Don't Fragment
set, reading the routers' *fragmentation needed* replies. It shows on the **Path MTU** card. Some tunnels don't
leave this clue: a firewall that clears the Don't Fragment bit or fragments packets itself, or one that blocks the
ICMP replies, still passes full-size packets as far as the poller can tell. If the target doesn't answer UDP and no
router reports a smaller MTU, the MTU is marked *not confirmed*. Pollers on images older than this feature need an
update before they measure it.

## Alerts

Three built-in rules are under **Alerts > Built-in rules**:

| Rule | Opens when | Default |
| --- | --- | --- |
| Path loss | Loss at the target is above the threshold for several runs in a row | 20%, 2 runs, warning |
| Path latency | Average latency to the target is above the threshold for several runs in a row | 150 ms, 3 runs, warning |
| Path changed networks | The path crosses different AS numbers than on the run before | 3 runs, info |

A failed run doesn't count as loss. Pausing or deleting a probe, or removing a poller from it, clears its alerts.
