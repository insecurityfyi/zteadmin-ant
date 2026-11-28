---
title: Path probes
summary: MTR-style hop-by-hop traces from your pollers to any target, with loss, latency, providers and route changes.
keywords: path, probe, mtr, traceroute, trace, hop, latency, loss, jitter, asn, provider, route change, network change, icmp, tcp, udp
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

## Alerts

Three built-in rules are under **Alerts > Built-in rules**:

| Rule | Opens when | Default |
| --- | --- | --- |
| Path loss | Loss at the target is above the threshold for several runs in a row | 20%, 2 runs, warning |
| Path latency | Average latency to the target is above the threshold for several runs in a row | 150 ms, 3 runs, warning |
| Path changed networks | The path crosses different AS numbers than on the run before | 3 runs, info |

A failed run doesn't count as loss. Pausing or deleting a probe, or removing a poller from it, clears its alerts.
