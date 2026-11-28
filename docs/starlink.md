# Starlink

VisCon1 reads a Starlink dish over its local API and, if you allow it, reboots and stows it. A poller does the work,
because the dish only answers on your own network. The dish needs no account, password or API key.

What you get:

- **Integration page**: online or the outage cause (*Obstructed*, *No satellites*, *Stowed*, *Booting*...), latency to
  the Starlink point of presence, ping drops over the last 15 minutes and seconds offline, throughput right now and
  the 15-minute peak, the share of the sky that is obstructed and how long and how often blockages last, dish alerts,
  hardware, firmware and software update state, uptime, pointing, Ethernet speed and GPS. Graphs of latency and drops,
  and of throughput.
- **A device**, *Starlink dish* (type *Satellite*), that goes red with the outage cause during an outage and amber
  when the dish raises an alert worth acting on. The built-in *Device down* and *Platform reports a problem* alerts
  cover it.
- **Three alert rules** for link quality: *Starlink obstructed* (2% for 3 polls), *Starlink dropping packets* (5% over
  15 minutes for 2 polls) and *Starlink latency high* (100 ms for 3 polls). Change them under **Alerts > Built-in
  rules**.
- **The map**: the Starlink ISP box shows live latency and drops under its name, turns red in an outage and opens the
  dish page when clicked.
- **Speed tests**: the Starlink ISP's card gets a **Dish now** line (state, latency, drops, obstruction, alerts), and
  so does the *Speed tests by ISP* dashboard widget.
- **A Starlink dashboard widget**.
- **Controls** (off by default): reboot the dish, stow and unstow it, and reboot the Starlink router when its address
  is set.

## How it talks to the dish

Every Starlink dish answers on `192.168.100.1` whatever mode the router is in. The API is gRPC
(`SpaceX.API.Device.Device/Handle`):

| Port | Protocol | Used by |
| --- | --- | --- |
| 9200 | native gRPC (HTTP/2) | `grpcurl`, starlink-grpc-tools |
| 9201 | gRPC-Web (HTTP/1.1) | Starlink's own local web page, and VisCon1 |

VisCon1 uses gRPC-Web on 9201 so the poller needs no gRPC library. Each sync sends two requests, `get_status` and
`get_history`, a few kilobytes in all, so it doesn't count against a data cap. The Starlink router (only reachable
from its own LAN, not in bypass mode) answers the same way on `192.168.1.1`, gRPC-Web port 9001.

## Step 1: give the poller a route to 192.168.100.1

This is the only step that needs thought. Pick the case that matches your network.

### A. Starlink is a WAN on your gateway (bypass mode)

This is the usual setup with UniFi, pfSense or VyOS. Add a static route on the gateway so the LAN, including the
poller, reaches the dish through the Starlink WAN:

- **UniFi** (UDM, UCG, UXG): **Settings > Routing > Static Routes > Create Entry**. Destination network
  `192.168.100.1/32`, type **Interface**, interface: the Starlink WAN (for example *Internet 3*). Save.
- **pfSense**: **System > Routing > Static Routes > Add**. Destination network `192.168.100.1/32`, gateway: the Starlink
  WAN's DHCP gateway (for example `WAN_STARLINK_DHCP`). Save and apply. Automatic outbound NAT translates the traffic
  out that WAN; with manual outbound NAT, make sure a rule covers LAN to the Starlink WAN.
- **VyOS**:

  ```sh
  configure
  set protocols static route 192.168.100.1/32 dhcp-interface eth2   # the Starlink WAN
  commit; save
  ```

  The source NAT (masquerade) rule you already have for that WAN covers it.

If you use policy-based routing that sends some VLANs out other WANs, make sure the static route wins, or that the
poller's traffic to `192.168.100.1` isn't caught by a policy route to another WAN.

### B. The speed test poller has a Starlink VLAN

If you set up speed test lanes with one VLAN per ISP (`ens192.30` for Starlink, see
[docs/speedtest.md](speedtest.md) and the in-app Help, *Speed tests > Option 1*), and the gateway's policy route sends
**everything** from VLAN 30 out the Starlink WAN (destination *any*, not only *Internet*), add a host route on the
poller host so the dish is reached over that VLAN:

```sh
nmcli con mod isp-starlink +ipv4.routes "192.168.100.1/32 10.0.30.1"   # your VLAN 30 gateway
nmcli con up isp-starlink
ip route get 192.168.100.1     # should say: dev ens192.30
```

If the policy route's destination is *Internet* only, the gateway may not send private addresses out Starlink; use
case A instead, which works for any poller.

### C. The poller is on the Starlink router's own network

The Starlink router already routes to the dish, so there's nothing to do. You can also set **Starlink router address**
to `192.168.1.1` on the integration for the router's firmware, uptime and Wi-Fi client count, and a **Reboot router**
button.

### Check it

From the poller host:

```sh
podman exec linkwatch-poller python -m linkwatch.integrations.starlink
```

(`docker exec` if you run Docker.) It prints the dish's ID, hardware, firmware, state, latency, drops and alerts, or
what failed. Without the poller you can test the route with curl; a reply full of binary means the dish answered:

```sh
printf '\x00\x00\x00\x00\x03\xe2\x3e\x00' | curl -s --max-time 5 --data-binary @- \
  -H 'content-type: application/grpc-web+proto' -H 'x-grpc-web: 1' \
  http://192.168.100.1:9201/SpaceX.API.Device.Device/Handle | strings | head
```

(`\xe2\x3e\x00` is the `get_status` request.)

## Step 2: add the integration

1. **Integrations > Manage integrations > Starlink**.
2. **Poller that can reach it**: the poller from step 1. A poller group works too.
3. **Dish address**: leave `192.168.100.1`.
4. **Starlink router address**: blank, unless you're in case C.
5. **ISP name on the map and speed tests**: the name your Starlink WAN already has on the map and on the speed test
   page. The default, `Starlink Satellite`, matches the speed test examples. Leave it blank to match any ISP whose name
   contains *Starlink*.
6. **Allow control actions**: tick only if admins should be able to reboot and stow the dish.
7. **Test**, then **Save**. It syncs every poll interval, and again a few seconds after each action.

## Controls

With **Allow control actions** ticked, admins see a **Controls** panel on the integration page:

| Button | What happens | Confirmation |
| --- | --- | --- |
| Reboot dish | The dish restarts; Starlink internet drops for a few minutes | type the integration's name |
| Stow dish | The dish lays flat (for moving it or clearing snow); Starlink internet stops until you unstow | yes / no |
| Unstow dish | The dish points back up and reconnects in a minute or two | none |
| Reboot router | Only with a router address set. Wi-Fi drops for about two minutes | type the integration's name |

The same rails as the NAS and Hypervisors controls apply: only admins see or can use them, control must be allowed on
the integration (checked by the server and again by the poller), and every action, whether it worked or not, goes to
the audit log and the event log.

## What it can't do

- **Router Wi-Fi settings.** Changing the Wi-Fi name, password, bypass mode or other router settings needs the Starlink
  app's signed login, so VisCon1 doesn't offer them.
- **Account and billing data**, data usage against your plan, and the obstruction map image: they live in Starlink's
  cloud and app, not the local API.
- **A dish it can't reach.** If the dish is unplugged or the route is missing, the integration shows as failing and
  the *Integration failing* alert opens; the dish device keeps its last state. During a normal outage the dish is still
  reachable and reports why it's offline.

## Troubleshooting

| Message | Cause and fix |
| --- | --- |
| *Could not reach the Starlink dish at 192.168.100.1* | No route from the poller. Do step 1 and run the check. |
| *That address is a Starlink router, not the dish* | Put `192.168.100.1` in Dish address and the router's address in Starlink router address. |
| *The Starlink dish refused the request: not supported by this firmware* | Starlink changed or removed a request. Report it; the rest of the sync keeps working where it can. |
| *history: ...* (partly working) | The dish answered the status but not its history; the page falls back to the instantaneous figures. |
| *router: Could not reach the Starlink router* (partly working) | The router is only reachable from its own LAN, not in bypass mode. Clear the router address if you're in bypass mode. |
| The map box or speed test card shows no dish line | The ISP name on the integration doesn't match the ISP's name there. Make them the same. |

## Notes for developers

`linkwatch/integrations/starlink.py` holds the client: a small protobuf reader and writer, gRPC-Web framing, and the
field numbers. They come from the protobuf definitions the dish publishes over gRPC server reflection, as captured by
the open-source starlink-grpc-tools and starlink-rs projects. Fields added by newer firmware (outage, GPS, Ethernet
speed, software update state and the later alerts) are read when present and missing on older firmware; an alert the
module doesn't know yet still shows, as *Alert #n*. The server side (alerts, map and speed test matching, the action
route) is `linkwatch/server/starlink.py`. None of it has been run against a real dish yet; the tests in
`tests/linkwatch/test_starlink.py` encode those message shapes.
