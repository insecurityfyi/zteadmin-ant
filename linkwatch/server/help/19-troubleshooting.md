---
title: Troubleshooting and FAQ
summary: Answers to common questions about missing data, pollers, maps, alerts and speed tests.
keywords: faq, troubleshooting, problem, help, not working, missing, no data, offline, poller offline, no graphs, unknown, greyed out, button missing
---
# Troubleshooting and FAQ

## I can't see a button that this guide mentions

You are probably signed in with a **read-only** account; your role is shown at the top of your user menu. Some
buttons also depend on setup: SSH and Remote desktop follow the device's operating system, and control actions need
**Allow control actions** ticked on the integration.

## A device shows no graphs or no traffic

- Counters need two polls to work out a rate, so a new device shows nothing for the first few minutes.
- A ping-only device has latency and loss but no interfaces. Edit it and choose SNMP credentials.
- Check the device's poller is connected (the pollers chip at the top).
- A device that doesn't implement a MIB shows nothing for it. For other values, add a [custom OID](custom-oids.md).

## A poller shows as offline

The poller hasn't connected for three poll intervals, which also opens the **Poller offline** alert. Check the host
is running and can reach the VisCon1 address over HTTPS. Results collected while it was disconnected are sent when it
reconnects, so graphs fill in.

## The map is empty or missing links

Turn on LLDP or CDP on your switches, routers and firewalls. For boxes that don't send LLDP, draw the link by hand
under the map. See [Network map](network-map.md).

## Too many alerts

Raise thresholds or poll counts under **Alerts > Built-in rules**, turn off **Alert if down** on desk ports, pause
devices under maintenance, and use **Applies to** patterns to limit your own rules. Each notification target has a
minimum severity.

## I'm not getting notifications on my phone

On iPhone and iPad, install the app from Safari first; notifications don't work from a Safari tab. Then turn them on
under **Your account > App and alert notifications** on that device and press **Send a test**.

## Speed test questions

**Why are all my results labelled Zscaler?** The test left through Zscaler, so the public address belongs to
Zscaler. Keep the speed test networks out of the tunnel, or type the ISP name on the lane.

**Why does a lane show the wrong ISP?** The gateway isn't sending that VLAN or address out the WAN you expect.
Check with `curl --interface <name> https://www.cloudflare.com/cdn-cgi/trace` on the poller host.

**Why do I only see one poller's results?** A **source of truth** is set. Choose another poller or **All pollers** in
the menu at the top of the Speed tests page.

**Why did tests stop on one lane?** It is paused, or it reached its monthly cap and shows *paused until next month*.

See [Speed tests](speed-tests.md#troubleshooting) for more.

## Where do I get a copy of this guide?

Open **Help** and press **Download the user guide** for a PDF or a single HTML file. Both are generated from the same
text as the Help pages, so they always match your version of VisCon1.
