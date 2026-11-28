---
title: Zscaler logs
summary: User activity, blocked activity and event search from ZIA web, firewall and DNS logs sent by Cloud NSS.
keywords: zscaler, logs, nss, cloud nss, zia, web log, firewall log, dns log, user activity, blocked, threats, event search, feed, token, storage, cap
---
# Zscaler logs

VisCon1 can receive Zscaler Internet Access (ZIA) **web, firewall and DNS logs** straight from the Zscaler cloud
through **Cloud NSS** feeds. This is separate from the Zscaler API integration; you can use either or both.

## User activity

**Logs > User activity** shows, for the last hour, 24 hours, 7 days, 30 days or everything stored:

- top users, top apps and categories,
- the most blocked users and apps,
- users with threats,
- events per hour.

Click any user for their apps, traffic, blocked activity and recent events.

## Event search

**Logs > Event search** finds individual records by host, app, category, user, IP, threat or log type. **Blocked
activity** is the same search limited to blocked records. Each record can be opened to see it exactly as Zscaler sent
it, under **Record as received**.

A record counts as blocked when its action contains *block*, *drop*, *deny*, *reset*, *reject* or *quarantine*.
*Caution* and *Isolate* count as allowed.

## Feeds and storage (admins)

**Administration > Zscaler log feeds** (also **Logs > Feeds and storage**) holds:

- **Feed tokens**: create one per feed (web, firewall, DNS). The value is shown once; paste it into the Cloud NSS
  feed's `Authorization` header in the ZIA admin portal. Deleting a token stops that feed immediately.
- **Receiving**: records accepted per log type, the last batch, rejected batches and the last problem.
- **Storage**: logs are kept under a hard size cap (120 GB by default). Once it is full, the **oldest** logs are
  deleted to make room, so retention is set by size, not by days. The panel shows the oldest log still kept.

> **Note:** Logs hold user names, URLs and IP addresses, and anyone with a VisCon1 account can view the activity
> pages. Read-only users can't see tokens or change storage.
