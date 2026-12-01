---
title: Account, settings and administration
summary: Your password, theme and notifications; site settings such as SNMP credentials and polling; users, appearance, single sign-on and API keys.
keywords: account, password, theme, menu, settings, snmp credentials, polling interval, poll every, poller names, internet providers, isp ranges, api keys, rest api, administration, users, roles, appearance, single sign-on, sso, entra, saml, audit log
---
# Account, settings and administration

## Your account

Everyone has **Your account** in the user menu:

- **Password**: change your password (local accounts only; single sign-on users have no VisCon1 password).
- **Theme and menu**: your own theme and menu style, overriding the site defaults.
- **App and alert notifications**: install the app and turn on notifications for this device. See
  [The app and alert notifications](app-and-notifications.md).

## Settings

**Settings** (user menu) holds site-wide settings. Read-only users can view them; admins can change them.

| Section | What it holds |
| --- | --- |
| SNMP credentials | Named SNMPv2c communities and SNMPv3 users (security level, auth and privacy protocols and passphrases, UDP port). Devices and Discovery pick from these. Secrets are stored encrypted. |
| Polling | **Poll every (seconds)**. 300 seconds suits about 150 devices on one poller. Graph history is kept at full detail for 7 days, then as hourly averages for a year. |
| Poller names | A base name for newly enrolled pollers. See [Pollers](pollers.md#poller-names). |
| Internet providers | IP ranges with ISP names, one `CIDR = ISP name` per line, and whether to look up public WAN addresses online. Used by the network map and by speed test provider labels. |
| Geo-IP | The city database the geographic [path map](path-probes.md#path-map) places hops with: download DB-IP City Lite (refreshed monthly) or upload a MaxMind DB city file, and whether to look up addresses the file doesn't have online. |
| Where alerts are sent | Email, Teams, Slack and webhook targets. See [Alerts and notifications](alerts.md#where-alerts-are-sent-admins). |
| REST API keys | Read-only or read-write keys for `/api/v1`. The reference is at `/api/docs`. |

## Administration (admins)

| Section | What it holds |
| --- | --- |
| Users | Add local users with the admin or read-only role, reset passwords, disable accounts. |
| Appearance | The site's default theme and menu style. |
| Single sign-on | Microsoft Entra ID sign-in over SAML, with roles from Entra app roles or groups, and which accounts may still use a password. |
| Zscaler log feeds | Cloud NSS feed tokens and log storage. See [Zscaler logs](zscaler-logs.md). |
| Audit log | Sign-ins and every change made in the web UI. See [Event log and audit log](event-log.md). |

### Single sign-on in short

With single sign-on on, the sign-in page shows **Sign in with Microsoft**. VisCon1 gives each person admin or
read-only access from their Entra **app role** (`VisCon1.Admin`, `VisCon1.ReadOnly`) or **group**, and can create
their account on first sign-in. Removing someone's role in Entra takes effect at their next sign-in; to cut someone off
at once, disable their account under **Users** as well. The local `admin` account keeps working as a break-glass login.
