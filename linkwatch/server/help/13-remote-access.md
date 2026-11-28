---
title: SSH and remote desktop
summary: Open SSH terminals and RDP desktops to devices through a poller, with no inbound ports at the site.
keywords: ssh, terminal, console, rdp, remote desktop, windows, guacamole, ctrl+alt+del, clipboard, saved login, host key, pop-out
---
# SSH and remote desktop

Admins can open an **SSH** terminal or a **Remote desktop** to any device a poller can reach, in a pop-out window.
The poller dials out for a tunnel, so nothing connects in to the site, and it only relays encrypted bytes, never your
login. Every session is in the audit log.

## Open a session

- **From a device:** press **SSH** or **Remote desktop** at the top of the device page.
- **From the Pollers page:** each connected poller has a form to reach any host and port through it. Leave the port
  empty for the standard one (22 for SSH, 3389 for RDP). `127.0.0.1` is the poller host itself.

Which buttons a device offers follows its operating system:

| Detected | SSH | Remote desktop |
| --- | --- | --- |
| Windows | greyed out | yes |
| Linux, Unix, network equipment | yes | greyed out |
| Not recognised | yes | yes |

Hover a greyed-out button to see why. To change it for one device (for example a Windows server with OpenSSH), use
**Edit > Remote access**: Automatic, SSH only, Remote desktop only, both, or neither.

## SSH

Sign in with a user name and a password or a pasted private key. The first connection to a host saves its key and shows the
fingerprint. After that, a different key is refused before any password is sent, with a *HOST KEY CHANGED* warning.
If the device was reinstalled, press **Forget host key** and connect again. Add `&port=2222` to the window's address for a non-standard port.

## Remote desktop

Sign in with a user name, password and optional domain, or leave the user name empty to use the computer's own login
screen. **Connection options** has the security mode (Negotiate, NLA, TLS, RDP) and *Accept the computer's
certificate even if it is self-signed*, which is on by default.

The toolbar has **Ctrl+Alt+Del**, **Send clipboard**, **Full screen** and **Disconnect**. The remote screen follows
the window size.

## Saved logins and time limits

Tick **Save this login** to keep it, encrypted, for next time; the window then offers *Connect as <user>* and
*Forget saved login*. Sessions close after 30 minutes with no activity and after 12 hours in any case. Closing the
window disconnects too.
