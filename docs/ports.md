<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › Ports

# Ports

Which TCP ports answer on each address, and what's listening on them, by what it says about itself. The number beside
**Ports** down the side is how many open ports were found in all.

![Ports](ports.png)

## What's scanned

The name's own addresses, the real server behind Cloudflare (with a Cloudflare token) and the mail hosts that aren't a
known mail service: up to eight addresses (**Addresses to scan the ports of** in [Settings](settings.md)). Each gets the
ports in **Ports to scan**: 109 common ones by default, from FTP, SSH and mail to databases, remote desktops and
control panels.

A port is **open** when it accepts the connection, **closed** when it refuses it, and **filtered** when nothing answers
in time. An open port is then listened to, since many services say what they are as soon as they're connected to; one
that says nothing is asked a question in what that port usually speaks, and its answer is read the same way.

Addresses of a content network, such as Cloudflare, aren't scanned unless you ask: their ports answer for the network,
not the site. "Not scanned: it's a ... address, so its ports answer for ..., not this site. Settings can turn this on."
**Also scan the ports of content networks' addresses** in Settings does. An IPv6 address isn't scanned when this
computer has no IPv6 connection.

## On the page

One part for each address. The heading is the address, and under it its service and how the scan went: "112 ports
tried: 4 open, 96 closed, 12 filtered (no answer)".

Then the findings, such as:

| Finding | Level |
|---|---|
| "Telnet is open: everything on it, passwords included, travels unencrypted." | Problem |
| "FTP is open: unless it requires TLS, passwords travel unencrypted." | Warning |
| SMB or NetBIOS (445, 139) "is reachable from the internet, which it should almost never be." | Problem |
| "Remote Desktop is reachable from the internet: a constant target for password guessing." | Warning |
| "VNC is reachable from the internet." | Warning |
| "The database ... is reachable from the internet." (MySQL, PostgreSQL, SQL Server, Oracle, MongoDB, Cassandra, CouchDB) | Warning |
| Redis, Memcached, Elasticsearch, Docker or ZooKeeper "is reachable from the internet; by default it has no password." | Problem |

And the open ports:

| | |
|---|---|
| **Port** | The port number |
| **Service** | What runs there, such as `SSH` or `HTTPS` |
| **Product** | The software, when it said, such as `OpenSSH` or `nginx` |
| **Version** | Its version, when it said |
| **TLS** | **Yes** when it speaks TLS |
| **Says** | The first thing it said (its banner) |
| **Known by** | **What it said**, or **The port number only** when it said nothing and the service is only the port's usual one |

"No open ports." when none answered. TLS ports found here get a quick TLS test of their own: see [TLS](tls.md).

## Only scan what you may

A lookup connects to the server it's looking up, and the port scan tries each port on the list. That's ordinary and quiet
by the standards of scanners, but it's still a port scan: on some networks it's against the terms of service, in some
places against the law without permission, and intrusion detection may notice and block you. Scan your own servers and
those you have permission for. **Port scan** in Settings turns it off, as does `--skip ports` on the command line.

[← TLS](tls.md) · [Contents](README.md) · [Web](web.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
