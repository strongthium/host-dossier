<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › Steps

# Steps

What the lookup did, and what failed and why. Each part of a lookup is a step, and a step that fails doesn't stop the
others: what it would have found is missing, and the reason is here. A dot beside **Steps** down the side means one
failed, and the status line says so: "Finished in ... seconds. 2 steps failed: see Steps."

![Steps](steps.png)

## The table

| | |
|---|---|
| **Step** | What was done |
| **State** | **Done**, **Running**, **Failed** or **Stopped** (when **Stop** was pressed or the command line got **Ctrl+C**) |
| **Detail** | Why it failed, in the words of whatever failed |

## The steps

For a domain, in about this order, those that are turned on in [Settings](settings.md):

| Step | What it does |
|---|---|
| **Cloudflare** | Asks each Cloudflare token for the zone, with a token only |
| **Registration (RDAP and WHOIS)** | The domain's registration |
| **DNS records** | Every record, DNSSEC, the name servers and their addresses |
| **Names under the domain** | Common names and the certificate logs |
| **Mail** | MX, SPF, DKIM, DMARC, BIMI, MTA-STS, DANE, port 25 and the blocklists |
| **Web server** | The front page over HTTPS and HTTP |
| **TLS of ...** | The TLS tests of the name |
| **TLS of the real server behind Cloudflare** | With a token, when one showed the real server |
| **Port scan** | The ports of the name's addresses and mail hosts |
| **Following related domains** | The short look at each related domain |

For an IP address: **Address**, then **TLS of ...**, **Web server**, **Port scan** and **Blocklists**, then
**Registration of ...** and **Mail of ...** for the domain found behind it.

Several steps run at once, so they finish in their own order.

[← Related](related.md) · [Contents](README.md) · [History](history.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
