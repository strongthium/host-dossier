<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › Addresses

# Addresses

Every IP address the lookup came across, with who it belongs to and why it's in the report. The number beside
**Addresses** down the side is how many there are, those from SPF included.

![Addresses](addresses.png)

## The groups

Each address is listed once, in the first group it fits:

| Group | Addresses |
|---|---|
| **Where it runs** | The name's own A and AAAA records, the address asked about, and the real server behind Cloudflare |
| **Name servers** | The domain's name servers |
| **Mail hosts** | Its MX hosts |
| **Other names under the domain** | Names found under the domain, such as `api.example.com` |
| **Related domains** | Everything else: addresses of the other domains that came up |

Addresses that only come from the SPF record aren't listed here: "The ... addresses that only come from SPF are on the
Mail page, in the SPF record." See [Mail](mail.md).

## The columns

| | |
|---|---|
| **Address** | The address. Click it to look it up |
| **Service** | The service or company it belongs to, when it's a known one (a cloud, a content network, a mail service), or what it's set aside for, such as a private or documentation address |
| **AS** | The number of the network (autonomous system) that routes it, from Team Cymru |
| **Network name** | That network's name |
| **Prefix** | The block it's routed as |
| **Country** | The country the block is registered in, with its flag |
| **Reverse name** | Its reverse DNS name (PTR), up to two. "(doesn't lead back)" when that name doesn't resolve to this address again. Click it to look the name up |
| **Why it's here** | Where it was found: `A/AAAA of example.com`, `Name server ns1.example.net`, `Mail host mail.example.com`, `Port scanned` and so on; up to three, then how many more |

The country comes from the registry, for the block as a whole: where it's registered, not necessarily where the machine
is.

"No addresses were found." when there are none, and "Looking…" while the lookup is running.

## Using it

- Where a site is hosted: **Where it runs**, and its **Service** and **AS**.
- Whether a reverse name is set up properly for mail: the mail host's **Reverse name**, without "(doesn't lead back)".
- To look further at any address, click it: it gets a report of its own, and **←** comes back.

[← DNS](dns.md) · [Contents](README.md) · [TLS](tls.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
