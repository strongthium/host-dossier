<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › Related

# Related

The other domains the lookup came across, each with a short look of its own: who registered it and where it runs. The
number beside **Related** down the side is how many there are.

![Related](related.png)

## Where they come from

A domain is related when it's that of a name server or a mail host, a name on the certificate, where the website
redirects to, where a CNAME points, an `include` of the SPF record, where DMARC reports go, or, for an address, its
reverse name. Each related domain is then looked at: its registration, addresses, name servers, mail hosts and DMARC
policy. The name servers and mail hosts of those lead one step further, and so on: two steps by default, and 40
domains at most. **Steps to follow related domains** and **Related domains to look at, at most** in
[Settings](settings.md) change these, and `--depth` on the command line. When the limit is reached, a note at the
bottom says how many more weren't looked at.

## The table

**Other domains that came up**: "Each got a short look: who registered it and where it runs. Click one to look it up
fully".

| | |
|---|---|
| **Domain** | The domain. Click it for a full report of its own; **←** comes back |
| **How it's related** | Why it's here, such as `name server of example.com` or `reverse name of 192.0.2.80`; up to three reasons |
| **Steps away** | 1 for a domain found in the lookup itself, 2 for one found from a related domain, and so on |
| **Registrar** | Who it's registered with |
| **Registered** | When it was registered |
| **Runs on** | The services its addresses belong to, up to three |
| **Mail hosts** | Up to two of its mail hosts |
| **DMARC** | Its DMARC policy |

"No other domains came up." when there are none. **Follow related domains** in Settings turns this off, as does
`--skip related` on the command line.

## Using it

A related domain often says who's really behind a site: the company that runs its name servers or mail, or an older
domain on the same server. Click one to look at it fully.

[← Cloudflare](cloudflare.md) · [Contents](README.md) · [Steps](steps.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
