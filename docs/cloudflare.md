<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › Cloudflare

# Cloudflare

With an API token of yours, the zone's records as Cloudflare stores them, rather than as the public DNS shows them: a
proxied record shows the real address behind Cloudflare, and each gets its network, country and reverse name. The page
is there only when a token has been added in [Settings](settings.md), or on the command line with
`CLOUDFLARE_API_TOKEN`.

![Cloudflare, in dark mode](cloudflare-dark.png)

## Adding a token

1. At [dash.cloudflare.com/profile/api-tokens](https://dash.cloudflare.com/profile/api-tokens), create a token with
   **Zone Read** and **DNS Read**. Nothing more is needed.
2. In [Settings](settings.md), under **Cloudflare**, give it a name, paste the token and click **Test and add**. It's
   tried at once, and the line under it says which zones it can see.

Add a token for each Cloudflare account you have. A lookup asks each in turn until one can see the domain's zone.

Tokens are encrypted for your Windows user (DPAPI), and go only to `api.cloudflare.com`. The command line takes one from
the environment variable `CLOUDFLARE_API_TOKEN`. Tokens never go in a report, but the real addresses do, and **Save
report** asks first.

## On the page

The heading is the zone, and under it how many records came from Cloudflare's API, "as stored: not what the public DNS
shows".

| | |
|---|---|
| **Account** | The Cloudflare account the zone is in |
| **Plan** | Its Cloudflare plan |
| **Status** | The zone's status, such as `active` |
| **Name servers** | The Cloudflare name servers it's given |

Then every record:

| | |
|---|---|
| **Name** | The record's name. Click it to look it up |
| **Type** | A, AAAA, CNAME, MX, TXT... |
| **Content** | What it says: for a proxied record, the real address |
| **Proxied** | **Yes** when Cloudflare stands in front of it |
| **Really on** | The service the address belongs to |
| **AS**, **Country**, **Reverse name** | Who holds the address, where, and its reverse name |

## What gives the real server away

The real server for the name gets a port scan and a TLS test, and the report says when something public gives its
address away:

| Finding | Level |
|---|---|
| "... isn't proxied and has the same address as a proxied record: it gives away the real server, ...." | Warning |
| "The mail host ... is on ..., the real address of a proxied site: the MX record gives it away." | Warning |
| "SPF allows ..., which holds ..., the real address of a proxied site: the record gives it away." | Notice |
| "The real server ... answers on the web ports directly. Unless it only accepts Cloudflare's addresses, Cloudflare can be bypassed." | Notice |
| "No Cloudflare token here can see ..., so only the public DNS was used." | Information |

When Cloudflare refuses a token, the page says so, with the token's name and Cloudflare's answer.

On [Overview](overview.md), **Really runs on** gives the real server, and on [Addresses](addresses.md) it's under
**Where it runs**, as "Real address of ... (behind Cloudflare)".

[← Blocklists](blocklists.md) · [Contents](README.md) · [Related](related.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
