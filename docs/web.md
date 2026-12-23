<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › Web

# Web

What the website says when it's asked for its front page, over HTTPS and over plain HTTP.

![Web](web.png)

## What's asked

`https://` and `http://` of the name (or of the address, for an address), once each. Up to eight redirects are
followed and listed, each given 12 seconds to answer, and the answer is read whatever its certificate: the
[TLS](tls.md) page is where a bad certificate is reported. Only a plain request is sent.

## On the page

One part for each, with the web address asked as its heading, such as `https://example.com/`.

| | |
|---|---|
| **Status** | The HTTP status of the last answer, such as `200` |
| **Redirects to** | Each place it redirected to, in order, separated by `→` |
| **Title** | The page's title |
| **Server** | What the `Server` header says it runs |
| **Response headers** | Every header of the answer. Click the title to open it |

When the site couldn't be reached, the reason is shown instead, or "No answer in time.". "The web server wasn't asked." when **Web server** is
off in [Settings](settings.md) or nothing was asked.

## Findings

| Finding | Level |
|---|---|
| "Plain HTTP redirects to HTTPS." | Good |
| "... stays on plain HTTP rather than redirecting to HTTPS." | Notice |
| "HSTS is on for ... days." (and "asks to be preloaded" when it does) | Good, for six months or more |
| "HSTS is on, but for only ... days. Six months is the usual minimum." | Notice |
| "HSTS is explicitly turned off (max-age=0)." | Notice |
| "No HSTS: browsers aren't told to always use HTTPS here." | Notice |
| "No Content-Security-Policy header." | Information |
| "No X-Content-Type-Options header." | Information |
| "Announces what it runs on: X-Powered-By: ...." | Information |

HSTS for six months or more is also what lifts a TLS grade of A to A+. Other domains the site redirects to are followed
on [Related](related.md).

[← Ports](ports.md) · [Contents](README.md) · [Mail](mail.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
