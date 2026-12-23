<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › Overview

# Overview

The first page of every report: who and where in a few lines, then everything that stands out and everything that's
right, gathered from all the other pages.

![Overview](overview.png)

## The facts

Only what was found is listed, in this order:

| | |
|---|---|
| **Domain** or **Address** | What was looked up |
| **Registered domain** | The domain it's registered under, when a name under it was looked up (`www.example.com` gives `example.com`) |
| **Domain found** | For an address: the domain behind it, from its reverse name or its certificate |
| **Registrant** | The registrant's organization or name, when the registry shows it |
| **Registrar** | Who the domain is registered with |
| **Registered** | From the date it was registered to the date it expires |
| **DNS service** | Who runs its name servers, when they're a known service |
| **Runs on** | The service each of its addresses belongs to, or the AS name |
| **Country** | The country of the first address, with its flag |
| **Really runs on** | With a Cloudflare token: the real server behind Cloudflare, and its address |
| **Network owner** | The organization holding the first address's network |
| **Receives mail with** or **Receives mail at** | The known mail service its MX records lead to, or else up to three mail hosts |
| **Sends mail with** | The services its SPF record allows, up to eight |
| **DMARC** | The DMARC policy: `none`, `quarantine` or `reject` |
| **TLS grade** | The grade of each address tested on port 443 |
| **Open ports** | The open ports found on all its addresses, up to 24, then how many more |
| **On blocklists** | How many of the addresses checked are on a list for abuse, or "None of ... addresses checked, for abuse" |

The country is the registry's, for the network as a whole: where it's registered, not necessarily where the machine is.

## What stands out

Every finding of every page that's worth a look, worst first: problems, then warnings, then notices. Each line says
which host it's about where that isn't obvious, such as `mail.example.com:25 (smtp): ...` for a TLS finding. "Nothing
that looks wrong." when there's none, and "Still looking." while the lookup is running.

## What's right

The findings that are good news, such as a DMARC policy of `reject` or TLS 1.3 being offered. Notes that are only
information, such as "The zone isn't signed with DNSSEC.", are on their own pages but not here.

## Using it

Start here, and follow the dots down the side: a page with a dot has a warning or a problem on it, and the line here
says what it is. Underlined names and addresses are links that look them up in turn; **←** comes back.

[← The window](the-window.md) · [Contents](README.md) · [Ownership](ownership.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
