<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › Your data

# Your data

What host-dossier keeps on this computer, and what it sends where. It has no account and no server of its own: what it
sends goes to the servers it looks things up with, and nowhere else.

## What's kept

| What | Where |
|---|---|
| The window's settings, Cloudflare tokens included | `%LocalAppData%\Strongthium\host-dossier\settings.json` |
| Kept reports, from the window and from `host-dossier-cli --cache` | `%LocalAppData%\Strongthium\host-dossier\reports`, one `.json` file for each target, 500 at most |
| Reports you save | Wherever you save them |

On Linux, the command line's kept reports are under `~/.local/share/Strongthium/host-dossier/reports`.

Cloudflare tokens are encrypted for your Windows user (DPAPI) before they're written: the settings file, copied to
another user or another PC, gives nothing away, and the token has to be entered again there. Tokens never go in a
report. Kept and saved reports do include the real addresses behind Cloudflare, if a token showed them, and **Save
report** asks first.

To remove everything: **Clear the history** on [History](history.md), then delete the
`%LocalAppData%\Strongthium\host-dossier` folder. Nothing else is installed.

## What's sent where

| To | What |
|---|---|
| The server being looked up | TLS hellos, the port scan, a web request, SMTP as far as `EHLO` |
| `1.1.1.1` and `8.8.8.8` | DNS queries, by default. Public servers show what the rest of the internet sees, and a home or office DNS server can be slow or lose long records. [Settings](settings.md) or `--resolver` change this; leaving it empty uses the computer's own |
| This computer's DNS server | Blocklist queries that the public servers can't make |
| Team Cymru, by DNS | Each address, for its AS, prefix and country |
| IANA, the registries, registrars | The domain or address, for RDAP and WHOIS |
| crt.sh | The domain, for the certificate logs |
| `mta-sts.` of the domain, and where its BIMI record points | A request for the MTA-STS policy, and for the BIMI logo and mark certificate |
| The blocklists, by DNS | Each mail address |
| `api.cloudflare.com` | Your token, only if you've given one |
| `api.github.com` | The question of what the latest version is, only from [About](about.md), `--about` or `--update` |

The DNS servers asked get to know what you look up. The servers you look up see your address, and a port scan may be
noticed: see [Ports](ports.md).

The country comes from the registry, for the block as a whole: where it's registered, not necessarily where the machine
is.

[← The command line](command-line.md) · [Contents](README.md) · [Messages](messages.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
