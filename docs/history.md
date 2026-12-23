<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › History

# History

The last report of everything looked up, kept on this computer, and reports saved as files. **History** is at the
bottom of the side.

There's no picture of this page: on any computer it lists that computer's own lookups.

## The page

"The last report of everything looked up. Click one to open it as it was, with nothing looked up again."

| | |
|---|---|
| **Open a saved report…** | Opens a report saved as JSON, the same as **Open** at the top |
| **Clear the history** | Deletes every kept report, after asking: "Delete the ... kept reports?" It's there only when there are some |
| The list | Each target, latest first, with when it was looked up: "3 hours ago (2026-11-19 09:12)". Click a name to open its report |
| **Remove** | Deletes that one report |

"Nothing yet: reports are kept here as lookups finish." when there are none. The page shown when the program starts
lists the eight latest as **Looked up before**.

## How reports are kept

- A report is kept when its lookup finishes. A lookup that was stopped isn't kept: next time it would pass for the whole
  of it.
- One report is kept for each target, the latest, and 500 targets at most; the oldest go first.
- Looking something up again within 24 hours shows the kept report straight away, and the status line says how old it
  is; **Look up again** brings it up to date, as does asking again for what's on the screen.
- A report opened from History is shown as it was, with nothing looked up. **←** goes back to the one before.

[Settings](settings.md), under **History and cache**, change the 24 hours (0 always looks up), or stop reports being
kept (**Keep reports**). Kept reports include the real addresses behind Cloudflare, if a token showed them; tokens never
are. Where they're kept is in [Your data](your-data.md).

## Saving and opening reports

**Save report**, at the top of the window, saves the report on the screen. The file is named after the target and the
date, such as `example.com-2026-11-19.json`, and comes in two kinds:

| | |
|---|---|
| **Report that can be opened again (\*.json)** | Everything found. **Open** reads it back, with every page as it was and nothing looked up |
| **Markdown, to read or share (\*.md)** | The pages as text, laid out like the window: headings, findings, facts and tables |

When the report holds Cloudflare records, it asks first: "This report holds your Cloudflare records, with the real
addresses behind Cloudflare. Save it anyway?"

**Open** reads a report saved as JSON, from the window or from `host-dossier-cli --json`. The status line says "Opened
from ..." and how long ago it was looked up. A file that isn't one gets "This file isn't a host-dossier report saved as
JSON."

To open one from the command line or a shortcut: `host-dossier --open report.json`.

[← Steps](steps.md) · [Contents](README.md) · [Settings](settings.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
