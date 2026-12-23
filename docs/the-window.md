<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › The window

# The window

The window is laid out like Windows' own Settings: the report's pages down the side, the page beside them, and the box
to look something up above it. It follows Windows' light or dark mode and accent colour.

![The window, on the sample's Overview](overview.png)

## Looking something up

Type in the box at the top and press **Enter**, or click **Look up**. The box takes:

| What you type | What's looked up |
|---|---|
| A domain, such as `example.com` or `www.example.com` | That name. Its registration and mail are looked up for the domain it's registered under |
| An IPv4 or IPv6 address, with or without brackets | That address, then the domain behind it, from its reverse name or its certificate |
| A web address, such as `https://example.com:8443/page` | The name in it: the scheme, port, path and anything after `?` or `#` are left off |
| A mail address, such as `someone@example.com` | The domain after the `@` |

Anything else gets "... isn't a domain or an IP address." on the status line, and nothing is looked up.

While a lookup runs, **Look up** becomes **Stop**, a bar moves beside the status line, and the pages fill in as things
are found, redrawn twice a second at most, at the place you've scrolled to. **Stop** ends it: what was found so far stays
on the screen, but a stopped report isn't kept in [History](history.md).

If the same thing was looked up in the last 24 hours, the kept report is shown straight away, and the status line says
how old it is. **Look up again** brings it up to date, as does asking again for what's on the screen. Settings change
the 24 hours.

## The top of the window

| | |
|---|---|
| **←** | Back to the report that was on the screen before this one: after looking up something else, clicking a name in a report, or opening a report from History or a file. It's greyed out when there's nothing to go back to |
| The box | A domain or an IP address, as above |
| **Look up** / **Stop** | Starts a lookup of what's in the box, or stops the one running |
| **Save report** | Saves the report on the screen, as JSON to open again or as Markdown to read: see [History](history.md#saving-and-opening-reports) |
| **Open** | Opens a report saved as JSON, with nothing looked up |
| Status line | What's happening: "Looking at: ..." and the steps running, "Finished in 47 seconds.", or where a report came from ("From the cache", "From the history", "Opened from ...") and how long ago it was looked up |
| **Look up again** | Beside the status line, when the report came from the cache, History or a file: looks it up afresh |

When the program starts with nothing to show, the page says what it does, and lists up to eight reports **Looked up
before**; click one to open it.

## The pages down the side

The report's pages, in this order: [Overview](overview.md), [Ownership](ownership.md), [DNS](dns.md),
[Addresses](addresses.md), [TLS](tls.md), [Ports](ports.md), [Web](web.md), [Mail](mail.md),
[Blocklists](blocklists.md), [Cloudflare](cloudflare.md) (only with a Cloudflare token), [Related](related.md) and
[Steps](steps.md). At the bottom, [History](history.md), [Settings](settings.md) and [About](about.md).

Beside a page's name:

| | |
|---|---|
| A number | How many there are: DNS records, addresses, open ports, addresses listed for abuse, related domains |
| A grade | On TLS, the grade of the first test on the page (port 443 comes first) |
| A dot | Something on the page is a warning or a problem |

## What's on a page

Each page is made of the same few parts:

| | |
|---|---|
| Facts | Labels on the left, what was found on the right |
| Findings | One line each, with a mark for how it stands: a tick for what's right, an **i** for information, and caution and critical colours for what's worth a look, a warning or a problem. Hover over one to see which part of the report it comes from |
| Tables | One row a thing. A table of more than 500 rows shows the first 500 and a **Show all ... rows** button |
| Raw text | WHOIS answers and response headers, folded away under their title. Click the title to open it, and again to close it |

Underlined names and addresses are links: click one to look it up in turn. **←** comes back to the report you were on.
Web addresses that are links, such as a BIMI logo, open in your browser.

## Mouse and keys

| | |
|---|---|
| **Enter** in the box | Looks it up |
| Mouse wheel | Scrolls the page, wherever the mouse is. A long WHOIS answer scrolls on its own while it can |
| **Shift** + mouse wheel over a table | Moves a wide table sideways |
| Right-click a value or a finding | **Copy**, to copy its text |
| Right-click a table | **Copy the table**, to copy every row, tab-separated, ready to paste into a spreadsheet |

[← Installing and updating](installing.md) · [Contents](README.md) · [Overview](overview.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
