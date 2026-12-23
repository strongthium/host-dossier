<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › About

# About

Who makes host-dossier, which version this is, and whether there's a newer one. **About** is at the very bottom of the
side.

![About](about.png)

## This program

**Strongthium Host Dossier**, its version, and a line on what it does: free and open source, under the MIT license.

Under it, whether there's a newer version. GitHub is asked when About is first opened, and again when it's opened an hour
or more after it last asked; at no other time.

| What it says | What it means |
|---|---|
| "Asking GitHub for the latest version…" | It's asking |
| "You have the latest version." | Nothing to do |
| "Version ... is out. You have ...." | A newer version is out: **Update to ... and restart** installs it, **What's new** opens the release's page |
| "This is newer than the latest release, ...." | A build newer than any release |
| "Couldn't ask GitHub for the latest version" | With the reason under it, such as "GitHub took too long to answer." |
| "Not checked" | In the sample (`--sample`), GitHub isn't asked |
| "Downloading version ...…", then "Starting version ...…" | An update is being installed |
| "The update wasn't installed" | With the reason, and "You can download it from the release's page instead: What's new." |

| | |
|---|---|
| **Update to ... and restart** | Downloads the new version from GitHub, checks it against the release's `SHA256SUMS`, replaces the program and starts it again. A bar shows the download |
| **What's new** | Opens the release's page in your browser |
| **Check again** | Asks GitHub again |

If the update can't be installed, the program stays as it was. When the
program's folder needs an administrator to change it, it says so: download the release from **What's new** and replace
the file yourself, or move the program to a folder of your own. Settings and kept reports are in their own folder, and
stay as they are.

The checksums come with the release, so they catch a damaged download, not a tampered release. `api.github.com` sees
that the question came from your address, and which program and version asked.

## What we do, and more from Strongthium

![About, further down](about-more.png)

**What we do** says what Strongthium Labs makes, with links to strongthium.com, About us and all the free tools.

**More from Strongthium** lists its other software, each with a free edition and no time limit: Strongthium Guard, Mail,
Chat, Remote, SMS, Work, Registry, DotCF and Convey. Each name is a link to its page on strongthium.com.

At the foot: **Source code**, **License**, **Report a vulnerability**, and Strongthium on Dev.to, X, YouTube and Bluesky.
The banner at the top links to strongthium.com.

## On the command line

`host-dossier-cli --about` prints the same, then asks GitHub; `--update` installs a newer version. See
[The command line](command-line.md).

[← Settings](settings.md) · [Contents](README.md) · [The command line](command-line.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
