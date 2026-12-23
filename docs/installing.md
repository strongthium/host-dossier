<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › Installing and updating

# Installing and updating

host-dossier is three programs, each one file with nothing to install: a window for Windows 10 and 11, and a command
line for Windows and for Linux. They do the same lookup and make the same report.

## The files

Download a zip from [Releases](https://github.com/strongthium/host-dossier/releases/latest), or take a file straight
from [`public/`](../public), which always holds the latest build.

| File | What it is | Needs |
|---|---|---|
| `host-dossier.exe` | The window, for Windows 10 and 11 | The [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0) or a later one |
| `host-dossier-cli.exe` | The command line, for Windows | The .NET 10 Runtime or a later one |
| `host-dossier-cli` | The command line, for Linux (x64) | The .NET 10 Runtime or a later one, and OpenSSL 3 |

Each release has three zips and a `SHA256SUMS` file with the checksum of each:

| Zip | Holds |
|---|---|
| `host-dossier-<version>-win-x64-needs-dotnet.zip` | `host-dossier.exe` |
| `host-dossier-<version>-cli-win-x64-needs-dotnet.zip` | `host-dossier-cli.exe` |
| `host-dossier-<version>-cli-linux-x64-needs-dotnet.zip` | `host-dossier-cli` |

Put the file wherever you like. A folder you can change without an administrator, such as one in your own user folder,
lets it update itself.

## Linux and OpenSSL

On Linux, .NET uses OpenSSL 3 for TLS. Fedora 45 and later come with OpenSSL 4, which .NET can't use yet. Without
OpenSSL 3, `host-dossier-cli` says so and stops before it does anything:

```
This needs OpenSSL 3 (libssl.so.3), which .NET uses for TLS, and it isn't installed.
Fedora 45 and later come with OpenSSL 4, which .NET can't use yet. Install OpenSSL 3 beside it:
  sudo dnf install openssl3-libs
Fedora's own .NET (sudo dnf install dotnet-runtime-10.0) brings it with it.
```

OpenSSL 1.1 (`libssl.so.1.1`) is accepted too.

## The first lookup

Start `host-dossier.exe`, type a domain or an IP address in the box at the top and press **Enter**. The pages down the
side fill in as things are found, and the status line under the box says what it's doing. On the command line:

```
host-dossier-cli example.com
```

A lookup connects to the server it looks up, and scans its common ports. Only scan servers you may: see
[Ports](ports.md), and **Port scan** in [Settings](settings.md).

## Updating

Each program updates itself, from the releases on GitHub. The window and the command line are separate programs, and
each updates only itself.

- **The window:** open [About](about.md). It asks GitHub whether there's a newer version, and if there is, **Update to
  ... and restart** downloads it, checks it, replaces the program and starts it again.
- **The command line:** `host-dossier-cli --update` does the same, and asks first unless `--yes` is given.
  `host-dossier-cli --about` only says whether there's a newer version, and offers it when someone is there to answer.
  See [The command line](command-line.md).

The download is checked against the release's `SHA256SUMS` before anything is replaced. The checksums come with the
release, so they catch a damaged download, not a tampered release. Settings and kept reports are in their own folder
([Your data](your-data.md)), and an update leaves them as they are.

If the program's folder needs an administrator to change it, the update says so and changes nothing. Download the new
version from the release's page instead (**What's new** on the About page), and replace the file yourself.

GitHub is asked only when About is opened (and when it's opened again an hour or more after it last asked), when
**Check again** is pressed, and by `--about` and `--update`. `api.github.com` sees that the question came from your address, and which program and
version asked.

[Contents](README.md) · [The window](the-window.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
