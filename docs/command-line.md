<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › The command line

# The command line

`host-dossier-cli` does the same lookup as the window, on Windows and Linux, and writes the report as Markdown or JSON.
The window, `host-dossier.exe`, takes a few switches of its own, at the end of this page.

## host-dossier-cli

```
host-dossier-cli <domain or address> [options]

  --json                  everything found, as JSON (otherwise a Markdown report)
  --out <file>            write it to a file rather than the screen
  --only <list>           do only these: registration,dns,tls,ports,web,mail,blocklists,related
  --skip <list>           leave these out, from the same list
  --depth <n>             how many steps to follow related domains (default 2)
  --ports <list>          the ports to scan: 22,80,8000-8010
  --resolver <address>    the DNS server to ask, again for each one; "system" for this computer's
                          (default: 1.1.1.1 and 8.8.8.8)
  --open <file>           look nothing up: read a report saved with --json
  --cache [hours]         use the kept report if it's this recent (default 24), and keep the new one
  --quiet                 say nothing on the way
  --about                 who makes this, and whether there's a newer version (GitHub is asked)
  --update                install the newer version, if there is one: it asks first, unless --yes is given

A Cloudflare API token in the environment variable CLOUDFLARE_API_TOKEN is used for zones it can see.
```

`--help`, `-h` or `/?` prints this. Run with nothing to look up, it prints it too, as an error.

### What to look up

A domain, an IPv4 or IPv6 address, a web address or a mail address, as in the window: see
[The window](the-window.md#looking-something-up). Something else gets "... isn't a domain or an IP address." and
exit code 2.

### The options

| Option | What it does |
|---|---|
| `--json` | Writes everything found as JSON, which the window's **Open** and `--open` read back. Without it, the report is Markdown, laid out like the window's pages |
| `--out <file>` | Writes the report to the file rather than the screen |
| `--only <list>` | Does only the parts listed, separated by commas: `registration`, `dns` (names under the domain), `tls`, `ports`, `web`, `mail`, `blocklists`, `related`. The DNS records are always looked up |
| `--skip <list>` | Does everything but the parts listed, from the same list. `--only` and `--skip` each set all eight parts, so the last one given wins |
| `--depth <n>` | How many steps to follow related domains, 2 by default. `--depth 0` follows none |
| `--ports <list>` | The ports to scan, instead of the 109 common ones: `22,80,8000-8010` |
| `--resolver <address>` | The DNS server to ask. Give it again for each one: `--resolver 9.9.9.9 --resolver 1.1.1.1`. `--resolver system` asks this computer's own. By default, `1.1.1.1` and `8.8.8.8` |
| `--open <file>` | Looks nothing up: reads a report saved with `--json`, and writes it as Markdown, or as JSON with `--json` |
| `--cache [hours]` | If there's a kept report of the target younger than this many hours (24 when no number is given), writes that instead of looking up, and says "From the cache: looked up ... UTC." Otherwise looks it up and keeps the new report. Without `--cache`, nothing is read or kept |
| `--quiet` | Says nothing on the way: only the report is written |
| `--about` | Who makes this and the version, then asks GitHub whether there's a newer one, and offers to install it when someone is there to answer |
| `--update` | Asks GitHub, and installs the newer version if there is one, asking first |
| `--yes`, `-y` | With `--update` (or `--about`): installs without asking |

On the way, each step is written to the error output with the time, such as `14:02:11 Port scan: running` and
`14:02:40 Port scan: done`, and a step that failed with the reason in brackets, so the report itself can be sent to a file
with `>`. **Ctrl+C** stops the lookup, and a stopped lookup isn't kept by `--cache`: next time it would pass for the
whole of it.

The settings of the window aren't used: the command line starts from the same defaults as a new installation, with the
blocklists, DKIM selectors and limits of [Settings](settings.md). A Cloudflare token is taken from the environment
variable `CLOUDFLARE_API_TOKEN`, and only from there.

### Examples

```
host-dossier-cli example.com                       # a Markdown report on the screen
host-dossier-cli example.com --out example.com.md  # the same, in a file
host-dossier-cli 192.0.2.1 --json --out report.json
host-dossier-cli example.com --skip ports --depth 1
host-dossier-cli example.com --only mail,blocklists --resolver system
host-dossier-cli example.com --cache               # the kept report if it's under 24 hours old, and keeps the new one
host-dossier-cli --open report.json                # a saved report as Markdown, or --json
host-dossier-cli --update --yes                    # installs the newer version without asking
```

On Linux, with a token for one run only:

```
CLOUDFLARE_API_TOKEN=... ./host-dossier-cli example.com
```

### About and updating

`--about` prints:

```
Strongthium Host Dossier 1.0.0.2, the command line
Free and open source, under the MIT license: https://github.com/strongthium/host-dossier
```

then what Strongthium Labs does, its other software (Guard, Mail, Chat, Remote, SMS, Work, Registry, DotCF and Convey,
each with its address), and its website, tools and security policy. Then it asks GitHub:

| It says | |
|---|---|
| "You have the latest version." | |
| "This is newer than the latest release, ...." | |
| "Version ... is out. You have .... What's new: ..." | With `--update`, or `--about` with someone there to answer: "Update to ... now? It's checked against the release's checksums first. [y/N]". **y** installs it; anything else doesn't |
| "Updated to ...." | Done: the next run is the new version |

The download is checked against the release's `SHA256SUMS` before anything is replaced. When nobody is there to answer
(the input is redirected), `--update` changes nothing without `--yes`: "--update asks before it changes anything; pass
--yes when nobody is there to answer." When something goes wrong, it says why and where the releases are. The command
line updates only itself, not the window.

### Exit codes

| Code | When |
|---|---|
| 0 | The report was written, or `--about` or `--update` finished, whether or not an update was installed |
| 1 | A report given to `--open` couldn't be read; GitHub couldn't be asked or the update failed; `--update` without `--yes` with nobody to answer; OpenSSL 3 is missing on Linux |
| 2 | An unknown option, an option without its value, a number that isn't one, nothing to look up, or something that isn't a domain or an address |

## The window's switches

`host-dossier.exe` takes these. With none, it opens empty, ready for something to look up.

| Switch | What it does |
|---|---|
| `host-dossier example.com` | Looks it up straight away |
| `--open <file>` | Opens a report saved as JSON, with nothing looked up |
| `--sample` | Shows a made-up report of `example.com`, with nothing looked up. Its addresses, AS numbers and names are those set aside for documentation |
| `--theme light` or `--theme dark` | Light or dark, rather than following Windows |
| `--view <page>` | With `--sample` or `--open`: opens on that page: `overview`, `ownership`, `dns`, `addresses`, `tls`, `ports`, `web`, `mail`, `blocklists`, `cloudflare`, `related` or `steps`; with `--sample`, also `history`, `settings` or `about` |
| `--shot <file.png>` | Saves a picture of the window as it opens, and closes it. The pictures in this manual were taken so, from `--sample` |

For example, `host-dossier --sample --theme dark --view cloudflare` shows the picture on [Cloudflare](cloudflare.md).

[← About](about.md) · [Contents](README.md) · [Your data](your-data.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
