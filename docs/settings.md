<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › Settings

# Settings

What a lookup does and how far it goes, Cloudflare tokens, the blocklists, the ports, the DKIM selectors and the DNS
servers. **Settings** is at the bottom of the side. Each change is saved as it's made, a tick at once and a number or a
list when you leave its box, and the next lookup goes by it. These are the window's settings: the command line has its
own options instead (see [The command line](command-line.md)).

![Settings](settings.png)

## What a lookup does

| | Default |
|---|---|
| **Registration: RDAP and WHOIS** | On |
| **Names under the domain: common names and DNS answers** | On |
| **Certificate logs: ask crt.sh for names under the domain** | On |
| **TLS: test protocols, ciphers and certificates** | On |
| **Port scan: connect to each port in the list below** | On |
| **Web server: fetch the site's front page and its headers** | On |
| **Mail: MX, SPF, DKIM, DMARC, BIMI, MTA-STS, DANE and connecting to port 25** | On |
| **Blocklists: check mail addresses against the lists below** | On |
| **Follow related domains: name servers, mail hosts, names on certificates** | On |
| **Also scan the ports of content networks' addresses** | Off: their ports answer for the network, not the site |

The DNS records themselves are always looked up. "Only scan servers you have permission to scan: on some networks an
unrequested port scan is against the terms of service, and in some places against the law." See [Ports](ports.md).

## How far to go

| | Default | Range |
|---|---|---|
| **Steps to follow related domains** | 2 | 0 to 5 |
| **Related domains to look at, at most** | 40 | 0 to 500 |
| **Addresses of a name to test TLS on** | 2 | 0 to 16 |
| **Addresses to scan the ports of** | 8 | 0 to 64 |
| **SPF networks up to this size get every address looked up: AS, country, reverse name** | 1024 | 1 to 65536 |
| **Addresses to get reverse names for in a bigger network (its AS and country come from its routes)** | 8 | 1 to 4096 |
| **SPF addresses to look up, in all** | 4096 | 1 to 1000000 |
| **SPF addresses to check against blocklists, in all (many queries each)** | 400 | 0 to 100000 |

A number outside the range is set to the nearest end of it; something that isn't a number goes back to what it was.

## History and cache

"The last report of each lookup is kept on this computer, including the real addresses behind Cloudflare if a token
showed them. Tokens never are."

| | Default |
|---|---|
| **Keep reports** | On |
| **Show a kept report rather than looking up again for this many hours (0 always looks up)** | 24, up to 87600 |

See [History](history.md).

## Cloudflare

"With an API token of yours (Zone Read and DNS Read are enough), a lookup of a zone it can see reads the records as
they're stored, and shows the real addresses behind Cloudflare. Tokens are encrypted for this Windows user, and go only
to api.cloudflare.com."

Each token added is a line with its name and **Remove**. To add one, type a name in the first box ("My account" to
start with), paste the token in the second and click **Test and add**. Cloudflare is asked at once:

| | |
|---|---|
| "Asking Cloudflare…" | While it's asked |
| "Added. It can see ... zones: ..." | It works; the first eight zones are listed |
| "Added, but this token can't see any zones: it needs Zone Read." | It was added, but won't find anything |
| "Not added: ..." | Cloudflare refused it, or couldn't be reached |

A token encrypted by another Windows user, or on another PC, shows as "...: can't be read on this PC, enter it again".
See [Cloudflare](cloudflare.md).

## Blocklists

"Which DNS blocklists to check. Each is tried on its test addresses first, and left out if it can't be believed. Some
refuse public resolvers."

Each list has a tick to use it, its name and zone, and **Remove**; hover over one for a note about it. To add a list,
type its zone (such as `bl.example.org`) and a name, and click **Add a list**; without a name, the zone is its name.
The lists to start with:

| List | Zone | |
|---|---|---|
| Spamhaus ZEN | `zen.spamhaus.org` | Refuses queries from public resolvers such as 8.8.8.8 and 1.1.1.1 |
| SpamCop | `bl.spamcop.net` | |
| Barracuda | `b.barracudacentral.org` | Needs the resolver's address registered with Barracuda |
| UCEPROTECT level 1 | `dnsbl-1.uceprotect.net` | |
| UCEPROTECT level 2 | `dnsbl-2.uceprotect.net` | Off: lists whole networks, so a listing may have nothing to do with this address |
| PSBL | `psbl.surriel.com` | |
| DroneBL | `dnsbl.dronebl.org` | |
| Mailspike | `bl.mailspike.net` | |
| LashBack | `ubl.unsubscore.com` | Off: doesn't answer for its test address, so a clean result can't be told from a list out of service |
| s5h | `all.s5h.net` | |
| SPFBL | `dnsbl.spfbl.net` | |
| InterServer | `rbl.interserver.net` | |
| blocklist.de | `bl.blocklist.de` | |
| SpamRATS Spam | `spam.spamrats.com` | |
| SpamRATS Dyna | `dyna.spamrats.com` | |
| SpamRATS NoPtr | `noptr.spamrats.com` | |

For Spamhaus through their free Data Query Service, add the zone they give you. See [Blocklists](blocklists.md).

## Ports to scan

The ports, separated by commas or spaces; a range is written `8000-8010`. 109 common ports to start with.

## DKIM selectors to try

The selectors to try when looking for DKIM keys, separated by commas or spaces. About 60 common ones to start with; add
the ones you know a domain uses.

## DNS servers

"Addresses of the DNS servers to ask, separated by commas. Public ones by default, so that you see what the rest of
the internet sees: they get to know what you look up. Empty means this computer's own, which is also what blocklists
fall back on when they refuse public servers."

`1.1.1.1, 8.8.8.8` to start with. Only addresses are kept: a name typed here is left out.

At the foot of the page: where the data comes from. Registrable domains come from the Public Suffix List, networks and
countries from Team Cymru's IP-to-ASN service, and the flags are Flagpedia's.

[← History](history.md) · [Contents](README.md) · [About](about.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
