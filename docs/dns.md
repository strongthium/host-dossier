<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › DNS

# DNS

Every record found for the name, what DNSSEC and CAA say, and the names found under the domain. The number beside
**DNS** down the side is how many records there are.

![DNS](dns.png)

## At the top

| | |
|---|---|
| **Asked through** | The DNS servers that were asked: `1.1.1.1` and `8.8.8.8` by default, or this computer's own. [Settings](settings.md) and `--resolver` change it |
| **DNS service** | Who runs the name servers, when they're a known service |

Then the findings:

| Finding | What it means |
|---|---|
| "... has only one name server: if it fails, the domain disappears." | A warning: a domain should have at least two |
| "The zone is signed with DNSSEC, and the resolver checked it." | Good. "(the resolver in use doesn't check signatures)" when the servers asked don't check them |
| "The zone isn't signed with DNSSEC." | Information |
| "CAA records limit who may issue certificates." | Good |
| "No CAA records: any certificate authority may issue for the domain." | Information |
| "The zone has a wildcard: every name under it answers (...)." | Every name under the domain gets these addresses, so the names found under it are only those that answer differently |

## Records

A, AAAA, CNAME, NS, SOA, MX, TXT, CAA, DS, DNSKEY, SRV, NAPTR, TLSA, SSHFP, URI, HTTPS and SVCB, for the name looked up
and for the domain it's registered under. They're sorted by name, then in that order of type.

| | |
|---|---|
| **Name** | The name the record is on |
| **Type** | The record type |
| **TTL** | How many seconds it may be kept by those who ask |
| **Value** | What it says. The addresses and names of A, AAAA, CNAME and NS records are links that look them up |

"No records." when there are none. "Queries that failed: ..." under the table lists the questions that got no proper
answer, such as a server that timed out.

## Names under the domain

Common names that answered (such as `www` and `mail`), names in the public certificate logs (crt.sh) that still
resolve, and, with a Cloudflare token, the names in the Cloudflare zone.

| | |
|---|---|
| **Name** | The name. Click it to look it up |
| **Found by** | **Common name**, **Certificate log** or **Cloudflare** |
| **Addresses** | Up to four of its addresses |
| **Service** | Who those addresses belong to |

"None found." when there are none. A note under the table says when the certificate logs couldn't be asked.
**Names under the domain** and **Certificate logs** in [Settings](settings.md) turn these off; `--skip dns` does on the
command line.

## Using it

- To see what a name points to: the **Value** of its A, AAAA and CNAME records, and their **Service** on
  [Addresses](addresses.md).
- To find forgotten names, such as an old server still in DNS: **Names under the domain**, especially those found by
  certificate log.
- Right-click the table and **Copy the table** to take the records elsewhere.

[← Ownership](ownership.md) · [Contents](README.md) · [Addresses](addresses.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
