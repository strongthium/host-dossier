<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › Blocklists

# Blocklists

Every mail address of the domain checked against the DNS blocklists (RBL, DNSBL) you choose: its mail hosts' addresses,
and the addresses its SPF record allows to send. For an IP address, that address. The number beside **Blocklists** down
the side is how many addresses are listed for abuse.

![Blocklists](blocklists.png)

## Before an address is checked

A list is tried on its test addresses before it's believed (RFC 5782): one that's out of service can answer "listed"
for everything, and one that refuses your DNS server answers with a code that looks like a listing. Lists that fail
this are left out, and say why under **The lists**.

Many lists refuse the big public DNS servers, so each list is asked through whichever works: the DNS servers in
[Settings](settings.md) first, then the computer's own. **Spamhaus** refuses both if your own DNS server forwards to a
public one. It then needs a DNS server that does its own resolving, or their free
[Data Query Service](https://www.spamhaus.com/product/data-query-service/), whose zone can be added in Settings.

All blocklist checks together get 60 seconds; what doesn't answer in time is reported. Up to 400 of the SPF record's
addresses are checked (**SPF addresses to check against blocklists** in Settings), and the findings say how many weren't.

## Findings

One for each list an address is on, since a big provider's networks can be on one many times over:

| | |
|---|---|
| A warning | An address known to be used for mail is listed for abuse: "203.0.113.25 is on bl.example.org: Listed for sending spam." |
| A notice | Only addresses taken as a sample of a big network are listed ("Only sampled addresses, which may never have sent mail."), or the listing is only a policy, such as Spamhaus' PBL or SPFBL's "no mail service here". A policy listing isn't counted as abuse |

And when a list couldn't be used ("1 of 3 lists couldn't be used and are left out: ..."), when lists ran out of time,
and when some SPF addresses weren't checked because of the limit.

## Addresses checked

The caption says how many addresses were checked and how many are on at least one list. Listed ones come first.

| | |
|---|---|
| **Address** | The address. Click it to look it up |
| **Service** | Who it belongs to |
| **Country** | Where its network is registered, with its flag |
| **Why it's here** | Where it came from, such as `Mail host mail.example.com` or `SPF 198.51.100.6/31` |
| **Listed on** | The lists it's on, or **None** |
| **Clean on** | How many lists said it isn't listed |
| **Failed** | How many lists gave no proper answer for it, or refused |

## The lists

Each is tried on its test addresses first. Which lists are asked is in Settings.

| | |
|---|---|
| **List** | Its name |
| **Zone** | The DNS zone it's asked at |
| **Usable** | **Yes**, or **No** when it failed its test and was left out |
| **How it answered** | What its test said, such as "Answering properly." or why it can't be believed |

"No addresses were checked." when there was nothing to check, or **Blocklists** is off in Settings (`--skip blocklists`
on the command line).

## Using it

- Why mail from a domain is refused: an address with a warning here, then the list's own site for how to be removed.
- The **Blocklists** column of the SPF record on [Mail](mail.md) shows the same results beside each address.
- To ask more lists or fewer, tick or add them under **Blocklists** in [Settings](settings.md).

[← Mail](mail.md) · [Contents](README.md) · [Cloudflare](cloudflare.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
