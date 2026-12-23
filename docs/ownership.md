<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › Ownership

# Ownership

Who registered the domain, with whom, and until when; and who holds each block of addresses it runs on.

![Ownership](ownership.png)

## The domain's registration

The heading is the domain, and under it where the registration came from: RDAP, the registries' own structured
answer, and WHOIS, followed from the registry to the registrar. For an address, this is the domain found behind it.

Findings come first when there are any: a domain that has expired or expires within 30 days, one registered less than 60
days ago, and a status that keeps it out of the DNS (`hold`) or on its way to being deleted (`redemption`,
`pendingDelete`).

| | |
|---|---|
| **Registrar** | Who the domain is registered with |
| **Registrar's IANA number** | The registrar's number at IANA |
| **Registrar's website** | |
| **Registered** | When it was first registered |
| **Changed** | When the registration last changed |
| **Expires** | When it runs out, unless it's renewed |
| **DNSSEC at the registry** | **Signed** or **Not signed**, as the registry has it |
| **Abuse contact** | The registrar's abuse e-mail and phone |
| **Status** | The registry's status codes, such as `client transfer prohibited` |

Under them:

| | |
|---|---|
| **Name servers at the registry** | Each **Name server** the registry has for the domain, and the **Service** it belongs to, when it's a known one |
| **Contacts** | **Role**, **Name**, **Organization**, **Email**, **Phone** and **Address** of each contact. Most registries now hide these, and show "redacted" |
| **WHOIS from ...** | Each WHOIS server's answer, as it came. Click the title to open it |

"No registration was found." when there's none to show. "Neither RDAP nor WHOIS had anything for this domain." under
the heading means both were asked and neither knew it.

## Who holds the address blocks

From the regional internet registries' RDAP: one row for each network the domain's own addresses are in.

| | |
|---|---|
| **Network** | The network's name or handle at the registry |
| **Range** | The block of addresses it covers |
| **Organization** | Who holds it |
| **Country** | Where the block is registered, with its flag |
| **Abuse contact** | Where to report abuse from it |
| **Registered** | When the block was registered |
| **For** | The address of this report that's in it. Click it to look the address up |

Then **WHOIS for ...**: when an address was looked up, the WHOIS answer for it, from the registry that holds it.

## Using it

- To report abuse from a site or a server: the **Abuse contact** of the address block is the network's; the one in the
  registration is the registrar's, for the domain itself.
- When the contacts are redacted, the organization is sometimes still shown, and [Overview](overview.md) gives it as
  **Registrant**. Otherwise the addresses, mail hosts and [Related](related.md) domains say more about who's behind it.

[← Overview](overview.md) · [Contents](README.md) · [DNS](dns.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
