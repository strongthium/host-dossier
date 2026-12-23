<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › Mail

# Mail

How the domain's mail is set up: where it's received, who may send it, and how it's signed and protected. A subdomain
with mail settings of its own is judged on them; otherwise those of the domain it's registered under are what's in
effect, and the page says "These are the settings of ...". An address is judged on the mail of the domain found behind
it.

![Mail](mail.png)

## Where mail is received

The heading has the mail service the MX records lead to, when it's a known one. Findings say when the domain has no MX
records ("mail for it goes to its A record, if it has one") or a null MX ("says it receives no mail at all").

| | |
|---|---|
| **Pref.** | The MX preference: lower is tried first |
| **Mail host** | The host's name. Click it to look it up |
| **Service** | The mail service it belongs to, when it's a known one |
| **Addresses** | Up to three of its addresses |
| **Says** | What it says on port 25 when connected to, as far as `EHLO`, or why it didn't answer |
| **STARTTLS** | Whether it offers STARTTLS. **No** is a warning: mail to it travels unencrypted |
| **TLS grade** | The grade of its STARTTLS, from the quick test on [TLS](tls.md) |

"A mail host that didn't answer may only be out of reach from here: many internet providers block outgoing connections
to port 25." Up to ten mail hosts are looked at; each is connected to at its first address.

**DANE (TLSA records)**, when the mail hosts have them: **Name**, **Usage**, **Selector**, **Matching**, **Data**, and
**Matches the certificate**: **Yes**, **No** (a problem: DANE senders will refuse to deliver), or **Not compared**.

## SPF: who may send

SPF is read by RFC 7208 and resolved all the way down: every `include` and `redirect`, every `a` and `mx` to its
addresses, into the list of networks allowed to send. Qualifiers carry through, so `-ip4:` is listed but not allowed. It
counts the ten-lookup limit and void lookups, and carries on past them to show what the record lists. `ptr`, `exists`
and macros that depend on the sender have no list to show, and are reported as such.

| | |
|---|---|
| Findings | Such as more than one SPF record, a term that isn't valid, an `include` that includes itself, `ptr`, how many of the 10 DNS lookups it takes, and how it ends (`-all`, `~all`...) |
| **Record** | The record as published |
| **Comes to** | The services its networks belong to |

### The record, resolved

The record as a tree, term by term, down to each address. The caption says how many DNS lookups it took.

| | |
|---|---|
| **Term or address** | A term of the record, indented under the one it came from, or a network or address it comes to. Terms that name a domain (`include`, `redirect`, `a`, `mx`) and addresses are links |
| **If it matches** | **Pass**, **Fail**, **Soft fail** or **Neutral**: what a sender matching the term gets |
| **Comes to** | How many addresses a network holds (and how many were looked at), "Routed part", "Listed above" for a network already shown, or what's wrong with the term |
| **Service**, **AS**, **Country** | Who the address or network belongs to |
| **Reverse name** | The address's reverse name, "(doesn't lead back)" when it doesn't resolve to the address again, or **None** |
| **Blocklists** | The lists the address is on, **Clean**, or **Not checked** when it was beyond the limit of addresses checked |

A network of up to 1,024 addresses is listed whole. A network too big for that (a mail provider's are often `/16`, and
IPv6 ones are vast) gets the AS and country of all of it, by walking the prefixes it's routed as, and reverse names for
a sample of 8 addresses spread across it.

### Networks allowed to send

Every network the record comes to, each once, allowed ones first:

| | |
|---|---|
| **Network** | The network or address |
| **Addresses** | How many addresses it holds, or **Not allowed** for a network under `-`, `~` or `?`, which gives no pass |
| **Service**, **AS**, **Country** | Who holds it; more than one country is "and ... more" |
| **Reverse names** | Up to two, then how many more |
| **Blocklists** | "... of ... listed", or "... clean" |
| **Looked at** | **All**, or how many of how many when it was sampled |
| **From** | Where in the record it comes from, such as `example.com › include:_spf.example.net › ip6:...` |

In all, 4,096 SPF addresses get looked up and 400 get checked against the blocklists: the domain's own networks first,
then the smallest. Reverse lookups of SPF's addresses get 90 seconds in all, and an address that ran out of time says so.
All of these are in [Settings](settings.md), at the cost of time and of queries the lists may object to.

## DKIM

DKIM keys can't be listed: the DNS has no way to ask. About 60 common selectors are tried (the caption says how many),
and **DKIM selectors to try** in Settings can add more. Finding none doesn't mean there are none.

| | |
|---|---|
| **Selector** | The selector the key was found at |
| **Service** | The service it belongs to, when it's known |
| **Key** | The key type, such as `rsa`, or **Revoked** for an empty key |
| **Bits** | The key's size |
| **Testing** | **Yes** when the record says it's in testing (`t=y`) |
| **Name** | Where the key is published |

An RSA key under 2,048 bits is a notice, and under 1,024 bits a problem, since verifiers must refuse it (RFC 8301). A
key in testing is a notice: receivers may ignore failures.

## DMARC

| | |
|---|---|
| **Record at** | Where the record was found: `_dmarc.` of the domain, or of the domain it's registered under |
| **Record** | The record as published |
| **Policy** | `none`, `quarantine` or `reject`: what receivers should do with mail that fails |
| **For subdomains** | The `sp=` policy, or "The same (...)" |
| **Applies to** | The percentage of mail the policy applies to |
| **Alignment** | Whether DKIM and SPF must match the sender's domain exactly (strict) or only its registered domain (relaxed) |
| **Aggregate reports to**, **Failure reports to** | Where reports are sent |

No DMARC record is a warning, and more than one is a problem: receivers then ignore them all. Reports sent to another
domain that hasn't published its agreement to receive them may not be sent, and that's a notice.

## BIMI

The record, the DMARC policy it needs, the logo against the SVG Tiny PS rules, and a mark certificate's kind (VMC or
CMC), domain, dates and chain, and that the logo inside the certificate is the one published. Mark certificates' roots
aren't in Windows' store, so the chain is followed up to its root and that root is checked against the known issuers by
name.

| | |
|---|---|
| **Record at**, **Record** | Where the record is, and what it says |
| **Logo** | The logo's address. Click it to open it in your browser |
| **Fits SVG Tiny PS** | Whether the logo follows the profile BIMI requires |
| **Certificate** | The mark certificate's address |
| **Kind**, **Mark** | The kind of certificate, and the kind of mark it's for |
| **Certificate valid** | Whether it's marked for BIMI, in date, for this domain, and in the public certificate logs |
| **Chain** | What the chain comes to |
| **Same logo in the certificate** | Whether the logo in the certificate is the one published |

Then the certificate's chain: **Certificate**, **Issued by**, **Until** and **Names**. "No BIMI record." when there's
none.

## MTA-STS and TLS reporting

| | |
|---|---|
| **Record** | The `_mta-sts` record |
| **Mode** | `enforce`, `testing` or `none`, from the policy |
| **Mail hosts in the policy** | The `mx:` lines of the policy |
| **Kept by senders for** | The policy's `max_age`, in days |
| **TLS-RPT** | The `_smtp._tls` record: where reports of failed TLS connections go |

## Using it

- Whether a domain can be forged: DMARC with `quarantine` or `reject`, and an SPF record ending in `-all`.
- Whether a sending service is allowed: find it in **Networks allowed to send**, or in **Comes to**.
- Why mail is refused: the **Blocklists** column, and the [Blocklists](blocklists.md) page.
- **Mail** in [Settings](settings.md) turns all of this off; `--skip mail` does on the command line.

[← Web](web.md) · [Contents](README.md) · [Blocklists](blocklists.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
