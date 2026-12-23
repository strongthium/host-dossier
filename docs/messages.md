<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › Messages

# Messages

What host-dossier can say when something goes wrong or can't be done, and what to do about it. Findings about what was
looked up, such as an expired certificate, are on the pages they belong to; these are about the program itself.

## Looking something up

| Message | What to do |
|---|---|
| "Enter a domain or an IP address." | The box was empty |
| "... isn't a domain or an IP address." | A domain needs at least one dot. Web and mail addresses are fine: the name is taken out of them |
| "Finished in ... seconds. ... steps failed: see Steps." | Some parts of the lookup didn't work. [Steps](steps.md) says which and why; what the other steps found is there |
| "From the cache: looked up ...." | A report kept from the last 24 hours. **Look up again** brings it up to date |
| "... It couldn't be kept: ..." | The report is on the screen, but couldn't be written to the history folder |
| "The report of ... can't be read." | A kept report in History is damaged or unreadable. **Remove** it and look the target up again |
| "A mail host that didn't answer may only be out of reach from here: many internet providers block outgoing connections to port 25." | Try from a server, or a network that allows port 25 out |
| "... only has IPv6 addresses, and this computer has no IPv6 connection: its TLS couldn't be tested." | Run it from a computer with IPv6 |
| "Not scanned: this computer has no IPv6 connection." | The same, for a port scan |
| "Not scanned: it's a ... address, so its ports answer for ..., not this site. Settings can turn this on." | On purpose: see [Ports](ports.md) |
| "... more related domains weren't looked at: the limit is ..., and Settings can raise it." | **Related domains to look at, at most** in [Settings](settings.md) |
| "... of ... SPF addresses weren't checked against the blocklists: the limit is ..., and Settings can raise it." | **SPF addresses to check against blocklists, in all** in Settings |
| "Some lists didn't answer for ... addresses: they ran out of time." | The blocklists get 60 seconds in all. Try again, or ask fewer lists |
| "... of ... lists couldn't be used and are left out: ...." | Those lists failed their test: see **The lists** on [Blocklists](blocklists.md). Spamhaus needs a DNS server that does its own resolving |
| "The certificate logs (crt.sh) couldn't be read: ..." or "... answered ...." | crt.sh didn't answer properly. The names found by common name are still there; try again later for the rest |
| "No Cloudflare token here can see ..., so only the public DNS was used." | The tokens in Settings can't see this zone: add one for the account it's in |

## Files

| Message | What to do |
|---|---|
| "This file isn't a host-dossier report saved as JSON." | **Open** and `--open` only read reports saved as JSON. A Markdown report is for reading |
| "This report holds your Cloudflare records, with the real addresses behind Cloudflare. Save it anyway?" | **Yes** saves it as it is. Keep such a file to yourself |
| "Delete the ... kept reports?" | From **Clear the history**: **Yes** deletes them, and it can't be undone |
| A message titled **Save report**, **Open a report** or **Settings**, with the system's reason | The file or folder couldn't be written or read, such as one that's in use or that you may not change |

## Cloudflare tokens

| Message | What to do |
|---|---|
| "Added, but this token can't see any zones: it needs Zone Read." | Give the token **Zone Read** at Cloudflare, or make a new one |
| "Not added: ..." | Cloudflare refused the token, or couldn't be reached. Check that it was pasted whole |
| "...: can't be read on this PC, enter it again" | The token was encrypted by another Windows user or on another PC: **Remove** it and add it again |

## Updating

| Message | What to do |
|---|---|
| "Couldn't ask GitHub for the latest version" | With the reason under it. **Check again** later |
| "GitHub took too long to answer." | Check the connection, and try again |
| "GitHub has had too many questions from this address for now. Try again in an hour." | GitHub limits how often an address may ask |
| "GitHub's answer couldn't be read." | Try again later, or download from the releases page |
| "This program can't be replaced from here: ... needs an administrator to change it." | Download the release yourself (**What's new**), or keep the program in a folder of your own |
| "The download of ... doesn't match the release's SHA256SUMS, so nothing was changed." | The download was damaged. Try again |
| "The release has no ...." or "The release has no SHA256SUMS to check it against." | That release can't be installed from the program: download it from its page |
| "--update asks before it changes anything; pass --yes when nobody is there to answer." | On the command line, from a script: add `--yes` |

## The command line

| Message | What to do |
|---|---|
| "Unknown option: ..." | See `host-dossier-cli --help` |
| "... needs a value." | The option was given without what follows it, such as `--out` without a file |
| "This needs OpenSSL 3 (libssl.so.3), which .NET uses for TLS, and it isn't installed." | On Linux: `sudo dnf install openssl3-libs`, or Fedora's own .NET. See [Installing and updating](installing.md) |

[← Your data](your-data.md) · [Contents](README.md)

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
