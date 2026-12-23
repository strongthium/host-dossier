<p align="center">
  <a href="https://strongthium.com" title="Strongthium Labs"><img src="https://raw.githubusercontent.com/strongthium/.github/main/profile/banner-2200x440.png" alt="Strongthium Labs: Take back control of your internet."></a>
</p>

[host-dossier](../README.md) › [Manual](README.md) › TLS

# TLS

How each server's TLS is set up: which protocols and ciphers it accepts, its key exchange, its certificate and chain, and
a grade. Beside **TLS** down the side is the grade of the first test on the page.

![TLS](tls.png)

## What's tested

| | |
|---|---|
| The name's addresses, on port 443 | The thorough test: each protocol from SSL 2.0 to TLS 1.3, and every cipher of each. Two addresses by default (**Addresses of a name to test TLS on** in [Settings](settings.md)) |
| `www.` of the domain, if it's on another address | A quick test |
| Other ports the port scan found speaking TLS, or a protocol with STARTTLS | A quick test, up to six ports an address |
| Mail hosts on port 25, with STARTTLS | A quick test |
| The real server behind Cloudflare | With a Cloudflare token: a quick test, on port 443 |

A quick test is each protocol, the cipher the server chooses for it, and whether a bad one is accepted, in a few
connections.

Windows and .NET won't offer old protocols or chosen ciphers, so the hellos are written byte by byte. Each protocol is
asked for by name; then all of its ciphers are offered, the one the server chooses is taken away, and that's repeated
until it refuses. Nearly every probe ends after the server's hello. Not tested, since testing them means attempting the
attack: Heartbleed (only whether the heartbeat extension is on is reported), ROBOT, and renegotiation denial of service.

## The summary table

When more than one test was made, a table of them all comes first:

| | |
|---|---|
| **Host** | The name tested |
| **Address** | The address it was tested at |
| **Port** | The port, with the STARTTLS protocol if one was used, such as `25 (smtp)` |
| **Grade** | The grade, or **No TLS** |
| **Protocols** | The protocols it accepts |
| **Certificate** | The name the certificate was issued to |

## Each test

The heading is the host and port, and under it the address and whether every protocol and cipher was tested or it was
a quick test.

| | |
|---|---|
| **Grade** | See below |
| **Why** | Everything that holds the grade down, or lifts it, each with the grade it allows |
| **Cipher order** | **The server's** or **The client's**: whose order of preference decides the cipher |
| **Key exchange groups** | The groups it accepts, such as `x25519`; a post-quantum one is marked |
| **Diffie-Hellman** | The size of its Diffie-Hellman parameters, in bits |
| **ALPN** | The application protocols it offers, such as `h2` and `http/1.1` |
| **OCSP stapled** | Whether it sends the certificate's revocation status along with it |
| **Secure renegotiation** | Whether it supports secure renegotiation (RFC 5746) |
| **Extended master secret** | Whether it supports the extended master secret (RFC 7627) |
| **Session tickets** | Whether it hands out session tickets |
| **TLS compression** | Whether it compresses, which allows CRIME. **No** is good |
| **Refuses a downgrade** | Whether it honours `TLS_FALLBACK_SCSV` |
| **Certificate depends on the name** | Whether it needs the name (SNI) to send the right certificate |

Most **Yes** and **No** answers have a dot: the success colour where the answer is the good one, the caution colour
where it isn't. Then the findings, then:

| Table | Columns |
|---|---|
| Protocols | **Protocol** and **Supported**, from TLS 1.3 down to SSL 2.0. SSL 2.0 and 3.0 accepted are marked a problem, TLS 1.0 and 1.1 a warning |
| Ciphers | **Protocol**, **Cipher** (its IANA name), **Key exchange**, **Encryption**, **Bits**, **Forward secrecy** and **Strength**: **Strong**, **Acceptable**, **Weak** or **Insecure** |

## Certificate

Under the heading, whether it's trusted by this computer's roots, such as "Trusted by this computer's roots; not
revoked.", or why not.

| | |
|---|---|
| **Subject** | Who it's issued to |
| **Names** | Every name it covers, up to 40, then how many more |
| **Matches the name** | Whether one of them is the name tested |
| **Issuer** | Who issued it |
| **Valid** | From and to |
| **Key** | The key type and size, and the curve for an elliptic-curve key |
| **Signature** | The signature algorithm |
| **Kind** | **Domain validated (DV)**, **Organization validated (OV)**, **Individual validated (IV)** or **Extended validation (EV)**, from the certificate's policy; **Unknown** when it doesn't say |
| **Public logs** | How many certificate-transparency timestamps it carries, or **None embedded** |
| **SHA-256** | The certificate's fingerprint |
| **Key pin (SHA-256)** | The SHA-256 hash of its public key, in Base64, as used for key pinning |
| **Server sends the whole chain** | Whether the server sends the intermediate certificates too |
| **OCSP**, **CRL** | Where its revocation status is published |
| **Must be stapled** | When the certificate demands OCSP stapling |

Then the chain: **Chain**, **Issued by**, **Until**, **Key** and **Signature** of each certificate in it.

## The grade

The grade is this program's own, by rules modelled on SSL Labs' published guide. It isn't their rating, and everything
that holds it down is listed beside it, under **Why**. A server starts at A, and each of these limits it:

| At most | When |
|---|---|
| A- | No TLS 1.3 |
| B | TLS 1.0 or 1.1 accepted; no cipher with forward secrecy; no authenticated (AEAD) cipher; Diffie-Hellman of 1,024 to 2,047 bits; an ECDSA key under 256 bits |
| C | SSL 3.0 accepted; RC4; 3DES; TLS compression; no secure renegotiation |
| F | SSL 2.0 accepted; a cipher without encryption or authentication; an export cipher; single DES; Diffie-Hellman under 1,024 bits; an RSA key under 2,048 bits |
| T | The certificate has expired, isn't valid yet, isn't trusted, isn't for the name, or is signed with SHA-1 or MD5 |

An A becomes an A+ when the website sends HSTS for at least six months.

## Using it

- To see why a grade isn't an A: **Why**, and the findings under it.
- To check a mail server's STARTTLS: its test on port 25, and its **TLS grade** on [Mail](mail.md).
- **TLS** in [Settings](settings.md) turns it off; `--skip tls` does on the command line.

[← Addresses](addresses.md) · [Contents](README.md) · [Ports](ports.md) →

<!-- strongthium-links -->

---

<p align="center"><sub>
<b>Strongthium open-source tools:</b> <a href="https://github.com/strongthium/cd-keeper">CD Keeper</a> · <a href="https://github.com/strongthium/emudhra-security-patch">eMudhra Security Patch</a> · <a href="https://github.com/strongthium/folder-size">Folder Size</a> · <a href="https://github.com/strongthium/health-reminder">Health Reminder</a> · <b>Host Dossier</b> · <a href="https://github.com/strongthium/music-id">Music ID</a> · <a href="https://github.com/strongthium/outbound-watch">Outbound Watch</a> · <a href="https://github.com/strongthium/paste-file">Paste File</a> · <a href="https://github.com/strongthium/raw-convert">RAW Convert</a> · <a href="https://github.com/strongthium/video-dispatch">Video Dispatch</a> · <a href="https://github.com/strongthium/webdav-server">WebDAV Server</a> · <a href="https://github.com/strongthium/which-windows">Which Windows</a> · <a href="https://github.com/strongthium/word-link">Word Link</a><br>
<b>More from Strongthium:</b> <a href="https://strongthium.com/linux-server-firewall">Guard</a> · <a href="https://strongthium.com/self-hosted-mail-server">Mail</a> · <a href="https://strongthium.com/self-hosted-live-chat">Chat</a> · <a href="https://strongthium.com/windows-ssh-client">Remote</a> · <a href="https://strongthium.com/twilio-sms-desktop-app">SMS</a> · <a href="https://strongthium.com/time-tracking-invoicing-software">Work</a> · <a href="https://strongthium.com/windows-registry-editor">Registry</a> · <a href="https://strongthium.com/cfml-server">DotCF</a> · <a href="https://strongthium.com/self-hosted-music-server">Music</a> · <a href="https://strongthium.com/video-conferencing-dial-up-modem">Convey</a><br>
<a href="https://strongthium.com">Strongthium Labs</a> · Take back control of your internet.
</sub></p>
