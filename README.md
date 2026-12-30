# Smishing Analysis in Portugal: Fake Parcel Delivery Messages

🇵🇹 [Versão em português](README.pt.md)

**Author:** Simão Lanhas
**Analysis date:** 30 December 2026
**Type:** passive analysis of 4 phishing text messages (smishing) received on my phone

> ⚠️ **Legal and safety note:** no link was opened. The whole analysis was done with
> public sources (RDAP/ICANN, VirusTotal, urlscan.io, `whois` and `dig`), with no direct
> interaction with the attackers' websites. Links are "defanged" (`hxxps`, `[.]`) so they
> cannot be clicked by accident.

---

## 1. Summary

Between August 2025 and December 2026 I received several text messages pretending to come
from parcel delivery companies (DPD, GLS, MRW). I analysed 4 of them. Key findings:

- **Brand-new domains:** the domains were used between **25 minutes and 2 days** after
  being registered.
- **Detection gap:** the 2 most recent domains had **0/92 detections** on VirusTotal, even
  after one of them had already been suspended. Only the 2025 domain had detections (9/92).
- **Shared infrastructure:** all 3 analysable domains used **Cloudflare**, which hides the
  real server's IP address.
- **HTTPS is not a sign of trust:** case 04 had a valid TLS certificate, issued on the
  same day the domain was registered.
- **One domain is still active** at the time of analysis (case 04).

---

## 2. Methodology

| Step | Tool | Purpose |
|---|---|---|
| 1 | Screenshots of the SMS | Preserve the evidence (personal data hidden) |
| 2 | [lookup.icann.org](https://lookup.icann.org) (RDAP) | Registration date, registrar and domain status |
| 3 | [VirusTotal](https://www.virustotal.com) | Antivirus detections and Whois/DNS history |
| 4 | [urlscan.io](https://urlscan.io) | IP, certificate, redirects and reputation, without visiting the site |
| 5 | `whois` and `dig` (Kali Linux, in a virtual machine) | Confirm registration data and current DNS status from the command line |

**Rules followed:** no clicking links, no interaction with the sites, no data entered,
no contact with the attackers.

---

## 3. Case overview

| Case | SMS received (UTC) | Sender | Impersonated brand | Domain | Domain age at SMS | VirusTotal | Status (30/12/2026) |
|---|---|---|---|---|---|---|---|
| 01 | 2025-08-04 13:56 | `pacote` | DPD | `xoppi[.]vip` | **~2h30** | 9/92 | Deleted |
| 02 | 2026-05-07 11:46 | `POST_INFO` | None (generic) | `ln[.]run` (URL shortener) | — | — | Inconclusive |
| 03 | 2026-12-08 12:05 | `ANSR` | MRW | `mrw-ps[.]top` | **25 min** | 0/92 | Suspended (`clientHold`) |
| 04 | 2026-12-16 13:11 | `CEXPRESSO` | GLS / CTT Expresso | `sianre[.]top` | **~2 days** | 0/92 | **Active** |

---

## 4. Case analysis

### Case 01: DPD (`xoppi[.]vip`)

![Case 01](caso-01/sms.jpg)

> "Devido a morada incorreta, nao foi possivel entregar o seu DPD Expresso. Por favor,
> hxxps://dpd[.]xoppi[.]vip/pt para que possamos reenviar."
>
> *Translation: "Due to an incorrect address, we could not deliver your DPD Express parcel.
> Please [link] so that we can resend it."*

- **Registered:** 2025-08-04 11:22 UTC (Whois data on VirusTotal). The SMS arrived about
  **2h30 later**.
- **Registrar:** Dominet (HK) Limited
- **Nameservers (last DNS records):** Cloudflare
- **Status:** `clientHold`, then `redemptionPeriod` and `pendingDelete`. The domain was
  suspended and later deleted; it no longer appears in ICANN's RDAP.
- **VirusTotal:** 9/92 (BitDefender, Fortinet, Sophos, G-Data, Webroot and others:
  "Phishing").
- **Trick:** the brand name is in the **subdomain** (`dpd.`); the real domain is `xoppi.vip`.

### Case 02: generic (`ln[.]run`)

![Case 02](caso-02/sms.jpg)

> "Entrega nao concluida por erro nas informacoes de endereco. Verifique e corrija agora.
> hxxps://ln[.]run/5-MXH"
>
> *Translation: "Delivery not completed due to an error in the address details. Check and
> correct it now."*

- **Trick:** a **URL shortener** (a legitimate service) to hide the real destination.
  Looking up `ln.run` in RDAP would show the shortener, not the attacker.
- **urlscan.io (30/12/2026):** the link now redirects (HTTP 301) to a page of personal
  finance articles on a 2-year-old domain.
- **Conclusion: inconclusive.** It is not possible to know where the link pointed in May
  2026: the destination of a short link can be changed or disabled at any time. The
  current destination domain is **not** accused of phishing in this report.

### Case 03: MRW (`mrw-ps[.]top`)

![Case 03](caso-03/sms.jpg)

> "Nao foi possivel entregar a sua encomenda. Consulte as opcoes disponiveis para uma nova
> entrega. hxxps://mrw-ps[.]top/pt"
>
> *Translation: "We could not deliver your parcel. See the available options for a new
> delivery."*

- **Registered:** 2026-12-08 11:40 UTC. The SMS arrived at 12:05 UTC: **25 minutes later**.
- **Registrar:** NameSilo, LLC (owner data hidden by a privacy service).
- **Nameservers:** Cloudflare
- **Status:** `clientHold` (suspended). Last updated on 2026-12-23, which suggests it was
  active for about 15 days.
- **VirusTotal:** 0/92, tagged "newly registered websites" and "dga".
- **Inconsistency:** the sender says `ANSR` (Portugal's National Road Safety Authority),
  but the message and the link are about a courier (MRW).

### Case 04: GLS / CTT Expresso (`sianre[.]top`)

![Case 04](caso-04/sms.jpg)

> "A entrega foi suspensa: Como o seu pedido nao tem numero de porta, atualize-o o mais
> rapidamente possivel. hxxps://gls-group[.]sianre[.]top/pt"
>
> *Translation: "Delivery suspended: since your order has no door number, please update
> it as soon as possible."*

- **Registered:** 2026-12-14 17:15 UTC. The SMS arrived about **2 days later**.
- **Registrar:** Global Asset Domains Inc. Owner data is hidden (the location given in the
  registration is not considered reliable, as this data is often fake).
- **Nameservers:** Cloudflare
- **VirusTotal (after a new analysis on 30/12/2026):** 0/92 as malicious. Fortinet and
  Sophos flag it as "Spam" and SOCRadar as "Suspicious". Netcraft identified it as a
  domain created to impersonate GLS.
- **urlscan.io (scan from 2026-12-17):**
  - IP 172.67.134.39 (Cloudflare, AS13335)
  - **TLS certificate issued on 2026-12-14** (the registration day), valid for 3 months
  - HTTP 307 redirect from `http` to `https`
  - **Google Safe Browsing: Malicious**
  - No screenshot. One possible explanation is *cloaking*: many phishing kits only show
    the fake page to mobile phones with an IP from the target country.
- **urlscan.io (new scan, 2026-12-30, from Portugal):** no screenshot either. The server
  responds (1 request, ~180 kB transferred), but the page does not render. So the country
  alone does not explain the missing screenshot. Filtering by device type (mobile) was not
  tested.
- **Status:** **active** (the subdomain `gls-group.sianre.top` still resolves to 2 IPs on
  30/12/2026, confirmed with `dig`; see below).
- **Trick:** the brand is in the subdomain (`gls-group.`) and the sender says "CEXPRESSO",
  a different brand.

### Command-line verification (Kali Linux)

Queries run on 2026-12-30 at around 15:10 UTC. They only query DNS and registration
servers, with no contact with the attackers' server.

**Case 04: the phishing subdomain is still active**

```
$ dig gls-group.sianre.top
;; ->>HEADER<<- opcode: QUERY, status: NOERROR
;; ANSWER SECTION:
gls-group.sianre.top.   300   IN   A   104.21.6.14
gls-group.sianre.top.   300   IN   A   172.67.134.39
```

- Both IPs belong to Cloudflare (the same ones seen on urlscan.io).
- TTL of 300 seconds: with a short TTL, a server change reaches everyone within minutes.
- The apex domain (`dig sianre.top`) returns `NOERROR` with 0 answers: the name exists
  but has no IP. The fake page lives only on the subdomain.

```
$ dig NS sianre.top
sianre.top.   3569   IN   NS   lovisa.ns.cloudflare.com.
sianre.top.   3569   IN   NS   rohin.ns.cloudflare.com.
```

**Case 03: the suspended domain no longer exists in DNS**

```
$ dig mrw-ps.top
;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN
;; AUTHORITY SECTION:
top.   3600   IN   SOA   a.zdnscloud.com. td_dns_gtld.knet.cn. ...
```

- The answer comes from the `.top` registry's server, not from Cloudflare. With
  `clientHold`, the domain was removed from the TLD zone, so resolution stops at that level.

---

## 5. Patterns found

1. **Same theme:** all of them claim a parcel could not be delivered because of an
   address error.
2. **Urgency:** "as soon as possible", "correct it now".
3. **Fake, inconsistent senders:** alphanumeric names (`pacote`, `POST_INFO`, `ANSR`,
   `CEXPRESSO`) that don't always match the brand in the link.
4. **No accents:** in every message. One possible explanation: most Portuguese accented
   characters (ã, õ, á, ê...) are not part of the GSM-7 SMS alphabet. Using them switches
   the message to UCS-2, which lowers the limit from 160 to 70 characters.
5. **Cheap TLDs** (`.top`, `.vip`) and the **brand placed in the subdomain** or in the
   domain name.
6. **Every link ends in `/pt`:** this suggests a phishing kit used in several countries,
   where the path selects the language.
7. **Domains used right after registration** (from 25 minutes to 2 days).
8. **Cloudflare** on every analysable domain.

---

## 6. Indicators of compromise (IOCs)

```
# Domains
xoppi[.]vip
mrw-ps[.]top
sianre[.]top

# URLs
hxxps://dpd[.]xoppi[.]vip/pt
hxxps://ln[.]run/5-MXH
hxxps://mrw-ps[.]top/pt
hxxps://gls-group[.]sianre[.]top/pt

# SMS sender IDs
pacote | POST_INFO | ANSR | CEXPRESSO
```

The Cloudflare IPs (104.21.6.14, 172.67.134.39) were not included as IOCs: they are
shared by thousands of legitimate websites.

---

## 7. Conclusions

- **Antivirus engines arrive late.** Attackers register new domains and use them
  immediately. By the time blocklists catch up, the campaign has already moved to
  another domain.
- **One source is not enough.** Case 04 had 0/92 on VirusTotal, but Google Safe Browsing
  already flagged it as malicious.
- **Domain age is one of the best signals.** A domain less than 30 days old asking for
  delivery details should be treated as suspicious.
- **The padlock 🔒 (HTTPS) proves nothing about a site's honesty:** the certificate only
  encrypts the connection.

---

## 8. Recommendations

**For users:**
- Never tap links in delivery text messages. Go directly to the courier's official website
  or app.
- Read the domain from right to left: what matters is what comes right before `.top`,
  `.com`, etc., not what appears at the beginning.

**For defence teams (SOC):**
- Block or alert on domains registered less than 30 days ago (DNS filtering).
- Cross-check several reputation sources (VirusTotal, Google Safe Browsing, urlscan.io).
- Report to the registrar (abuse contact) and to CERT.PT, Portugal's national CERT.

---

## 9. Limitations

- Without an account, urlscan.io only shows the last 30 days of scans: there were no
  results for `xoppi.vip` or `mrw-ps.top`.
- The fake page of case 04 was not captured, not even in a scan from Portugal (possible
  cloaking by device type, not confirmed).
- The original destination of case 02 could not be determined.
- Domain registration data is hidden or may be fake: the attackers' origin was not
  identified.

---

## 10. Reporting

| Domain | Reported to | Status |
|---|---|---|
| `sianre[.]top` | Registrar (complaint@gadomains.com) and CERT.PT (cert@cert.pt) | To do |

---

## 11. MITRE ATT&CK mapping

- **T1660: Phishing** (Mobile matrix): sending messages to lure the victim to a
  malicious website.
