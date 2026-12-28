**Mostafa Mohamed** · Giza, Egypt

A Tier 1 SOC exercise: five real phishing emails, triaged end to end the way an
alert queue is worked, with the evidence for each verdict written down.

---

## What this lab does

Samples are five real phishing messages taken from the public Nazario phishing
corpus (monkey.org/~jose/phishing, 2025 archive, 481 messages). They were
selected to cover the shapes an L1 actually receives: an attachment-based
message, a link-based message, a reply-to trick, a message with nothing to click
at all, and a plain-text message that defeats header checks entirely.

Each message was parsed with a Python script that extracts:

- the full `Received` chain and hop count
- `From`, `Return-Path` and `Reply-To`, and whether the domains agree
- `Authentication-Results`: SPF, DKIM and DMARC outcomes
- every URL in the HTML and plain-text bodies, extracted and defanged
- anchors where the visible link text and the real `href` point at different hosts
- attachments, with name, MIME type, size and SHA-256

A rule-based score is then produced from those facts, and every point carries the
evidence behind it. The score is a first pass, not the verdict: the analyst makes
the call, and the notes below say where and why I overrode it.

**Safety.** No malicious link in this document or in the script output is live. Every URL
and every sender address is defanged (`hxxp`, `[.]`), in the notes as well as in
the IOC table; real brand domains are left intact so the impersonation stays
readable. No attachment was run; the one binary part was decoded as text to see
what it held. Nothing was fetched from the internet except the corpus itself.

---

## Results

| # | Sample | Impersonated | Primary signal | Verdict |
|---|--------|--------------|----------------|---------|
| 1 | `01-attachment.eml` | Chase | Sender domain `111b9dj0-c3d-11[.]com`; link to `boxauth[.]ru` credential page; one attachment plus an inline image | **Malicious** |
| 2 | `02-many-links.eml` | DocuSign | Sender `zg-www[.]sc[.]cninfo[.]net`; link hosted on Oort cloud storage; no SPF, DKIM or DMARC at all | **Malicious** |
| 3 | `03-replyto.eml` | DocuSign | `Reply-To` set to the real `docusign.com` to look genuine; call to action goes to `gobingobaby[.]com` | **Malicious** |
| 4 | `04-returnpath.eml` | HSBC | No links at all. `Return-Path` rewritten through an unrelated Microsoft tenant; `Reply-To` a third address | **Malicious** |
| 5 | `05-plaintext.eml` | none | Plain text, no attachment, SPF/DKIM/DMARC all pass, sent from a university address. Caught on content only | **Malicious** |

Five of five malicious. The rule-based pass called four of them correctly and
scored the fifth as benign, which is the point of the exercise: the script is a
filter, the analyst is the control.

---

## Per-sample notes

### 1. Chase impersonation with an attachment (`01-attachment.eml`)

- Display name `JPMorchan|Chase Client Support`, actual sender `custrep@111b9dj0-c3d-11[.]com`.
- A domain built from a random alphanumeric string is registered for this campaign only.
- **SPF pass, DKIM pass, DMARC pass.** All three pass because the attacker owns the sending domain and signs its own mail correctly. Authentication proves the domain sent the message; it does not prove the domain is Chase. This is the single most misread signal in Tier 1.
- One attachment, plus one inline image. The 17 KB PNG is the body image, sent
  `Content-Disposition: inline`. The attachment is 4 KB, named simply `Chase`,
  served as `application/octet-stream`, and decodes to an HTML page. The name and
  the MIME type are there to get past filters that trust a file name.
- Single call to action: `hxxps://boxauth[.]ru/mix/verifyacc[.]php?sec`, a credential harvesting page on a lookalike "box auth" domain.

**Verdict: malicious.** Brand impersonation with a working auth chain, plus an
attachment whose name and MIME type hide what it holds, plus a credential page.

### 2. DocuSign impersonation hosted on cloud storage (`02-many-links.eml`)

- Display name `DocuSign`, sender `andre.chacra@zg-www[.]sc[.]cninfo[.]net`, a Chinese ISP domain.
- `spf=none dkim=none dmarc=none`. No authentication results at all on a message claiming to be a major brand.
- The link points at `mewww[.]standard[.]us-east-1[.]oortstorage[.]com`, object storage on a legitimate provider. Abuse of a reputable host is deliberate: the domain reputation is good, so a blocklist will not catch it.

**Verdict: malicious.** This is the sample a simple mismatch check gets wrong,
because nothing in it "mismatches" in the obvious sense: the From domain is not a
lookalike of the brand, and the link sits on a reputable host. It takes two rules
together to catch it: the display name claims a brand the From domain does not
belong to, and there is no authentication result at all on a message claiming a
known brand.

### 3. DocuSign impersonation with a genuine-looking `Reply-To` (`03-replyto.eml`)

- `From: "DocuSign via monkey.org" <myah@basolon[.]com>`, `Reply-To: no-reply@docusign.com`.
- Setting `Reply-To` to the real brand domain is a deliberate trick: a superficial check sees a legitimate address.
- The body carries eight URLs. Seven are genuine `docusign.com` and `docusign.net` support and footer links, copied wholesale from a real notification to borrow legitimacy. The one that matters, the call to action, is `hxxps://gobingobaby[.]com/gobing/2k?id=...`, with the recipient address appended as a tracking parameter.
- One `Received` hop only.

**Verdict: malicious.** The tell is not "is there a bad link" but "which link does
the message actually want you to click". Copying a real footer is standard.

### 4. HSBC advance-fee fraud with no links at all (`04-returnpath.eml`)

- Display name `HSBC London Office`, sender `investor.relations@lngenergygroup[.]com`, a real energy company's domain, almost certainly spoofed or a compromised mailbox.
- `Return-Path` is `bounces+SRS=...@elipslife[.]onmicrosoft[.]com`, an unrelated Microsoft tenant doing sender-rewriting. The bounce path does not belong to the From domain.
- `Reply-To` is a third address entirely, `conny@haggblom[.]net`.
- Zero URLs, zero attachments. The whole payload is the pretext: IMF and World Bank fund release, request for full name, address and phone number.

**Verdict: malicious.** This is the shape that link scanners miss completely.
There is nothing to click. It is caught on the From / Return-Path / Reply-To
triangle and on the content. Maps to T1598, phishing for information, rather than
to a credential-harvesting objective.

### 5. Plain text that passes every header check (`05-plaintext.eml`)

- Sender `tm20326@edu[.]hmu[.]gr`, a Greek university address. `SPF pass, DKIM pass, DMARC pass.` Plausibly a compromised student mailbox.
- No HTML, no attachment, no `http://` URL. The rule-based pass scored it 1 and called it benign.
- The content is the attack: an unsolicited message to a named stranger, a pretext about a casino wallet and 10 BTC, a plaintext username and password handed over, and a bare domain `www[.]bitsbot[.]net` written without a scheme so a URL regex does not see it.

**Verdict: malicious.** Overrode the script. Two lessons worth keeping: a bare
domain without `http://` evades naive URL extraction, and a clean authentication
result on a compromised legitimate mailbox tells you nothing about intent.

---

## Where the two rules come from

Two rules carry most of the weight. Both are in `analyze.py` (the `BRANDS` table,
`brand_mismatch()`, and the `all(... == 'none')` check), so you can read them and
re-run them on the samples:

1. **Brand-to-domain check.** If the display name names a brand, the From domain must belong to that brand. It fires on sample 1 (`Chase` against a random alphanumeric domain), sample 2 (`DocuSign` against a Chinese ISP domain), sample 3 (`DocuSign` against `basolon[.]com`) and sample 4 (`HSBC` against an energy company's domain).
2. **Missing authentication on a branded sender.** No SPF, DKIM or DMARC result at all, on a message claiming to be a known brand, is itself a signal rather than an absence of one. Sample 2 is the one that only this rule reaches from the header side.

`python3 analyze.py samples/*.eml` returns four malicious verdicts and one
benign: samples 1 to 4 score 7, 6, 8 and 8, and sample 5 scores 1. Sample 5 is
the miss, and no header rule fixes it. A compromised legitimate account sends a
well-formed message, so the content is all that is left to read, and that step is
a human one.

---

## Indicators (defanged)

| Type | Value | Sample |
|------|-------|--------|
| Domain | `111b9dj0-c3d-11[.]com` | 1 |
| URL | `hxxps://boxauth[.]ru/mix/verifyacc[.]php` | 1 |
| Domain | `zg-www[.]sc[.]cninfo[.]net` | 2 |
| URL | `hxxps://mewww[.]standard[.]us-east-1[.]oortstorage[.]com` | 2 |
| Domain | `basolon[.]com` | 3 |
| URL | `hxxps://gobingobaby[.]com/gobing/2k` | 3 |
| Domain | `lngenergygroup[.]com` (spoofed) | 4 |
| Address | `conny@haggblom[.]net` | 4 |
| Domain | `bitsbot[.]net` | 5 |

---

## MITRE ATT&CK mapping

| Technique | ID | Samples |
|-----------|----|---------|
| Phishing | T1566 | all |
| Spearphishing Attachment | T1566.001 | 1 |
| Spearphishing Link | T1566.002 | 2, 3 |
| Phishing for Information | T1598 | 4 |
| User Execution: Malicious Link | T1204.001 | 2, 3 |
| User Execution: Malicious File | T1204.002 | 1 |

---

## What a Tier 1 analyst does with these

1. Classify each as phishing and record the verdict with its evidence, not just the label.
2. Extract and defang the IOCs, then check them against existing blocklists before raising anything new.
3. Search the mail gateway for other recipients of the same sender, subject and URL, to size the campaign.
4. Quarantine or purge the delivered copies, and block the sender domain and URL at the gateway.
5. Escalate to Tier 2 when a recipient clicked, or when an attachment was opened, because that turns a delivery into an execution.
6. Write the ticket so the next analyst can re-derive the verdict from the ticket alone.

---

## Files

- `analyze.py`: the triage script
- `samples/`: the five `.eml` files
- Source corpus: Nazario phishing corpus, `https://monkey.org/~jose/phishing/` (2025 archive). The corpus host was offline on 28 December 2026; the directory listing is archived at `https://web.archive.org/web/20261121112649/https://monkey.org/~jose/phishing/`
