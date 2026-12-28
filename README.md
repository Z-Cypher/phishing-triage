# Phishing triage

Five real phishing emails, triaged end to end the way an alert queue is worked: what the headers said, where the links actually pointed, and the verdict with its evidence.

This is the Tier 1 job in miniature. Every verdict was reached from the message itself, and the one the first pass got wrong is left in the write-up, because that miss is the useful part.

## The question it answers

Five messages landed in a mailbox. Which are malicious, and can the evidence for each verdict be written down so another analyst reaches the same conclusion without me?

Five of five are malicious. The script called four correctly and one benign; the report says which, and why no header rule can fix that one.

## Files

| File | What it is |
| --- | --- |
| [report.md](report.md) | The triage report: per-sample evidence, verdict, IOCs, ATT&CK mapping, and what a Tier 1 analyst does next |
| [analyze.py](analyze.py) | The triage script: Received chain, From / Return-Path / Reply-To, SPF/DKIM/DMARC, defanged URLs, visible-text-vs-href mismatches, attachment hashes, first-pass score |
| [samples/](samples/) | The five `.eml` files, as received |

## Run it

```
python3 analyze.py samples/*.eml
```

Python 3, standard library only. The script reads the files locally: nothing is fetched, no attachment is run, and every URL it prints is defanged (`hxxp`, `[.]`).

## What it found

- **Chase impersonation, and every authentication check passed.** SPF, DKIM and DMARC all pass because the sender owns the domain and signs its own mail. Authentication proves the domain sent it, not that the domain is Chase. Credential page on `boxauth[.]ru`, plus an `application/octet-stream` attachment named simply `Chase`.
- **DocuSign impersonation on reputable cloud storage.** The link is object storage on a legitimate provider, chosen because the domain reputation is good and no blocklist will catch it. No SPF, DKIM or DMARC at all on a message claiming a major brand.
- **A `Reply-To` set to the real docusign.com.** Seven of the eight links are genuine DocuSign footer links copied from a real notification; the one call to action goes elsewhere. The question is not "is there a bad link" but "which link does it want me to click".
- **An HSBC advance-fee message with no links and no attachments.** Nothing to click, so a link scanner sees nothing. Caught on the From / Return-Path / Reply-To triangle.
- **Plain text that passes every check.** A university address with SPF, DKIM and DMARC all passing, no HTML, no attachment, a bare domain written without a scheme. Scored benign, overridden on content.

## What the script gets wrong

The script calls four of five correctly and one benign. The two rules doing most of the work are readable in `analyze.py`: a display name naming a brand whose domain the From address does not belong to, and a branded sender with no authentication result at all. The fifth is wrong under both, and correctly so: a compromised legitimate mailbox sends a well-formed message, so no header rule catches it. That one belongs to content review, and to a human.

The script is a filter. The analyst is the control.

## On Medium

[All Five Phishing Emails Were Malicious. My Script Caught Four.](https://z-cypher1337.medium.com/all-five-phishing-emails-were-malicious-my-script-caught-four-24a326aee55a) is the same exercise written for a reader who is not sitting in the queue: what the headers said, why a pass is not a clean bill, and the one verdict the script got wrong.

## Where the samples come from

Five messages from the public Nazario phishing corpus (`https://monkey.org/~jose/phishing/`, 2025 archive, 481 messages), chosen to cover the shapes an L1 actually receives: an attachment, a link, a reply-to trick, a message with nothing to click, and plain text. The corpus and the samples belong to Jose Nazario; the selection, the script, the analysis and the verdicts are mine. The corpus host was offline on 28 December 2026; the directory listing is archived at `https://web.archive.org/web/20261121112649/https://monkey.org/~jose/phishing/`.

No malicious link here is live. Every URL in the report and in the script's output is defanged, and no attachment was run.
