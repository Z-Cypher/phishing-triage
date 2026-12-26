#!/usr/bin/env python3
"""Phishing email triage helper.

Reads .eml files and prints, per message: header anomalies, authentication
results, defanged URLs, attachment names and SHA-256, and a first-pass verdict
with the evidence behind it. Nothing is fetched or opened; links are only
extracted from the message body and defanged for safe display.
"""
import sys, os, re, hashlib, email
from email import policy
from urllib.parse import urlparse

URL_RE = re.compile(r'href\s*=\s*["\']?(https?://[^"\' >]+)', re.I)
TEXT_URL_RE = re.compile(r'https?://[^\s<>"\')]+', re.I)

# Brands a Tier 1 analyst sees impersonated most often, mapped to the domains
# that brand actually sends from. A display name naming one of these while the
# From domain is not in its list is the single strongest first-pass signal.
BRANDS = {
    'docusign':  ['docusign.com', 'docusign.net'],
    'chase':     ['chase.com', 'jpmorgan.com', 'jpmchase.com'],
    'hsbc':      ['hsbc.com', 'hsbc.co.uk', 'hsbcnet.com'],
    'microsoft': ['microsoft.com', 'office.com', 'outlook.com', 'microsoftonline.com'],
    'paypal':    ['paypal.com'],
    'apple':     ['apple.com', 'icloud.com'],
    'amazon':    ['amazon.com', 'amazon.co.uk'],
    'netflix':   ['netflix.com'],
    'dhl':       ['dhl.com'],
    'fedex':     ['fedex.com'],
}

def brand_mismatch(frm, frm_addr):
    display = frm.split('<')[0].strip().strip('"').lower()
    domain = frm_addr.split('@')[-1] if '@' in frm_addr else ''
    for brand, domains in BRANDS.items():
        if brand in display and not any(domain == d or domain.endswith('.' + d) for d in domains):
            return brand, domain
    return None

def defang(u):
    return (u.replace('http://', 'hxxp://').replace('https://', 'hxxps://')
             .replace('.', '[.]'))

def hosts(u):
    try:
        return urlparse(u).hostname or ''
    except Exception:
        return ''

def auth_results(msg):
    out = {'spf': 'none', 'dkim': 'none', 'dmarc': 'none'}
    hdrs = msg.get_all('Authentication-Results') or []
    text = ' '.join(str(h) for h in hdrs).lower()
    for k in out:
        m = re.search(k + r'\s*=\s*(\w+)', text)
        if m:
            out[k] = m.group(1)
    return out

def analyze(path):
    with open(path, 'rb') as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    frm      = str(msg.get('From', ''))
    retpath  = str(msg.get('Return-Path', ''))
    replyto  = str(msg.get('Reply-To', ''))
    subj     = str(msg.get('Subject', ''))
    date     = str(msg.get('Date', ''))
    rcvd     = msg.get_all('Received') or []

    frm_addr = email.utils.parseaddr(frm)[1].lower() if '@' in frm else ''
    rp_addr  = email.utils.parseaddr(retpath)[1].lower() if '@' in retpath else ''
    rt_addr  = email.utils.parseaddr(replyto)[1].lower() if '@' in replyto else ''

    body_text, body_html = '', ''
    attachments = []
    for part in msg.walk():
        ctype = part.get_content_type()
        disp  = (part.get_content_disposition() or '')
        fname = part.get_filename()
        if fname or disp == 'attachment':
            payload = part.get_payload(decode=True) or b''
            attachments.append({
                'name': fname or '(unnamed)',
                'type': ctype,
                'disp': disp or 'inline',
                'size': len(payload),
                'sha256': hashlib.sha256(payload).hexdigest(),
            })
            continue
        if ctype == 'text/plain':
            try: body_text += part.get_content()
            except Exception: pass
        elif ctype == 'text/html':
            try: body_html += part.get_content()
            except Exception: pass

    raw_urls = URL_RE.findall(body_html) + TEXT_URL_RE.findall(body_text)
    urls = []
    seen = set()
    for u in raw_urls:
        if u not in seen:
            seen.add(u); urls.append(u)

    # display text vs actual href mismatch
    mismatches = []
    for m in re.finditer(r'<a\s[^>]*href\s*=\s*["\']?(https?://[^"\' >]+)[^>]*>(.*?)</a>', body_html, re.I|re.S):
        href, label = m.group(1), re.sub(r'<[^>]+>', '', m.group(2)).strip()
        lm = re.search(r'(https?://[^\s<]+)', label)
        if lm and hosts(lm.group(1)) and hosts(href) and hosts(lm.group(1)) != hosts(href):
            mismatches.append((lm.group(1), href))

    auth = auth_results(msg)

    # ---- scoring ----
    score, evidence = 0, []
    rp_dom  = rp_addr.split('@')[-1]
    frm_dom = frm_addr.split('@')[-1]
    if rp_dom and frm_dom and rp_dom != frm_dom:
        score += 2; evidence.append(f"Return-Path domain ({rp_dom}) differs from From domain ({frm_dom})")
    if rt_addr and frm_addr and rt_addr != frm_addr:
        score += 2; evidence.append(f"Reply-To ({rt_addr}) differs from From ({frm_addr})")
    for k, v in auth.items():
        if v in ('fail', 'softfail', 'permerror'):
            score += 2; evidence.append(f"{k.upper()} = {v}")
    if mismatches:
        score += 3; evidence.append(f"{len(mismatches)} anchor(s) where the visible link text host differs from the real href host")
    for a in attachments:
        if a['disp'] == 'attachment':
            score += 1; evidence.append(f"attachment {a['name']} ({a['type']}, {a['size']} bytes)")
        else:
            evidence.append(f"inline part {a['name']} ({a['type']}, {a['size']} bytes)")
    if len(rcvd) <= 1:
        score += 1; evidence.append("one Received header or none at all, so the message was injected close to the claimed origin")
    if re.search(r'(verify|suspend|confirm|unlock|sign\s*in|password|invoice|payment|urgent|account)', body_text + body_html, re.I):
        score += 1; evidence.append("credential or payment language in the body")

    bm = brand_mismatch(frm, frm_addr)
    if bm:
        brand, domain = bm
        score += 4
        evidence.append(f'display name claims {brand.title()} but the From domain is {domain}, which is not a {brand.title()} domain')
    if all(v == 'none' for v in auth.values()):
        score += 2
        evidence.append('no SPF, DKIM or DMARC result at all on a message claiming to be a known sender')

    if score >= 6:   verdict = 'MALICIOUS'
    elif score >= 3: verdict = 'SUSPICIOUS'
    else:            verdict = 'BENIGN'

    print('=' * 78)
    print(f'FILE      {os.path.basename(path)}')
    print(f'SUBJECT   {subj[:110]}')
    print(f'DATE      {date}')
    print(f'FROM      {frm}')
    print(f'RETURN    {retpath or "(none)"}')
    print(f'REPLY-TO  {replyto or "(none)"}')
    print(f'RECEIVED  {len(rcvd)} hop(s)')
    print(f'AUTH      spf={auth["spf"]} dkim={auth["dkim"]} dmarc={auth["dmarc"]}')
    if attachments:
        for a in attachments:
            label = 'ATTACH' if a['disp'] == 'attachment' else 'INLINE'
            print(f'{label:<10}{a["name"]} | {a["type"]} | {a["size"]} bytes | sha256 {a["sha256"][:32]}...')
    else:
        print('ATTACH    none')
    print(f'URLS      {len(urls)}')
    for u in urls[:8]:
        print(f'          {defang(u)[:120]}')
    if mismatches:
        print('MISMATCH  visible vs real href')
        for vis, real in mismatches[:5]:
            print(f'          text {defang(vis)[:60]}  ->  href {defang(real)[:80]}')
    print(f'VERDICT   {verdict}  (score {score})')
    for e in evidence:
        print(f'          - {e}')

if __name__ == '__main__':
    for p in sys.argv[1:]:
        analyze(p)
