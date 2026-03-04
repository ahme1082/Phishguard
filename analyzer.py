import re
from urllib.parse import urlparse

# ── Phishing indicator patterns ──────────────────────────────────────────────

URGENCY_PHRASES = [
    r'act now', r'urgent', r'immediately', r'account.*suspend', r'verify.*account',
    r'confirm.*identity', r'unusual.*activity', r'limited time', r'expire[sd]?',
    r'within 24 hours', r'within 48 hours', r'action required', r'your account.*at risk',
    r'click here to (verify|confirm|update|restore)', r'failure to (respond|act|verify)',
    r'you have been selected', r'congratulations.*won', r'claim your',
    r'security alert', r'unauthorized access', r'locked.*account', r'suspended.*account'
]

SUSPICIOUS_KEYWORDS = [
    r'password', r'social security', r'ssn', r'bank account', r'credit card',
    r'wire transfer', r'bitcoin', r'crypto', r'gift card', r'itunes card',
    r'western union', r'verify your', r'validate your', r'update your (payment|billing|account)',
    r'OTP', r'one.time (password|code|pin)', r'login credentials', r'sign in below',
    r'dear (customer|user|member|account holder|valued)', r'dear sir', r'dear madam',
    r'kindly (click|verify|provide|send|forward)',
    r'below is your (invoice|receipt|statement)',
]

TRUSTED_DOMAINS = {
    'google.com', 'gmail.com', 'microsoft.com', 'apple.com', 'amazon.com',
    'paypal.com', 'facebook.com', 'instagram.com', 'twitter.com', 'x.com',
    'linkedin.com', 'github.com', 'umn.edu', 'outlook.com', 'yahoo.com',
    'irs.gov', 'usps.com', 'fedex.com', 'ups.com', 'bankofamerica.com',
    'chase.com', 'wellsfargo.com', 'netflix.com', 'spotify.com', 'adobe.com'
}

SUSPICIOUS_TLDS = ['.xyz', '.top', '.click', '.work', '.gq', '.ml', '.tk',
                   '.cf', '.ga', '.info', '.biz', '.ru', '.cn', '.pw']

def extract_field(text, field):
    pattern = rf'^{field}:\s*(.+)$'
    match = re.search(pattern, text, re.MULTILINE | re.IGNORECASE)
    return match.group(1).strip() if match else 'Unknown'

def extract_urls(text):
    url_pattern = r'https?://[^\s<>"\')\]{}|\\^`]+'
    return re.findall(url_pattern, text, re.IGNORECASE)

def extract_sender_domain(sender):
    match = re.search(r'@([\w.\-]+)', sender)
    return match.group(1).lower() if match else None

def is_domain_spoofed(sender_domain, subject_domain):
    if not sender_domain or not subject_domain:
        return False
    # Check if sender claims to be a trusted brand but domain doesn't match
    for trusted in TRUSTED_DOMAINS:
        brand = trusted.split('.')[0]
        if brand in subject_domain.lower() and trusted not in sender_domain:
            return True
    return False

def check_url_suspicion(url):
    issues = []
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()

        # IP address instead of domain
        if re.match(r'\d+\.\d+\.\d+\.\d+', domain):
            issues.append(f'IP address used as URL: {domain}')

        # Suspicious TLD
        for tld in SUSPICIOUS_TLDS:
            if domain.endswith(tld):
                issues.append(f'Suspicious domain extension: {domain}')
                break

        # URL shorteners
        shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly',
                      'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly']
        for s in shorteners:
            if s in domain:
                issues.append(f'URL shortener detected: {domain}')
                break

        # Brand name in subdomain (e.g. paypal.scammer.com)
        parts = domain.split('.')
        if len(parts) > 2:
            subdomain = '.'.join(parts[:-2])
            for trusted in TRUSTED_DOMAINS:
                brand = trusted.split('.')[0]
                if brand in subdomain:
                    issues.append(f'Brand name in subdomain (possible spoof): {domain}')
                    break

        # Excessive hyphens
        if domain.count('-') >= 3:
            issues.append(f'Excessive hyphens in domain: {domain}')

        # Long random-looking domain
        main_domain = parts[-2] if len(parts) >= 2 else domain
        if len(main_domain) > 20 and re.search(r'\d{4,}', main_domain):
            issues.append(f'Long suspicious domain: {domain}')

    except Exception:
        pass
    return issues

def analyze_email(raw_text):
    flags = []
    score = 0

    # ── Extract metadata ─────────────────────────────────────────────────────
    subject = extract_field(raw_text, 'Subject')
    sender  = extract_field(raw_text, 'From')
    reply_to = extract_field(raw_text, 'Reply-To')

    # ── Check sender domain ──────────────────────────────────────────────────
    sender_domain = extract_sender_domain(sender)
    reply_domain  = extract_sender_domain(reply_to)

    if sender_domain:
        base = '.'.join(sender_domain.split('.')[-2:])
        if base not in TRUSTED_DOMAINS:
            for tld in SUSPICIOUS_TLDS:
                if sender_domain.endswith(tld):
                    flags.append(f'Sender uses suspicious domain extension: {sender_domain}')
                    score += 20
                    break

    # Reply-To mismatch
    if reply_to != 'Unknown' and sender_domain and reply_domain:
        if sender_domain != reply_domain:
            flags.append(f'Reply-To domain differs from sender: {reply_domain} vs {sender_domain}')
            score += 25

    # ── Urgency language ─────────────────────────────────────────────────────
    urgency_found = []
    body = raw_text.lower()
    for pattern in URGENCY_PHRASES:
        if re.search(pattern, body, re.IGNORECASE):
            urgency_found.append(pattern.replace(r'.*', ' ').replace(r'[sd]?','').replace(r'\.','').strip())
    if urgency_found:
        count = len(urgency_found)
        flags.append(f'Urgency/pressure language detected ({count} instance{"s" if count>1 else ""})')
        score += min(count * 8, 30)

    # ── Suspicious keywords ──────────────────────────────────────────────────
    kw_found = []
    for pattern in SUSPICIOUS_KEYWORDS:
        if re.search(pattern, body, re.IGNORECASE):
            kw_found.append(re.sub(r'[()\\.*+?^${}|[\]]', '', pattern).strip())
    if kw_found:
        count = len(kw_found)
        flags.append(f'Sensitive keyword{"s" if count>1 else ""} detected: {", ".join(kw_found[:4])}{"…" if count>4 else ""}')
        score += min(count * 5, 25)

    # ── URL analysis ─────────────────────────────────────────────────────────
    urls = extract_urls(raw_text)
    url_issues = []
    for url in urls:
        issues = check_url_suspicion(url)
        url_issues.extend(issues)

    if url_issues:
        for issue in url_issues[:3]:
            flags.append(issue)
        score += min(len(url_issues) * 12, 30)

    # Mismatched link text vs href (look for HTML anchors)
    anchor_pattern = r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>([^<]+)</a>'
    for href, text in re.findall(anchor_pattern, raw_text, re.IGNORECASE):
        href_domain = urlparse(href).netloc.lower()
        text_domain = urlparse(text).netloc.lower() if text.startswith('http') else ''
        if text_domain and href_domain and href_domain != text_domain:
            flags.append(f'Link text does not match actual URL destination')
            score += 20
            break

    # ── Excessive caps / exclamation marks ───────────────────────────────────
    words = re.findall(r'\b[A-Z]{4,}\b', raw_text)
    if len(words) >= 5:
        flags.append(f'Excessive capitalization detected ({len(words)} all-caps words)')
        score += 10

    exclaims = raw_text.count('!')
    if exclaims >= 3:
        flags.append(f'Excessive exclamation marks ({exclaims})')
        score += 8

    # ── Generic greeting ─────────────────────────────────────────────────────
    if re.search(r'dear (customer|user|member|valued|account holder|sir|madam)', body):
        flags.append('Generic greeting used — sender does not know your name')
        score += 10

    # ── No flags ─────────────────────────────────────────────────────────────
    if not flags:
        flags.append('No major phishing indicators detected')

    # ── Cap score ────────────────────────────────────────────────────────────
    score = min(score, 100)

    # ── Verdict ──────────────────────────────────────────────────────────────
    if score >= 70:
        verdict = 'PHISHING'
    elif score >= 40:
        verdict = 'SUSPICIOUS'
    elif score >= 15:
        verdict = 'LOW RISK'
    else:
        verdict = 'LIKELY SAFE'

    return {
        'subject':  subject,
        'sender':   sender,
        'score':    score,
        'verdict':  verdict,
        'flags':    flags,
        'url_count': len(urls),
        'raw_preview': raw_text[:300].strip()
    }
