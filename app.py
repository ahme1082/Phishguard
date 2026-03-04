import re
import os
import email
import sqlite3
import argparse
from datetime import datetime
from flask import Flask, request, render_template, redirect, url_for
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024

DB = 'scans.db'

def init_db():
    conn = sqlite3.connect(DB)
    conn.execute('''CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scanned_at TEXT NOT NULL,
        subject TEXT,
        sender TEXT,
        score INTEGER NOT NULL,
        verdict TEXT NOT NULL,
        flags TEXT,
        snippet TEXT
    )''')
    conn.commit()
    conn.close()

def save_scan(subject, sender, score, verdict, flags, snippet):
    conn = sqlite3.connect(DB)
    conn.execute('''INSERT INTO scans (scanned_at,subject,sender,score,verdict,flags,snippet)
        VALUES (?,?,?,?,?,?,?)''',
        (datetime.now().strftime('%b %d, %Y %I:%M %p'),
         subject or '(no subject)', sender or '(unknown)',
         score, verdict, ' | '.join(flags), snippet[:200] if snippet else ''))
    conn.commit()
    conn.close()

def get_history():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute('SELECT * FROM scans ORDER BY id DESC')
    rows = c.fetchall()
    conn.close()
    return rows

def delete_scan(scan_id):
    conn = sqlite3.connect(DB)
    conn.execute('DELETE FROM scans WHERE id = ?', (scan_id,))
    conn.commit()
    conn.close()

URGENT_WORDS = [
    'urgent','immediately','verify now','account suspended','act now',
    'limited time','confirm your identity','unusual activity','you have been selected',
    'your account will be closed','click here now','validate your account',
    'security alert','your password has expired','unauthorized access',
    'update your information','winner','congratulations','you won',
    'claim your prize','free gift','exclusively for you','expires today'
]

SUSPICIOUS_DOMAINS = [
    'bit.ly','tinyurl.com','goo.gl','t.co','ow.ly','short.io',
    'rebrand.ly','cutt.ly','is.gd','buff.ly','tiny.cc'
]

TRUSTED_DOMAINS = [
    'google.com','microsoft.com','apple.com','amazon.com','facebook.com',
    'paypal.com','chase.com','bankofamerica.com','wellsfargo.com','irs.gov',
    'umn.edu','linkedin.com','github.com','dropbox.com','icloud.com'
]

def extract_urls(text):
    return re.findall(r'https?://[^\s<>"\']+', text)

BRAND_VARIANTS = {
    'paypal':    ['paypa1', 'paypa-l', 'pay-pal', 'paypai'],
    'microsoft': ['micros0ft', 'microsofi', 'micosoft'],
    'apple':     ['app1e', 'appie', 'appl3'],
    'google':    ['g00gle', 'googie', 'g0ogle'],
    'amazon':    ['arnazon', 'amazom', 'amaz0n'],
    'facebook':  ['faceb00k', 'facebok', 'faceboook'],
    'netflix':   ['netf1ix', 'netfiix', 'nettflix'],
    'linkedin':  ['1inkedin', 'linkedln', 'linke din'],
    'chase':     ['chas3', 'chaise'],
    'irs':       ['ir5', 'irs-gov'],
}

def check_sender_spoof(sender):
    if not sender:
        return []
    flags = []
    sender_lower = sender.lower()
    domain_match = re.search(r'@([\w.\-]+)', sender_lower)
    actual = domain_match.group(1) if domain_match else sender_lower

    # Check exact brand in domain but not the real domain
    for trusted in TRUSTED_DOMAINS:
        brand = trusted.split('.')[0]
        if brand in actual and trusted not in actual:
            flags.append(f'Sender appears to spoof {trusted} (actual domain: {actual})')

    # Check misspelled brand variants in sender domain
    for real_brand, variants in BRAND_VARIANTS.items():
        for variant in variants:
            if variant in actual:
                flags.append(f'Sender domain contains misspelled brand name "{variant}" — likely spoofing {real_brand}.com')
                break

    return flags

def analyze_email(subject, sender, body):
    flags = []
    score = 0
    text_lower = (subject + ' ' + body).lower()

    # 1. Urgency language
    found = [w for w in URGENT_WORDS if w in text_lower]
    if found:
        pts = min(len(found) * 8, 30)
        score += pts
        flags.append(f'Urgency/scare language detected ({len(found)} trigger word{"s" if len(found)>1 else ""}): {", ".join(found[:3])}')

    # 2. Shortened URLs
    urls = extract_urls(body)
    short = [u for u in urls if any(d in u for d in SUSPICIOUS_DOMAINS)]
    if short:
        score += 20
        flags.append(f'Shortened/masked URL{"s" if len(short)>1 else ""} detected ({len(short)}): {short[0]}')

    # 3. Many links
    if len(urls) > 5:
        score += 10
        flags.append(f'Unusually high number of links ({len(urls)} URLs found)')

    # 4. Sender spoofing
    spoof = check_sender_spoof(sender)
    if spoof:
        score += 30
        flags.extend(spoof)

    # 5. Requests personal info
    info = re.findall(r'(password|social security|ssn|credit card|bank account|routing number|pin|date of birth)', text_lower)
    if info:
        unique = list(set(info))
        score += min(len(unique) * 15, 30)
        flags.append(f'Requests sensitive info: {", ".join(unique[:3])}')

    # 6. No/suspicious sender
    if not sender or sender.strip() == '':
        score += 10
        flags.append('No sender address found')
    elif re.match(r'^[a-z0-9]{10,}@', sender.lower()):
        score += 8
        flags.append('Sender address looks auto-generated')

    # 7. Misspelled brand names
    spoofed = re.findall(r'(paypa1|arnazon|micros0ft|app1e|g00gle|faceb00k|netf1ix)', text_lower)
    if spoofed:
        score += 25
        flags.append(f'Misspelled brand name (visual spoofing): {", ".join(set(spoofed))}')

    score = min(score, 100)

    if score >= 70:
        verdict = 'PHISHING'
    elif score >= 40:
        verdict = 'SUSPICIOUS'
    else:
        verdict = 'LIKELY SAFE'

    return {'score': score, 'verdict': verdict, 'flags': flags,
            'subject': subject, 'sender': sender, 'snippet': body[:300]}

def parse_eml(filepath):
    with open(filepath, 'rb') as f:
        msg = email.message_from_bytes(f.read())
    subject = msg.get('Subject', '')
    sender  = msg.get('From', '')
    body = ''
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() in ('text/plain', 'text/html'):
                try:
                    body += part.get_payload(decode=True).decode('utf-8', errors='replace')
                except:
                    pass
    else:
        try:
            body = msg.get_payload(decode=True).decode('utf-8', errors='replace')
        except:
            body = str(msg.get_payload())
    return subject, sender, body

@app.route('/')
def index():
    return render_template('index.html', result=None, history=get_history())

@app.route('/scan', methods=['POST'])
def scan():
    subject = request.form.get('subject', '').strip()
    sender  = request.form.get('sender', '').strip()
    body    = request.form.get('body', '').strip()
    file    = request.files.get('file')
    if file and file.filename:
        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)
        subject, sender, body = parse_eml(filepath)
        os.remove(filepath)
    if not body and not subject:
        return redirect(url_for('index'))
    result = analyze_email(subject, sender, body)
    save_scan(result['subject'], result['sender'], result['score'], result['verdict'], result['flags'], result['snippet'])
    return render_template('index.html', result=result, history=get_history())

@app.route('/delete/<int:scan_id>', methods=['POST'])
def delete(scan_id):
    delete_scan(scan_id)
    return redirect(url_for('index'))

@app.route('/clear', methods=['POST'])
def clear():
    conn = sqlite3.connect(DB)
    conn.execute('DELETE FROM scans')
    conn.commit()
    conn.close()
    return redirect(url_for('index'))

if __name__ == '__main__':
    init_db()
    parser = argparse.ArgumentParser()
    parser.add_argument('--cli',  action='store_true')
    parser.add_argument('--file', type=str)
    args = parser.parse_args()
    if args.cli:
        if args.file:
            s, fr, b = parse_eml(args.file)
        else:
            s  = input('Subject: ')
            fr = input('From:    ')
            print('Body (Ctrl+D when done):')
            import sys; b = sys.stdin.read()
        r = analyze_email(s, fr, b)
        save_scan(r['subject'], r['sender'], r['score'], r['verdict'], r['flags'], r['snippet'])
        print(f'\n{"="*50}\n  PHISHING SCAN RESULT\n{"="*50}')
        print(f'  Subject : {r["subject"]}')
        print(f'  From    : {r["sender"]}')
        print(f'  Score   : {r["score"]}/100')
        print(f'  Verdict : {r["verdict"]}')
        print(f'{"─"*50}')
        for f in r['flags']:
            print(f'  ⚠  {f}')
        if not r['flags']:
            print('  No suspicious indicators found.')
        print(f'{"="*50}\n')
    else:
        print('Starting Phishing Detector on http://127.0.0.1:5001')
        app.run(port=5001, debug=True)
