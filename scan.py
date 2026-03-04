#!/usr/bin/env python3
"""
PhishGuard CLI — Phishing Email Analyzer
Usage:
  python scan.py                        (interactive — paste email)
  python scan.py email.eml              (scan a file)
  python scan.py email.txt              (scan a text file)
"""

import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyzer import analyze_email

# ── Terminal colors ──────────────────────────────────────────────────────────
R  = '\033[91m'   # Red
Y  = '\033[93m'   # Yellow
G  = '\033[92m'   # Green
B  = '\033[94m'   # Blue
C  = '\033[96m'   # Cyan
W  = '\033[97m'   # White
DIM= '\033[2m'
BOLD='\033[1m'
RST= '\033[0m'

def color_for_verdict(v):
    return {'PHISHING':R, 'SUSPICIOUS':Y, 'LOW RISK':C, 'LIKELY SAFE':G}.get(v, W)

def draw_bar(score, width=40):
    filled = int((score / 100) * width)
    bar = '█' * filled + '░' * (width - filled)
    return bar

def print_banner():
    print(f"""
{C}╔══════════════════════════════════════════╗
║  {W}{BOLD}PhishGuard{RST}{C} — Email Threat Analyzer       ║
║  {DIM}Built by Ridwaan Ahmed{RST}{C}                   ║
╚══════════════════════════════════════════╝{RST}
""")

def print_result(result):
    v = result['verdict']
    vc = color_for_verdict(v)
    score = result['score']

    print(f"\n{W}{'─'*50}{RST}")
    print(f"  {DIM}FROM    {RST}{W}{result['sender']}{RST}")
    print(f"  {DIM}SUBJECT {RST}{W}{result['subject']}{RST}")
    print(f"  {DIM}URLS    {RST}{W}{result['url_count']} detected{RST}")
    print(f"{W}{'─'*50}{RST}\n")

    print(f"  {DIM}THREAT SCORE{RST}")
    print(f"  {vc}{draw_bar(score)}{RST}  {BOLD}{vc}{score}/100{RST}")
    print()
    print(f"  {DIM}VERDICT{RST}")
    print(f"  {BOLD}{vc}◆  {v}{RST}\n")

    print(f"  {DIM}FINDINGS{RST}")
    for flag in result['flags']:
        safe = 'no major' in flag.lower()
        icon = '✓' if safe else '!'
        col  = G if safe else vc
        print(f"  {col}{icon}  {flag}{RST}")

    print(f"\n{W}{'─'*50}{RST}\n")

def main():
    print_banner()

    raw = ''

    if len(sys.argv) > 1:
        path = sys.argv[1]
        if not os.path.exists(path):
            print(f"{R}File not found: {path}{RST}")
            sys.exit(1)
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            raw = f.read()
        print(f"{DIM}Scanning file: {path}{RST}\n")
    else:
        print(f"{C}Paste the full email content below.")
        print(f"{DIM}When done, press Enter twice then type END and press Enter:{RST}\n")
        lines = []
        while True:
            try:
                line = input()
                if line.strip().upper() == 'END':
                    break
                lines.append(line)
            except EOFError:
                break
        raw = '\n'.join(lines)

    if not raw.strip():
        print(f"{R}No email content provided.{RST}")
        sys.exit(1)

    print(f"\n{C}⚡ Analyzing...{RST}")
    result = analyze_email(raw)
    print_result(result)

if __name__ == '__main__':
    main()
