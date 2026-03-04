# PhishGuard — Phishing Email Detector

Built by Ridwaan Ahmed

## What it does
Analyzes emails for phishing indicators, scores them 0–100, and gives a verdict: PHISHING / SUSPICIOUS / LIKELY SAFE.

## Detection checks
- Urgency & scare language
- Shortened/masked URLs (bit.ly, tinyurl, etc.)
- Sender domain spoofing (fake PayPal, Microsoft, etc.)
- Requests for sensitive personal information
- Auto-generated sender addresses
- Misspelled brand names (visual spoofing)
- Unusually high number of links

## How to run

### Web app
```
pip install flask werkzeug
python app.py
```
Then open http://127.0.0.1:5001

### CLI mode
```
python app.py --cli
python app.py --cli --file email.eml
```

## Tech stack
Python · Flask · SQLite · HTML · CSS · JavaScript
