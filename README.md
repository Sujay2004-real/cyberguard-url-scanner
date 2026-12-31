# CyberGuard URL Scanner

<img src="docs/images/banner.svg" width="100%" alt="A fake PayPal address with three parts marked: login in host, plus 25; posing as PayPal, plus 58; bait word, plus 18. Score 100, likely malicious.">

The public demo is a passive URL risk scanner with a Python/Flask API and an HTML/JavaScript frontend. It analyzes URL patterns and checks a local blocklist without visiting the submitted site or sending the URL to third-party services. The server can refresh its URLhaus blocklist snapshot at startup without sending any scan data.

## Features

- Heuristic analysis of suspicious URL patterns
- Lexical analysis, including character entropy
- Matching against a local blocklist
- A risk score with findings and lexical details
- Responsive interface for desktop and mobile

## Tech Stack

Frontend: HTML5, CSS3, JavaScript

Backend: Python, Flask

Deployment: Render

## How It Works

1. Enter a URL and select **Scan**.
2. The server checks the URL's structure and compares it with the local blocklist.
3. Review the risk score and findings. A low score does not mean the site is safe.

## Scan Report

The report includes the risk score, normalized hostname, heuristic and blocklist findings, and lexical details.

## Optional Local HTTP Probe

The hosted demo remains passive. To enable the optional probe on your own machine, start Flask bound to loopback from Bash:

```bash
FLASK_HOST=127.0.0.1 ENABLE_HTTP_PROBE=1 python app.py
```

Open the URL printed by Flask and select **Optional local HTTP probe** before scanning. This sends an HTTP HEAD request to the site on port 80 or 443, only over validated public IPv4 addresses. The probe follows at most two redirects, does not download a response body, and skips URLs that match the local blocklist. Reachability does not affect the risk score.

Do not expose the opt-in server through a public proxy or tunnel. The API does not send submitted URLs to reputation providers or AI services.

Run the offline probe tests with:

```bash
python -B -m unittest discover -s tests
```



---

📂 Project Structure

CyberGuard-URL-Scanner/
│
├── static/
│   ├── css/
│   ├── js/
│   └── images/
│
├── templates/
│   └── index.html
│
├── app.py
├── requirements.txt
├── README.md
└── LICENSE


---

🎯 Project Objectives

Identify suspicious and potentially malicious URLs.

Demonstrate practical cybersecurity concepts.

Explain the signals behind a risk score.

Provide an easy-to-use security analysis platform.

Improve awareness of phishing and malicious websites.



---

🔮 Future Improvements

WHOIS Lookup

DNS Reputation Analysis

Machine Learning-based URL Classification

PDF Report Export

Scan History Dashboard

User Authentication

Additional Threat Intelligence APIs



---

⭐ Key Highlights

Passive scans do not contact the submitted site

Modern cybersecurity-themed UI

Mobile-friendly design

Modular Flask backend

Easy API integration

Suitable for cybersecurity learning and portfolio demonstration



check it here live
https://cyberguard-api-grx6.onrender.com
