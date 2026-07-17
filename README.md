# cyberguard-url-scanner
Advanced URL Threat Analysis Engine. A decoupled cybersecurity tool featuring a Python/Flask API backend and a lightweight HTML/JS frontend. Integrates heuristic analysis, lexical telemetry, active HTTP probing, and threat intel providers (VirusTotal &amp; OpenAI) to assess URL risk
You can copy and paste the following directly into your GitHub README.md.


---

🛡️ CyberGuard URL Scanner

A web-based cybersecurity tool that analyzes URLs using heuristic analysis, active HTTP probing, and threat intelligence integrations to identify potentially malicious or suspicious websites.


---

📌 Features

🔍 Detects suspicious URLs using heuristic analysis

🌐 Performs SSRF-safe active HTTP probing

🧠 Analyzes URL lexical patterns and entropy

📊 Generates a risk score with detailed scan reports

🤖 Optional AI-powered security analysis using OpenAI API

🦠 Supports VirusTotal reputation lookup

📱 Fully responsive interface for desktop and mobile

⚡ Fast and lightweight web application



---

🛠️ Tech Stack

Frontend: HTML5, CSS3, JavaScript

Backend: Python, Flask

APIs: OpenAI API, VirusTotal API

Deployment: Render



---

🚀 How It Works

1. Enter the target URL.


2. Select optional security checks.


3. Start the scan.


4. The application performs heuristic analysis and optional threat intelligence lookups.


5. View the security report, risk score, and metadata.




---




assets/home-page.png

Shows the clean and responsive CyberGuard URL Scanner interface.


---

🔹 Scan Result




assets/scan-result.png

Displays heuristic analysis, risk score, lexical telemetry, and probe metadata after scanning.


---

📊 Scan Report Includes

Risk Index

Target Host Information

Heuristic Detection Results

Lexical Telemetry

Active HTTP Probe Status

VirusTotal Reputation (Optional)

OpenAI Security Analysis (Optional)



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

Integrate threat intelligence APIs.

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

Secure SSRF-safe URL validation

Modern cybersecurity-themed UI

Mobile-friendly design

Modular Flask backend

Easy API integration

Suitable for cybersecurity learning and portfolio demonstration



check it here live
https://cyberguard-api-grx6.onrender.com
