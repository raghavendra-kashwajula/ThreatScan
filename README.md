# 🛡️ ThreatScan — AI-Powered Malicious URL Detector

<div align="center">

![ThreatScan Banner](https://img.shields.io/badge/ThreatScan-v2.0-00d4ff?style=for-the-badge&logo=shield&logoColor=black)
![GitHub Pages](https://img.shields.io/badge/GitHub_Pages-Live-00e88a?style=for-the-badge&logo=github&logoColor=white)
![Claude AI](https://img.shields.io/badge/Claude_AI-Integrated-7c3aed?style=for-the-badge&logo=anthropic&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.10+-3776ab?style=for-the-badge&logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-ff4b4b?style=for-the-badge&logo=streamlit&logoColor=white)

**[🔗 Live Demo](https://your-github-username.github.io/threatscan/) · [📊 Streamlit App](#streamlit-backend) · [📖 Docs](#how-it-works)**

</div>

---

## Overview

ThreatScan is a production-grade cybersecurity tool that detects malicious, phishing, and suspicious URLs using a **13-layer heuristic analysis engine** combined with **Claude AI threat intelligence**.

Built as part of a BTech CSE lab project, ThreatScan demonstrates:
- Custom security algorithm design
- AI/LLM API integration
- Full-stack development (HTML + Python + SQLite)
- Production UI/UX engineering

---

## Features

| Feature | Description |
|---|---|
| 🎯 13-Layer Heuristics | HTTPS, IP hostname, TLD reputation, phishing keywords, brand spoofing, typosquatting, and more |
| 🤖 Claude AI Analysis | Threat categorization, confidence score, and actionable recommendations |
| 📋 Bulk Scanner | Scan up to 50 URLs at once with CSV export |
| 📊 Analytics Dashboard | Charts, trends, and threat statistics from scan history |
| 🗄️ SQLite Backend | Persistent storage with Streamlit dashboard and SQL query interface |
| ⬇️ Export Reports | Download full JSON reports for documentation |
| 🔗 GitHub Pages | Zero-server deployment — works directly in a browser |

---

## Quick Start

### Option 1 — Browser (No Setup)

Just open `index.html` in any browser, or visit the live demo:
```
https://your-github-username.github.io/threatscan/
```

### Option 2 — Streamlit Dashboard (Full Backend)

```bash
# Clone the repo
git clone https://github.com/your-github-username/threatscan.git
cd threatscan

# Install dependencies
pip install -r requirements.txt

# Set your API key
export ANTHROPIC_API_KEY=your_key_here

# Run the dashboard
streamlit run app.py
```

Open `http://localhost:8501` in your browser.

---

## How It Works

```
URL Input
    │
    ▼
┌─────────────────────────────────────┐
│         URL Parser                  │
│  (protocol, host, path, params)     │
└─────────────────┬───────────────────┘
                  │
    ┌─────────────▼─────────────┐
    │     Heuristic Engine      │
    │   13 parallel checks:     │
    │   • HTTPS check    +15    │
    │   • IP hostname    +30    │
    │   • Suspicious TLD +20    │
    │   • Phishing words +7ea   │
    │   • Executable ext +40    │
    │   • Brand spoofing +35    │
    │   • Typosquatting  +35    │
    │   • Base64 payload +22    │
    │   • URL shortener  +20    │
    │   • URL length     +8–15  │
    │   • Subdomain depth +10   │
    │   • Redirect chain +15    │
    │   • Protocol safety +50   │
    └─────────────┬─────────────┘
                  │
    ┌─────────────▼─────────────┐
    │   Weighted Scoring        │
    │   × sensitivity mult      │
    │   cap at 100              │
    └─────────────┬─────────────┘
                  │
    ┌─────────────▼─────────────┐
    │   Claude AI Analysis      │
    │   (threat category,       │
    │    confidence, rec)       │
    └─────────────┬─────────────┘
                  │
                  ▼
            Full Report
     (gauge, flags, checks, AI)
```

### Risk Thresholds

| Score | Verdict | Meaning |
|---|---|---|
| 0 – 24 | 🟢 LIKELY SAFE | No major indicators found |
| 25 – 59 | 🟡 SUSPICIOUS | Some indicators — proceed with caution |
| 60 – 100 | 🔴 HIGH RISK | Multiple strong indicators — do not visit |

---

## Project Structure

```
threatscan/
├── index.html          ← Standalone webpage (GitHub Pages)
├── app.py              ← Streamlit dashboard (6 pages)
├── database.py         ← SQLite helper class
├── heuristics.py       ← Python detection engine (13 checks)
├── requirements.txt    ← Python dependencies
├── threatscan.db       ← SQLite database (auto-created)
├── .streamlit/
│   └── config.toml     ← Dark theme config
└── README.md
```

---

## Tech Stack

- **Frontend:** HTML5, CSS3, Vanilla JS (no frameworks)
- **Backend:** Python 3.10+, Streamlit, SQLite3
- **AI:** Anthropic Claude (claude-sonnet-4-20250514)
- **Charts:** Plotly
- **Hosting:** GitHub Pages (frontend) + local Streamlit (backend)

---

## Screenshots

> Add screenshots here after deployment

---

## License

MIT License — free to use, modify, and distribute.

---

<div align="center">

Built by **[Raghavendra](https://github.com/your-github-username)** · BTech CSE 2026  
⭐ Star this repo if you found it useful!

</div>
