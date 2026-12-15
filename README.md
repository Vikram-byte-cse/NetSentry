# 🛡️ NetSentry – Network & Web Security Analyzer

NetSentry is a Python-based defensive cybersecurity analysis tool built using Streamlit. It provides a simple dashboard to inspect HTTP responses, resolve domain names, review website security headers, and scan authorized local networks.

The project is developed as an educational cybersecurity portfolio project.

## 🚀 Features

### 1. HTTP Analyzer
- Send HTTP GET requests to public websites.
- Inspect HTTP response status codes.
- Measure response time.
- View HTTP response headers.
- Apply request timeouts and response-size limits.

### 2. DNS Analyzer
- Resolve domain names.
- Retrieve IPv4 and IPv6 addresses.
- Display DNS resolution results.

### 3. Website Security Header Checker
- Check important HTTP security headers.
- Identify present and missing headers.
- Display the purpose of each security header.

Headers checked:
- Strict-Transport-Security
- Content-Security-Policy
- X-Content-Type-Options
- X-Frame-Options
- Referrer-Policy
- Permissions-Policy

**Note:** Missing security headers are recommendations for improvement and do not automatically confirm a vulnerability.

### 4. Network Scanner
- Integrates Nmap for network scanning.
- Performs fast scans of authorized private or loopback IP targets.
- Identifies open ports and detected services.
- Uses subprocess execution with timeout and output-size restrictions.

**Important:** Nmap must be installed separately for local network scanning. The cloud deployment environment does not automatically have Nmap installed. Public cloud scanning will remain restricted until appropriate security controls are implemented.

### 5. Security Reports
- Export analysis results as JSON.
- Export analysis results as CSV.
- Store scan reports using SQLite.
- Review previously collected findings.

**Storage note:** The current SQLite implementation is intended for local, single-user use. Multi-user report isolation and persistent cloud database storage are planned improvements.

## 🛠️ Technologies Used

- Python
- Streamlit
- Requests
- Pandas
- SQLite
- Socket
- Nmap
- XML parsing

## 📁 Project Structure

```text
NetSentry/
│
├── app.py
├── database.py
├── requirements.txt
├── README.md
├── .gitignore
├── reports/
└── screenshots/
```

## ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd NetSentry
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

### 3. Activate the environment

**Windows:**

```bash
.venv\Scripts\activate
```

### 4. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 5. Install Nmap (for local network scanning)

Install Nmap separately on your computer and ensure its executable is available through your system PATH.

Nmap is not installed automatically through `requirements.txt`.

### 6. Run NetSentry

```bash
streamlit run app.py
```

Open the local URL displayed in your terminal.

## 🔐 Responsible Usage

NetSentry is an educational defensive cybersecurity project.

- Scan only systems you own or have explicit permission to test.
- Do not use the network scanner against unauthorized targets.
- Missing security headers do not automatically indicate confirmed vulnerabilities.
- URL validation provides protective checks but is not a complete guarantee against SSRF attacks.
- This tool is not a substitute for a professional security audit.

## 🔮 Future Improvements

- Authentication and user-specific report access.
- Stronger SSRF and DNS-rebinding protections.
- Persistent cloud database integration.
- Restricted and secure cloud scanning architecture.
- More detailed security analysis.
- Improved report presentation and dashboard visualizations.
- Additional defensive network analysis features.

## 👨‍💻 Project Status

**Current status: Local MVP implemented and tested.**

The four core analyzers, report exports, SQLite storage, and basic URL validation have been implemented and tested locally.

Further security hardening, multi-user support, and cloud deployment preparation are in progress.
