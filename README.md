# 🛡️ NetSentry – Network & Web Security Analyzer

**NetSentry** is a Python-based defensive cybersecurity analysis tool built using Streamlit. It provides a dashboard for domain resolution, HTTP analysis, website security-header inspection, authorized network scanning, and security report management.

The project demonstrates practical applications of Python, networking concepts, web security, and defensive cybersecurity practices.

🌐 **Live Application:** https://netsentry-security.streamlit.app/

## 🚀 Features

### 1. HTTP Analyzer
- Send HTTP GET requests to public websites.
- Inspect HTTP response status codes.
- Measure response time.
- View HTTP response headers.
- Apply request timeouts and response-size limits.
- Includes URL validation and request restrictions.

### 2. DNS Analyzer
- Resolve domain names.
- Retrieve IPv4 and IPv6 addresses.
- Display DNS resolution results.
- View domain resolution information.

### 3. Website Security Header Checker
Checks important HTTP security headers and identifies which are present or missing.

Headers checked:
- Strict-Transport-Security
- Content-Security-Policy
- X-Content-Type-Options
- X-Frame-Options
- Referrer-Policy
- Permissions-Policy

**Note:** Missing security headers are recommendations for improvement and do not automatically confirm a vulnerability.

### 4. Network Scanner
- Integrates Nmap for authorized local network scanning.
- Performs fast scans of permitted private or loopback IP targets.
- Identifies open ports and detected services.
- Uses subprocess execution with timeout and output-size restrictions.

**Important:** Nmap must be installed separately for local scanning. Network scanning is disabled in the cloud deployment.

### 5. Security Reports
- Export analysis results as JSON.
- Export analysis results as CSV.
- Store local scan reports using SQLite.
- Review previously collected findings.
- Support session-based report storage in cloud mode.

## ☁️ Deployment Configuration

NetSentry is deployed using Streamlit Community Cloud.

**Cloud deployment configuration:**

| Feature | Cloud status |
|---|---|
| Dashboard | Available |
| DNS Analyzer | Enabled |
| HTTP Analyzer | Disabled |
| Security Header Checker | Disabled |
| Nmap Network Scanner | Disabled |
| Report storage | Session-based |

HTTP analysis, security-header checking, and Nmap scanning are disabled in the cloud deployment to limit security risks.

The cloud deployment uses session-based report storage rather than a shared SQLite database. Reports may not survive a session reset or application restart.

For local use, the corresponding environment variables can enable the additional modules.

## 🛠️ Technologies Used

- **Python** – Core programming language
- **Streamlit** – Web application framework
- **Requests** – HTTP communication
- **Pandas** – Data processing and CSV exports
- **SQLite** – Local report storage
- **Socket** – DNS resolution
- **Nmap** – Network scanning
- **XML parsing** – Processing Nmap scan results
- **JSON** – Report export

## 📁 Project Structure

```text
NetSentry/
│
├── app.py
├── database.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── screenshots/
│   ├── dashboard.png
│   ├── dns-analyzer.png
│   ├── http-analyzer.png
│   ├── security-checker.png
│   └── nmap-scanner.png
│
└── reports/
```

## ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/Vikram-byte-cse/NetSentry.git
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

### 5. Install Nmap

Install Nmap separately if you want to use the local network scanner.

Ensure that the Nmap executable is available through your system PATH.

Nmap is not automatically installed through `requirements.txt`.

### 6. Configure local features

In Windows Command Prompt, set the following environment variables before starting the application:

```cmd
set NETSENTRY_ENABLE_NMAP=1
set NETSENTRY_ENABLE_WEB_ANALYSIS=1
set NETSENTRY_STORAGE_MODE=sqlite
```

These settings enable the local Nmap scanner, HTTP and security-header analysis, and SQLite report storage.

### 7. Run the application

```bash
streamlit run app.py
```

Open the local URL displayed in your terminal.

## 🔐 Responsible Usage and Security

NetSentry is an educational defensive cybersecurity project.

- Scan only systems you own or have explicit permission to test.
- Do not perform unauthorized network scanning.
- Missing security headers do not automatically indicate confirmed vulnerabilities.
- URL validation provides protective checks but is not a complete guarantee against SSRF or DNS-rebinding attacks.
- Rate limiting is session-based and is not a global production-grade rate limiter.
- The application is not a substitute for a professional security audit.

## 🔮 Future Improvements

- Authentication and user-specific report access.
- Stronger SSRF and DNS-rebinding protections.
- Persistent cloud database integration.
- Secure cloud scanning architecture.
- More detailed security analysis.
- Improved report presentation and dashboard visualizations.
- Additional defensive network analysis features.

## 👨‍💻 Project Status

**Current Status: MVP implemented, locally tested, and deployed on Streamlit Community Cloud.**

The project includes four core analysis modules, JSON and CSV report exports, SQLite-based local report storage, session-based cloud report storage, basic URL validation, and deployment-specific security restrictions.

Further security hardening, authentication, multi-user support, and persistent cloud storage are planned improvements.

---

**Developed as an educational cybersecurity portfolio project.**
