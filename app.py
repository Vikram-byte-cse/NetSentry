import os
import streamlit as st
import requests
import socket
import ipaddress
import subprocess
import shutil
import time
import json
import pandas as pd
import xml.etree.ElementTree as ET

from urllib.parse import urlparse
from datetime import datetime, timezone

from database import (
    initialize_database,
    save_report as db_save_report,
    get_reports as db_get_reports
)

# -----------------------------------
# 1. PAGE CONFIGURATION
# -----------------------------------

st.set_page_config(
    page_title="NetSentry",
    page_icon="🛡️",
    layout="wide"
)

# -----------------------------------
# NETSENTRY PROFESSIONAL UI
# -----------------------------------

st.markdown("""
<style>

.stApp {
    background-color: #F4F7FC;
}

.block-container {
    padding-top: 2rem;
    padding-bottom: 3rem;
    max-width: 1250px;
}

[data-testid="stSidebar"] {
    background-color: #101C32;
}

[data-testid="stSidebar"] * {
    color: #E5EDF8;
}

h1, h2, h3 {
    color: #14243D;
    font-weight: 700;
}

[data-testid="stMetric"] {
    background: white;
    padding: 18px;
    border-radius: 12px;
    border: 1px solid #E2E8F0;
    box-shadow: 0 2px 8px rgba(15, 23, 42, 0.04);
}

.stButton > button {
    background-color: #2563EB;
    color: white;
    border: none;
    border-radius: 9px;
    padding: 0.55rem 1rem;
    font-weight: 600;
    transition: 0.2s;
}

.stButton > button:hover {
    background-color: #1D4ED8;
    color: white;
    border: none;
}

.stTextInput input,
.stTextArea textarea,
.stSelectbox div[data-baseweb="select"] {
    border-radius: 8px;
}

.stTabs [data-baseweb="tab-list"] {
    gap: 12px;
}

.stTabs [data-baseweb="tab"] {
    border-radius: 8px;
    padding: 10px 16px;
    font-weight: 600;
}

div[data-testid="stDataFrame"] {
    border: 1px solid #E2E8F0;
    border-radius: 10px;
}

</style>
""", unsafe_allow_html=True)

with st.sidebar:

    st.markdown("""
    <div style="text-align:center;padding:15px 0;">
        <div style="font-size:42px;">🛡️</div>
        <h2 style="color:white;margin:0;">NetSentry</h2>
        <p style="color:#94A3B8;font-size:11px;">
            SECURITY ANALYZER
        </p>
    </div>
    """, unsafe_allow_html=True)

    st.divider()

    st.markdown("### Navigation")
    st.caption("Use the analysis tabs on the dashboard.")

    st.divider()

    st.markdown("### About")
    st.caption(
        "An educational defensive cybersecurity project "
        "for authorized security analysis."
    )

    st.divider()

    st.caption("NetSentry | Student Project")
# -----------------------------------
# REPORT STORAGE CONFIGURATION
# -----------------------------------

REPORT_STORAGE_MODE = os.environ.get(
    "NETSENTRY_STORAGE_MODE",
    "session"
).lower()

if REPORT_STORAGE_MODE not in ("session", "sqlite"):
    raise ValueError("Invalid report storage mode.")

if REPORT_STORAGE_MODE == "sqlite":
    initialize_database()

if "session_reports" not in st.session_state:
    st.session_state.session_reports = []

# -----------------------------------
# 2. HTTP SESSION AND SECURITY SETTINGS
# -----------------------------------

HTTP_TIMEOUT = (5, 10)
MAX_RESPONSE_SIZE = 1_000_000
MAX_NMAP_OUTPUT = 1_000_000
# Nmap is disabled by default.
# Enable only on your authorized local testing machine.
ENABLE_NMAP = (
    os.environ.get("NETSENTRY_ENABLE_NMAP", "0") == "1"
)
# Website analysis disabled by default in cloud mode
ENABLE_WEB_ANALYSIS = (
    os.environ.get("NETSENTRY_ENABLE_WEB_ANALYSIS", "0") == "1"
)
http_session = requests.Session()
http_session.trust_env = False

HTTP_HEADERS = {
    "User-Agent": "NetSentry-Educational/1.0"
}


# -----------------------------------
# 3. SECURITY HEADER DEFINITIONS
# -----------------------------------

SECURITY_HEADERS = {
    "Strict-Transport-Security":
        "Helps enforce HTTPS connections.",

    "Content-Security-Policy":
        "Helps reduce certain content injection risks.",

    "X-Content-Type-Options":
        "Helps prevent MIME type sniffing.",

    "X-Frame-Options":
        "Helps control framing and clickjacking risks.",

    "Referrer-Policy":
        "Controls referrer information sharing.",

    "Permissions-Policy":
        "Controls access to selected browser features."
}



# -----------------------------------
# 4. REPORT STORAGE FUNCTIONS
# -----------------------------------

def save_report(category, target, findings, status="Completed"):

    scan_date = datetime.now(timezone.utc).isoformat()

    if REPORT_STORAGE_MODE == "sqlite":

        db_save_report(
            scan_type=category,
            target=target,
            scan_date=scan_date,
            findings=findings,
            status=status
        )

    else:

        report = {
            "id": len(st.session_state.session_reports) + 1,
            "scan_type": category,
            "target": target,
            "scan_date": scan_date,
            "findings": findings,
            "status": status
        }

        st.session_state.session_reports.insert(0, report)


def load_reports():

    if REPORT_STORAGE_MODE == "sqlite":
        return db_get_reports()

    return st.session_state.session_reports



# -----------------------------------
# 5. RATE LIMITING
# -----------------------------------

def enforce_rate_limit(action, max_requests=5, window_seconds=60):
    """
    Per-Streamlit-session rate limiting.
    This is not a global production rate limiter.
    """

    current_time = time.monotonic()

    if "rate_limits" not in st.session_state:
        st.session_state.rate_limits = {}

    requests_list = st.session_state.rate_limits.get(action, [])

    requests_list = [
        timestamp
        for timestamp in requests_list
        if current_time - timestamp < window_seconds
    ]

    if len(requests_list) >= max_requests:

        st.warning(
            f"Rate limit reached for {action}. "
            f"Please wait before trying again."
        )

        return False

    requests_list.append(current_time)

    st.session_state.rate_limits[action] = requests_list

    return True


# -----------------------------------
# 6. PUBLIC URL VALIDATION
# -----------------------------------

def validate_public_url(url):
    """Validate a public HTTP or HTTPS URL."""

    if not isinstance(url, str) or not url.strip():
        raise ValueError("Please enter a website URL.")

    parsed = urlparse(url.strip())

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Invalid website URL.")

    hostname = parsed.hostname

    # Block direct IP address input
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise ValueError(
            "Direct IP addresses are not allowed. "
            "Enter a public domain name."
        )

    # Validate the port
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid website port.")

    if port is not None and port not in (80, 443):
        raise ValueError("Only ports 80 and 443 are allowed.")

    # Resolve the domain
    try:
        addresses = socket.getaddrinfo(
            hostname,
            port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM
        )

    except socket.gaierror:
        raise ValueError("Domain could not be resolved.")

    if not addresses:
        raise ValueError("No IP addresses were found.")

    # Reject non-public IP addresses
    for address in addresses:

        ip = ipaddress.ip_address(address[4][0])

        if not ip.is_global:
            raise ValueError(
                "Private, local or reserved IP addresses are blocked."
            )

    return parsed


# -----------------------------------
# 7. BOUNDED HTTP REQUEST FUNCTION
# -----------------------------------

def fetch_public_response(url):
    """
    Validate a public URL, request without following redirects,
    and limit the amount of response data downloaded.
    """

    validate_public_url(url)

    start_time = time.perf_counter()

    response = http_session.get(
        url,
        timeout=HTTP_TIMEOUT,
        allow_redirects=False,
        headers=HTTP_HEADERS,
        stream=True
    )

    try:

        content_length = response.headers.get("Content-Length")

        if content_length:

            try:
                if int(content_length) > MAX_RESPONSE_SIZE:
                    raise ValueError(
                        "Website response exceeds the 1 MB limit."
                    )
            except ValueError as error:
                if "exceeds" in str(error):
                    raise
                raise ValueError("Invalid response Content-Length.")

        downloaded = 0

        for chunk in response.iter_content(chunk_size=16384):

            downloaded += len(chunk)

            if downloaded > MAX_RESPONSE_SIZE:
                raise ValueError(
                    "Website response exceeds the 1 MB limit."
                )

        elapsed = (
            time.perf_counter() - start_time
        ) * 1000

        return {
            "status_code": response.status_code,
            "response_time_ms": round(elapsed, 2),
            "response_headers": dict(response.headers)
        }

    finally:
        response.close()


# -----------------------------------
# 8. DASHBOARD TABS
# -----------------------------------

# -----------------------------------
# DASHBOARD HEADER
# -----------------------------------

# -----------------------------------
# NETSENTRY DASHBOARD HEADER
# -----------------------------------

st.markdown(
    """
    <div style="
        background: linear-gradient(120deg, #101C32, #1D4ED8);
        padding: 30px;
        border-radius: 16px;
        margin-bottom: 20px;
    ">
        <p style="color:#BFDBFE; letter-spacing:2px;">
            NETSENTRY / SECURITY CENTER
        </p>
        <h1 style="color:white;">
            Network Security Dashboard
        </h1>
        <p style="color:#DBEAFE;">
            Analyze websites, inspect DNS and review
            security configurations.
        </p>
    </div>
    """,
    unsafe_allow_html=True
)

st.markdown("### Security Analysis")
st.caption("Select a module to begin your security analysis.")


tab1, tab2, tab3, tab4 = st.tabs([
    "🌐 HTTP Analyzer",
    "🔎 DNS Analyzer",
    "🛡️ Security Checker",
    "📡 Network Scanner"
])


# -----------------------------------
# 9. HTTP ANALYZER
# -----------------------------------

with tab1:

    st.header("Website HTTP Analyzer")

    url = st.text_input(
        "Enter a public website URL",
        placeholder="https://example.com"
    )

    if not ENABLE_WEB_ANALYSIS:
        st.info(
            "HTTP Analyzer is temporarily disabled in cloud mode."
        )

    if st.button(
        "Analyze Website",
        disabled=not ENABLE_WEB_ANALYSIS
    ):

        if enforce_rate_limit("http", 5, 60):

            try:

                findings = fetch_public_response(url)

                save_report(
                    "HTTP Analysis",
                    url,
                    findings
                )

                st.success("HTTP analysis completed.")

                col1, col2 = st.columns(2)

                col1.metric(
                    "HTTP Status",
                    findings["status_code"]
                )

                col2.metric(
                    "Response Time",
                    f"{findings['response_time_ms']} ms"
                )

                st.subheader("Response Headers")
                st.json(findings["response_headers"])

                status = findings["status_code"]

                if 300 <= status < 400:

                    st.info(
                        "A redirect was returned. It was not followed."
                    )

                elif status >= 400:

                    st.warning(
                        "The server returned an HTTP error response."
                    )

            except (
                ValueError,
                requests.RequestException,
                OSError
            ) as error:

                st.error(str(error))


# -----------------------------------
# 10. DNS ANALYZER
# -----------------------------------

with tab2:

    st.header("Domain & IP Analyzer")

    domain = st.text_input(
        "Enter a domain name",
        placeholder="example.com"
    )

    if st.button("Analyze DNS"):

        if enforce_rate_limit("dns", 5, 60):

            try:

                parsed_domain = urlparse(
                    "//" + domain.strip()
                )

                hostname = parsed_domain.hostname

                if (
                    not hostname
                    or parsed_domain.port
                    or parsed_domain.username
                    or parsed_domain.password
                    or parsed_domain.path
                    or parsed_domain.query
                    or parsed_domain.fragment
                ):
                    raise ValueError("Enter a valid domain name.")

                results = socket.getaddrinfo(
                    hostname,
                    None,
                    type=socket.SOCK_STREAM
                )

                ip_addresses = sorted({
                    result[4][0] for result in results
                })

                if not ip_addresses:
                    raise ValueError("No IP addresses found.")

                findings = {
                    "hostname": hostname,
                    "ip_addresses": ip_addresses
                }

                save_report(
                    "DNS Analysis",
                    hostname,
                    findings
                )

                st.success("DNS lookup completed.")

                st.write("**Hostname:**", hostname)
                st.write("**Resolved IP addresses:**")

                for ip in ip_addresses:
                    st.code(ip)

            except (
                ValueError,
                socket.gaierror,
                OSError
            ) as error:

                st.error(f"DNS lookup failed: {error}")


# -----------------------------------
# 11. SECURITY HEADER CHECKER
# -----------------------------------

with tab3:

    st.header("Website Security Header Checker")

    check_url = st.text_input(
        "Enter a public website URL",
        key="security_url",
        placeholder="https://example.com"
    )

    if not ENABLE_WEB_ANALYSIS:
        st.info(
            "Security Header Checker is temporarily disabled in cloud mode."
        )

    if st.button(
        "Check Security Headers",
        disabled=not ENABLE_WEB_ANALYSIS
    ):
        if enforce_rate_limit("headers", 5, 60):

            try:

                response_data = fetch_public_response(check_url)

                response_headers = response_data[
                    "response_headers"
                ]

                findings = {}

                for header, explanation in SECURITY_HEADERS.items():

                    present = header in response_headers

                    findings[header] = {
                        "status": (
                            "Present" if present else "Missing"
                        ),
                        "purpose": explanation
                    }

                    if present:
                        st.success(f"{header}: Present")
                    else:
                        st.warning(f"{header}: Missing")

                    st.caption(explanation)

                save_report(
                    "Security Header Analysis",
                    check_url,
                    findings
                )

                st.info(
                    "Missing headers indicate configurations "
                    "to review, not confirmed vulnerabilities."
                )

            except (
                ValueError,
                requests.RequestException,
                OSError
            ) as error:

                st.error(str(error))

# -----------------------------------
# 12. AUTHORIZED NETWORK SCANNER
# -----------------------------------

with tab4:

    st.header("Authorized Network Scanner")

    if not ENABLE_NMAP:

        st.info(
            "Network scanning is disabled in this deployment. "
            "Use the local NetSentry application for authorized "
            "lab network scanning."
        )

    else:

        st.warning(
            "For your own device or an explicitly authorized "
            "private lab network only."
        )

        target = st.text_input(
            "Enter a private IP address",
            placeholder="127.0.0.1"
        )

        authorized = st.checkbox(
            "I own this device or have permission to scan it."
        )

        if st.button("Scan Network"):

            if enforce_rate_limit("nmap", 3, 60):

                try:

                    ip = ipaddress.ip_address(target.strip())

                    if not (ip.is_private or ip.is_loopback):
                        raise ValueError(
                            "Only private or loopback IPs are permitted."
                        )

                    if (
                        ip.is_link_local
                        or ip.is_multicast
                        or ip.is_unspecified
                        or ip.is_reserved
                    ):
                        raise ValueError(
                            "This IP address is not supported."
                        )

                    if not authorized:
                        raise ValueError(
                            "Authorization confirmation required."
                        )

                    nmap_path = shutil.which("nmap")

                    if not nmap_path:
                        raise ValueError(
                            "Nmap is not installed or not in PATH."
                        )

                    with st.spinner(
                        "Scanning authorized target..."
                    ):

                        result = subprocess.run(
                            [
                                nmap_path,
                                "-F",
                                "--open",
                                "-oX",
                                "-",
                                str(ip)
                            ],
                            capture_output=True,
                            text=True,
                            timeout=60,
                            check=False,
                            shell=False
                        )

                    if result.returncode != 0:
                        raise RuntimeError(
                            "Nmap scan failed: "
                            + result.stderr[:1000]
                        )

                    if len(result.stdout) > MAX_NMAP_OUTPUT:
                        raise RuntimeError(
                            "Nmap output exceeded the allowed size."
                        )

                    if not result.stdout.strip():
                        raise RuntimeError(
                            "Nmap returned an empty result."
                        )

                    root = ET.fromstring(result.stdout)

                    ports = []

                    for port in root.findall(".//port"):

                        state = port.find("state")
                        service = port.find("service")

                        ports.append({
                            "port": port.get("portid"),
                            "protocol": port.get("protocol"),
                            "state": (
                                state.get("state")
                                if state is not None
                                else "unknown"
                            ),
                            "service": (
                                service.get("name")
                                if service is not None
                                else "unknown"
                            )
                        })

                    findings = {
                        "ports": ports
                    }

                    save_report(
                        "Nmap Scan",
                        str(ip),
                        findings
                    )

                    st.success("Network scan completed.")

                    if ports:
                        st.dataframe(
                            pd.DataFrame(ports),
                            use_container_width=True
                        )
                    else:
                        st.info("No open ports were reported.")

                except (
                    ValueError,
                    OSError,
                    subprocess.TimeoutExpired,
                    RuntimeError,
                    ET.ParseError
                ) as error:

                    st.error(str(error))


# -----------------------------------
# 13. REPORT GENERATOR AND SCAN HISTORY
# -----------------------------------

st.divider()

st.header("📄 Security Reports")

reports = load_reports()

if reports:

    st.success(
        f"Total saved scans: {len(reports)}"
    )

    json_data = json.dumps(
        reports,
        indent=4
    )

    csv_rows = []

    for report in reports:

        csv_rows.append({
            "id": report["id"],
            "scan_type": report["scan_type"],
            "target": report["target"],
            "scan_date": report["scan_date"],
            "findings": json.dumps(report["findings"]),
            "status": report["status"]
        })

    csv_data = pd.DataFrame(
        csv_rows
    ).to_csv(index=False)

    col1, col2 = st.columns(2)

    col1.download_button(
        "Download JSON Report",
        data=json_data,
        file_name="netsentry_report.json",
        mime="application/json"
    )

    col2.download_button(
        "Download CSV Report",
        data=csv_data,
        file_name="netsentry_report.csv",
        mime="text/csv"
    )

    st.subheader("📚 Previous Scan History")

    st.dataframe(
        pd.DataFrame(csv_rows),
        use_container_width=True
    )

else:

    st.info(
        "No saved reports yet. Run an analysis "
        "to generate your first report."
    )


# -----------------------------------
# 14. FOOTER
# -----------------------------------

st.caption(
    "NetSentry | Educational defensive cybersecurity tool"
)
