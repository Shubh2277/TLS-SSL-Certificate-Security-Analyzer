import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import ttkbootstrap as tb
import ssl
import socket
from OpenSSL import crypto
import datetime
import csv
import requests
import dns.resolver
from urllib.parse import urlparse
from bs4 import BeautifulSoup

CERT_EXPIRY_THRESHOLD = 30
MIXED_CONTENT_THRESHOLD = 5

results = {}

def clean_domain(input_url):
    input_url = input_url.strip()

    if input_url.startswith("http://") or input_url.startswith("https://"):
        parsed = urlparse(input_url)
        return parsed.netloc

    return input_url.split("/")[0]

def get_full_url(input_url):
    input_url = input_url.strip()

    if input_url.startswith("http://") or input_url.startswith("https://"):
        return input_url

    return "https://" + input_url

def fetch_certificate(domain):
    try:
        domain = clean_domain(domain)

        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(10)
            s.connect((domain, 443))
            cert = s.getpeercert(True)
            x509 = crypto.load_certificate(crypto.FILETYPE_ASN1, cert)

        return {
            "issuer": dict(x509.get_issuer().get_components()),
            "subject": dict(x509.get_subject().get_components()),
            "serial_number": x509.get_serial_number(),
            "version": x509.get_version() + 1,
            "signature_algorithm": x509.get_signature_algorithm().decode(),
            "not_before": datetime.datetime.strptime(
                x509.get_notBefore().decode(), "%Y%m%d%H%M%SZ"
            ),
            "not_after": datetime.datetime.strptime(
                x509.get_notAfter().decode(), "%Y%m%d%H%M%SZ"
            ),
        }

    except socket.gaierror:
        return "Invalid domain or DNS lookup failed. Please check the URL/domain."

    except socket.timeout:
        return "Connection timed out. Server is not responding."

    except Exception as e:
        return str(e)

def analyze_vulnerabilities(cert_details):
    alerts = []
    now = datetime.datetime.now()
    expiry_date = cert_details["not_after"]

    alerts.append(f"Certificate Expiry Date: {expiry_date.strftime('%Y-%m-%d %H:%M:%S')}")

    if expiry_date < now:
        alerts.append("Critical: Certificate has expired.")
    elif (expiry_date - now).days <= CERT_EXPIRY_THRESHOLD:
        alerts.append(f"Warning: Certificate expires in {(expiry_date - now).days} days")
    else:
        alerts.append("Certificate validity is safe.")

    weak_algorithms = ["sha1"]

    if any(alg in cert_details["signature_algorithm"].lower() for alg in weak_algorithms):
        alerts.append("Critical: Certificate uses weak signature algorithm.")
    else:
        alerts.append(f"Signature Algorithm: {cert_details['signature_algorithm']}")

    return alerts

def check_cipher_suites(domain):
    try:
        domain = clean_domain(domain)

        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(10)
            s.connect((domain, 443))
            cipher = s.cipher()

        if cipher:
            cipher_name = cipher[0]
            weak_ciphers = ["RC4", "DES", "3DES"]

            if any(weak in cipher_name.upper() for weak in weak_ciphers):
                return f"Warning: Weak cipher detected: {cipher_name}"

            return f"Cipher in use: {cipher_name}"

        return "No cipher information available."

    except Exception as e:
        return f"Error checking cipher: {e}"

def check_protocols(domain):
    domain = clean_domain(domain)
    protocol_results = []

    protocols = [
        ("TLSv1", ssl.TLSVersion.TLSv1),
        ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
        ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
        ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
    ]

    for name, version in protocols:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = version
            ctx.maximum_version = version

            with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
                s.settimeout(8)
                s.connect((domain, 443))

            if name in ["TLSv1", "TLSv1.1"]:
                protocol_results.append(f"Warning: Deprecated protocol supported: {name}")
            else:
                protocol_results.append(f"Supported: {name}")

        except Exception:
            protocol_results.append(f"Not supported: {name}")

    return protocol_results

def request_url(input_url, https=True):
    full_url = get_full_url(input_url)

    if https:
        if full_url.startswith("http://"):
            full_url = full_url.replace("http://", "https://", 1)
    else:
        if full_url.startswith("https://"):
            full_url = full_url.replace("https://", "http://", 1)

    return requests.get(full_url, timeout=10, allow_redirects=True)

def check_clickjacking(input_url):
    try:
        response = request_url(input_url, https=True)
        headers = response.headers

        if "X-Frame-Options" not in headers:
            return "Critical: Missing X-Frame-Options header"

        if headers["X-Frame-Options"].lower() not in ["deny", "sameorigin"]:
            return "Warning: Improper X-Frame-Options configuration"

        return "X-Frame-Options properly configured"

    except Exception as e:
        return f"Error: {e}"

def check_hsts(input_url):
    try:
        response = request_url(input_url, https=True)
        headers = response.headers

        if "Strict-Transport-Security" not in headers:
            return "Critical: HSTS not enabled"

        if "max-age" not in headers["Strict-Transport-Security"]:
            return "Warning: Missing max-age in HSTS policy"

        return f"HSTS enabled: {headers['Strict-Transport-Security']}"

    except Exception as e:
        return f"Error: {e}"

def check_csp(input_url):
    try:
        response = request_url(input_url, https=True)
        headers = response.headers

        if "Content-Security-Policy" in headers:
            return "CSP implemented"

        return "Critical: CSP missing"

    except Exception as e:
        return f"Error: {e}"

def check_cookies(input_url):
    try:
        response = request_url(input_url, https=True)
        issues = []

        for cookie in response.cookies:
            if not cookie.secure:
                issues.append(f"Cookie {cookie.name} lacks Secure flag")

            if not cookie.has_nonstandard_attr("HttpOnly"):
                issues.append(f"Cookie {cookie.name} lacks HttpOnly flag")

            if not cookie.has_nonstandard_attr("SameSite"):
                issues.append(f"Cookie {cookie.name} lacks SameSite flag")

        return issues if issues else "All cookies secure or no cookies found"
    
    except Exception as e:
        return [f"Error: {e}"]

def check_directory_listing(input_url):
    try:
        response = request_url(input_url, https=False)

        if "Index of" in response.text:
            return "Critical: Directory listing enabled"

        return "Directory listing safe"

    except Exception as e:
        return f"Error: {e}"

def check_dns_records(domain):
    try:
        domain = clean_domain(domain)
        dns_results = {"SPF": "Not found", "DMARC": "Not found"}

        try:
            for rdata in dns.resolver.resolve(domain, "TXT"):
                record = rdata.to_text()

                if "v=spf1" in record.lower():
                    dns_results["SPF"] = "Found"
        except Exception:
            pass

        try:
            dmarc_domain = "_dmarc." + domain
            for rdata in dns.resolver.resolve(dmarc_domain, "TXT"):
                record = rdata.to_text()

                if "v=dmarc1" in record.lower():
                    dns_results["DMARC"] = "Found"
        except Exception:
            pass

        return dns_results

    except Exception as e:
        return {"Error": str(e)}

def check_mixed_content(input_url):
    try:
        response = request_url(input_url, https=True)
        soup = BeautifulSoup(response.text, "html.parser")

        mixed = []

        for tag in soup.find_all(["img", "script", "link"]):
            resource = tag.get("src") or tag.get("href") or ""

            if resource.startswith("http://"):
                mixed.append(resource)

        count = len(mixed)

        if count >= MIXED_CONTENT_THRESHOLD:
            return f"Critical: {count} mixed content resources"

        if count > 0:
            return f"Warning: {count} mixed content resources"

        return "No mixed content detected"

    except Exception as e:
        return f"Error: {e}"

def check_cors(input_url):
    try:
        response = request_url(input_url, https=True)
        headers = response.headers
        issues = []

        if "Access-Control-Allow-Origin" not in headers:
            issues.append("CORS: Missing origin control")
        else:
            origin = headers["Access-Control-Allow-Origin"]

            if origin == "*":
                issues.append("CORS: Wildcard origin allowed")

            if "Access-Control-Allow-Credentials" in headers and origin == "*":
                issues.append("CORS: Credentials with wildcard")

        return "\n".join(issues) if issues else "CORS configuration secure"

    except Exception as e:
        return f"Error: {e}"

def analyze_single_domain(input_url):
    domain = clean_domain(input_url)

    cert = fetch_certificate(domain)

    if isinstance(cert, str):
        return {"Error": cert}

    return {
        "SSL/TLS Analysis": analyze_vulnerabilities(cert),
        "Cipher Suites": check_cipher_suites(domain),
        "Protocol Support": check_protocols(domain),
        "Clickjacking Protection": check_clickjacking(input_url),
        "HSTS Configuration": check_hsts(input_url),
        "Content Security Policy": check_csp(input_url),
        "Cookie Security": check_cookies(input_url),
        "Directory Listing": check_directory_listing(input_url),
        "DNS Records": check_dns_records(domain),
        "Mixed Content": check_mixed_content(input_url),
        "CORS Configuration": check_cors(input_url),
    }

def analyze_single_website():
    input_url = domain_entry.get().strip()

    if not input_url:
        messagebox.showerror("Error", "Please enter a domain or URL")
        return

    domain = clean_domain(input_url)

    status.config(text="Analyzing... Please wait")
    root.update_idletasks()

    results.clear()
    results[domain] = analyze_single_domain(input_url)

    display_results()
    status.config(text="Analysis completed")

def analyze_multiple_websites():
    filepath = filedialog.askopenfilename(filetypes=[("Text Files", "*.txt")])

    if not filepath:
        return

    with open(filepath, "r") as f:
        urls = [line.strip() for line in f if line.strip()]

    results.clear()

    status.config(text="Bulk analysis running...")
    root.update_idletasks()

    for input_url in urls:
        domain = clean_domain(input_url)
        results[domain] = analyze_single_domain(input_url)

    display_results()
    status.config(text="Bulk analysis completed")

def display_results():
    tree.delete(*tree.get_children())

    for domain, data in results.items():
        for category, value in data.items():

            if isinstance(value, list):
                for item in value:
                    tree.insert("", "end", values=(domain, category, item))

            elif isinstance(value, dict):
                for subcat, subval in value.items():
                    tree.insert("", "end", values=(domain, f"{category} - {subcat}", subval))

            else:
                tree.insert("", "end", values=(domain, category, value))

def save_report():
    filepath = filedialog.asksaveasfilename(
        defaultextension=".csv",
        filetypes=[("CSV", "*.csv"), ("Text", "*.txt")]
    )

    if not filepath:
        return

    try:
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Domain", "Category", "Finding"])

            for domain, data in results.items():
                for cat, val in data.items():

                    if isinstance(val, list):
                        for item in val:
                            writer.writerow([domain, cat, item])

                    elif isinstance(val, dict):
                        for k, v in val.items():
                            writer.writerow([domain, f"{cat} - {k}", v])

                    else:
                        writer.writerow([domain, cat, val])

        messagebox.showinfo("Success", f"Report saved to {filepath}")

    except Exception as e:
        messagebox.showerror("Error", f"Failed to save report: {e}")

root = tb.Window(themename="cyborg")
root.title("ProteX Security Suite")
root.geometry("1200x800")
root.state("zoomed")

style = tb.Style()
style.configure("TLabel", font=("Consolas", 10))
style.configure("TButton", font=("Consolas", 10, "bold"))
style.configure("Treeview", font=("Consolas", 10), rowheight=25)

main_frame = tb.Frame(root)
main_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)

header = tb.Label(
    main_frame,
    text="ProteX CERTIFICATE SECURITY ANALYZER",
    font=("Consolas", 24, "bold"),
    bootstyle="success"
)
header.pack(pady=10)

input_frame = tb.Frame(main_frame)
input_frame.pack(fill=tk.X, pady=10)

domain_entry = tb.Entry(input_frame, width=60, font=("Consolas", 12))
domain_entry.pack(side=tk.LEFT, padx=5)

domain_entry.insert(0, "https://ctcorphyd.com/EBanking_build1/")

analyze_btn = tb.Button(
    input_frame,
    text="Analyze Single",
    command=analyze_single_website,
    bootstyle="success-outline"
)
analyze_btn.pack(side=tk.LEFT, padx=5)

bulk_btn = tb.Button(
    input_frame,
    text="Bulk Analysis",
    command=analyze_multiple_websites,
    bootstyle="info-outline"
)
bulk_btn.pack(side=tk.LEFT, padx=5)

results_frame = tb.Frame(main_frame)
results_frame.pack(fill=tk.BOTH, expand=True)

tree = ttk.Treeview(
    results_frame,
    columns=("Domain", "Category", "Finding"),
    show="headings",
    height=20
)

tree.heading("Domain", text="Domain")
tree.heading("Category", text="Security Category")
tree.heading("Finding", text="Security Findings")

tree.column("Domain", width=300)
tree.column("Category", width=300)
tree.column("Finding", width=700)

tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

scrollbar = tb.Scrollbar(results_frame, orient=tk.VERTICAL, command=tree.yview)
scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
tree.configure(yscrollcommand=scrollbar.set)

export_btn = tb.Button(
    main_frame,
    text="Export Report",
    command=save_report,
    bootstyle="primary-outline"
)
export_btn.pack(pady=10)

status = tb.Label(root, text="Ready", anchor=tk.W, bootstyle="light")
status.pack(side=tk.BOTTOM, fill=tk.X)

root.mainloop()