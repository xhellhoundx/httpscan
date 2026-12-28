<div align="center">
    <img src="./assets/banner-httpscan.jpg" alt="HTTP Scan Banner" />
    <br><br><br>
    <h1>HTTPSCAN</h1>
    <p>A lightweight CLI tool to inspect HTTP endpoints, headers, and resolve DNS records via Cloudflare DoH.</p>
    <br>
    <div>
        <a href="#introduction">Introduction</a> | 
        <a href="#installation">Installation</a> | 
        <a href="#usage">Usage Examples</a> | 
        <a href="#features">Core Features</a> | 
        <a href="#safety-note">Safety & Disclaimer</a>
    </div>
</div>

<br><br>
<hr>

### Introduction

HTTPSCAN is a command-line utility designed to simplify the inspection of web endpoints. Originally built as an educational tool, it aggregates common HTTP tasks—such as fetching 
headers and checking status codes—into a single, concise command.

Unlike aggressive fuzzing tools or vulnerability scanners, this script focuses on **basic network discovery** and **header analysis**. It interacts with targets using `urllib3_future` 
to make requests and utilizes Cloudflare's DNS-over-HTTPS (DoH) services to resolve domain records dynamically during the scan.

<br><br>
<hr>

### Installation

To install HTTPSCAN on your local machine:

```bash
# Clone the repository
git clone https://github.com/xhellhoundx/httpscan.git
cd /path/to/repo

# Install dependencies
pip install -r requirements.txt
```

<br><br>
<hr>
<!--
> [!NOTE]
> For **Linux** users, a helper script is provided in `./assets/script.sh` to handle local dependency installation automatically.
<br><br>
<hr>
--> 

### Usage Examples

HTTPSCAN accepts one or more URLs via the `-u` flag. You can combine multiple targets in a single run:

1.  **Basic Scan:**
    ```bash
    python3 scanner.py <example.com>
    ```

2.  **Multiple Targets:**
    ```bash
    python3 scanner.py <url1.com> <url2.com> <url3.com>
    ```

3.  **Verbose Output & DNS Resolution:**
    The tool supports verbosity levels (`-v`) and can be configured to perform full DNS lookups (A, AAAA, MX, NS, SOA) using Cloudflare's resolver:
    ```bash
    python3 scanner.py <example.com> [-v | -vv] --dns
    ```

4.  **Advanced Options (Timeout, Redirects, Retries):**
    ```bash
    python3 scanner.py <example.com> -r --retry 3 --timeout 5
    ```

5.  **Using Browser Headers:**
    Makes requests appear more like a standard browser client:
    ```bash
    python3 scanner.py <example.com> --browser
    ```

<br><br>
<hr>

### Core Features

Based on the underlying `urllib3_future` library, HTTPSCAN offers the following capabilities:

*   **HTTP Methods:** Supports `GET`, `POST`, and other standard verbs (defaults to GET).
*   **DNS Resolution (DoH):** Automatically resolves hostnames using Cloudflare's DNS-over-HTTPS (`1.1.1.1`). It looks for records including `A`, `AAAA`, `MX`, `NS`, and `SOA`.
*   **Header Inspection:** Displays response headers, User-Agent strings, and Authorization types.
*   **Browser Simulation:** Can inject headers typical of Chrome, Firefox, Safari, etc., using the `--browser` flag.
*   **Error Handling:** Gracefully handles connection timeouts, SSL errors (with `--insecure`), and parse errors via a custom exception handler (`catcher`).

<br><br>
<hr>

### Safety Note & Disclaimer

This tool is intended strictly for educational, research, and investigation purposes.

> [!WARNING]
> **What this tool does NOT do:**
> *   **Fuzzing:** It does not brute-force routes, parameters, or queries.
> *   **Port Scanning:** It only connects to ports 80/443 as standard HTTP traffic.
> *   **Malicious Payloads:** It does not inject XSS, SSRF, CSRF, or other attack vectors.
> *   **Server Manipulation:** It does not force servers to change their default response (unless redirects are manually requested via `-r`).
> *   **SSL Evaluation:** It does not deeply evaluate certificate chains beyond basic SSL checks.

<br><br>
<hr>

### Technical Details (How it works)

The core of this script uses `urllib3_future` as a request handler. A unique feature implemented in the `resolve_dns` method is the use of Cloudflare DoH APIs to fetch DNS records 
directly within the Python request object:

```python
# Example of internal logic for DNS resolution
self.DOH = ['https://1.1.1.1/dns-query', 'https://cloudflare-dns.com/dns-query']
res = self.http.request('GET', self.DOH[-1], fields={
    "name": hostname, 
    "type": rec 
}, headers={"accept": "application/dns-json"})
```

This allows the tool to verify if a hostname resolves correctly before attempting an HTTP request, providing immediate feedback on DNS misconfigurations or blocked records.

---
