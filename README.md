# Network Toolkit

A Tkinter desktop tool for checking your own network and web sites: a parallel port
scanner, a live host finder, ping and DNS lookup, and a web security check.
The core runs on the Python standard library alone. A few optional features — an
MSSQL client, richer SMB details, and scanning through a SOCKS proxy — need a few
extra packages (see **Install**).

> Only scan networks and sites you own or have permission to test.

## Install

Python 3.10 or newer. The core tool needs nothing installed:

```
python network_toolkit.py
```

To enable the optional features, install their packages. A virtual environment keeps
them out of your global Python:

```
py -m venv .venv
.\.venv\Scripts\Activate.ps1      # Windows PowerShell
# source .venv/bin/activate       # Linux / macOS
pip install -r requirements.txt
```

Tests (standard library only):

```
python test_network_toolkit.py
python test_web_check.py
python test_web_check_newchecks.py
python test_web_check_redirects.py
```

## Features

- **Port scan:** targets as `192.168.1.0/24`, `192.168.1.10-50`, `192.168.1.10-192.168.2.5`,
  single addresses or host names. Ports as `22,80,443` or `8000-8100`, with presets.
  Hundreds of connections run in parallel, open ports appear as they are found,
  with a progress bar, a stop button, service names (22 → ssh) and, where a service
  answers, a short banner (HTTP `Server`, TLS certificate, SMB details).
- **Live hosts:** pings a whole network in parallel and looks up host names.
- **Ping and DNS:** ping, name → IP, IP → name.
- **Test server:** _Tools → Start test server_ opens a port on this computer and adds
  it to the scan, so you can see the scanner find it.
- **Web check:** what an attacker sees first, scored out of 100, with a fix for every finding:
  - HTTPS: certificate expiry and issuer, TLS version, http → https redirect
  - Security headers: HSTS, Content-Security-Policy (and weak CSPs), X-Content-Type-Options,
    clickjacking protection, Referrer-Policy, Permissions-Policy
  - Technology leaks: `Server` versions, `X-Powered-By`, `X-AspNet-Version`
  - Cookies without `Secure`, `HttpOnly` or `SameSite`
  - CORS that lets any site read responses with the visitor's cookies
  - Exposed files: `.env`, `.git`, `appsettings.json`, `web.config`, `docker-compose.yml`, Swagger and more.
    Single-page apps answer 200 for every path, so the check compares against a page that
    can't exist and looks at the file contents before reporting anything.
  - TRACE method, `robots.txt` hidden paths, `security.txt`
- **Export:** open ports and live hosts to CSV, the web check as a text report.

### Optional features

Each works only when its package is installed (from `requirements.txt`). Without it,
the feature is simply disabled — the rest of the tool runs as usual.

- **MSSQL client** — connect to a SQL Server and run queries (`pymssql`).
- **SMB details** — share and host information on ports 139/445 (`smbprotocol`).
- **Scan through a SOCKS proxy** — e.g. over Tor (`PySocks`).

## Notes

- Ping works on Windows, Linux and macOS and reads the reply in any language:
  a real reply always contains `TTL`.
- Many devices, Windows PCs included, don't answer ping by default, so a host
  missing from _Live hosts_ may still be there.
- Limits stop typos from turning into huge scans: 4,096 hosts, 10,000 ports and
  200,000 checks per scan.
- The web check only sends ordinary GET (and one TRACE) requests, the kind a browser sends.
  It finds configuration mistakes, not bugs in your own code: use OWASP ZAP and
  `npm audit` / `dotnet list package --vulnerable` for those.
- `web_check.py` and the network code at the top of `network_toolkit.py` have no GUI code. The window
  only reads results from a queue, so the scanner threads never touch Tkinter.
