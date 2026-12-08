"""Web check: what an attacker sees when they first look at a web site.

Only ordinary requests, the kind a browser sends. No GUI code in this module.
Only check sites you own or have permission to test.
"""
import http.client
import re
import secrets
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

PASS, WARN, FAIL, INFO = "pass", "warn", "fail", "info"
SYMBOLS = {PASS: "✓", WARN: "⚠", FAIL: "✗", INFO: "ℹ"}
USER_AGENT = "NetworkToolkit-WebCheck/1.0"
MAX_BODY = 256 * 1024


@dataclass
class Finding:
    category: str
    check: str
    status: str
    detail: str
    fix: str = ""


@dataclass
class Response:
    status: int
    headers: dict          # Lower-case names; repeated headers joined with "\n"
    cookies: list          # Raw Set-Cookie values
    body: bytes

    def header(self, name):
        return self.headers.get(name.lower(), "")


@dataclass
class Target:
    scheme: str
    host: str
    port: int

    @property
    def base(self):
        default = 443 if self.scheme == "https" else 80
        port = "" if self.port == default else f":{self.port}"
        return f"{self.scheme}://{self.host}{port}"


def parse_target(text):
    """'example.com', 'https://example.com/path' or 'http://127.0.0.1:8080'."""
    text = text.strip()
    if not text:
        raise ValueError("Enter a web address.")
    if "://" not in text:
        text = "https://" + text
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"'{text}' is not a web address.")
    return Target(parts.scheme, parts.hostname, parts.port or (443 if parts.scheme == "https" else 80))


def request(url, method="GET", headers=None, timeout=8.0, verify=True):
    """One request, no redirects followed, so we can see them."""
    parts = urlsplit(url)
    if parts.scheme == "https":
        context = ssl.create_default_context() if verify else ssl._create_unverified_context()
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout, context=context)
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    try:
        conn.request(method, path, headers={"User-Agent": USER_AGENT, "Accept": "*/*", **(headers or {})})
        raw = conn.getresponse()
        body = raw.read(MAX_BODY) if method != "HEAD" else b""
        merged, cookies = {}, []
        for name, value in raw.getheaders():
            name = name.lower()
            if name == "set-cookie":
                cookies.append(value)
            merged[name] = f"{merged[name]}\n{value}" if name in merged else value
        return Response(raw.status, merged, cookies, body)
    finally:
        conn.close()


# --- Certificate ---

def certificate_info(host, port=443, timeout=8.0):
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            return {"cert": cert, "version": tls.version(), "cipher": tls.cipher()[0]}


def days_left(cert, now=None):
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    return (expires - (now or datetime.now(timezone.utc))).days


def issuer_name(cert):
    fields = {k: v for rdn in cert.get("issuer", ()) for k, v in rdn}
    return fields.get("organizationName") or fields.get("commonName") or "unknown"


def check_certificate(target, info=None, error=None, now=None):
    cat = "HTTPS"
    if target.scheme != "https":
        return [Finding(cat, "Certificate", FAIL, "The site was checked over plain HTTP.",
                        "Serve the site over HTTPS. Cloudflare, Vercel and Let's Encrypt make certificates free.")]
    if error:
        return [Finding(cat, "Certificate", FAIL, f"Browsers will not trust it: {error}",
                        "Renew the certificate or fix its host names. Check that the full chain is installed.")]
    findings = []
    left = days_left(info["cert"], now)
    issuer = issuer_name(info["cert"])
    if left < 0:
        findings.append(Finding(cat, "Certificate expiry", FAIL, f"Expired {-left} days ago ({issuer}).",
                                "Renew it now and set up automatic renewal."))
    elif left < 14:
        findings.append(Finding(cat, "Certificate expiry", FAIL, f"Expires in {left} days ({issuer}).",
                                "Renew it now. Automatic renewal seems to be failing."))
    elif left < 30:
        findings.append(Finding(cat, "Certificate expiry", WARN, f"Expires in {left} days ({issuer}).",
                                "Make sure automatic renewal is working."))
    else:
        findings.append(Finding(cat, "Certificate expiry", PASS, f"Valid for {left} more days ({issuer})."))
    version = info["version"]
    if version in ("TLSv1.3", "TLSv1.2"):
        findings.append(Finding(cat, "TLS version", PASS, f"Connected with {version} ({info['cipher']})."))
    else:
        findings.append(Finding(cat, "TLS version", FAIL, f"Connected with {version}, which is outdated.",
                                "Allow only TLS 1.2 and 1.3 on the server or proxy."))
    return findings


def check_redirect(target, timeout=8.0):
    cat = "HTTPS"
    if target.scheme != "https":
        return []
    try:
        resp = request(f"http://{target.host}/", timeout=timeout)
    except OSError:
        return [Finding(cat, "HTTP to HTTPS", PASS, "Port 80 does not answer, so nothing is served unencrypted.")]
    location = resp.header("location")
    if resp.status in (301, 302, 303, 307, 308) and location.startswith("https://"):
        kind = "permanent" if resp.status in (301, 308) else "temporary"
        status = PASS if kind == "permanent" else WARN
        return [Finding(cat, "HTTP to HTTPS", status, f"http:// sends visitors to https:// ({resp.status}, {kind}).",
                        "" if status == PASS else "Use a permanent redirect (301 or 308).")]
    return [Finding(cat, "HTTP to HTTPS", FAIL, f"http:// answers with {resp.status} instead of a redirect to https://.",
                    "ASP.NET: app.UseHttpsRedirection(). Cloudflare: SSL/TLS > Edge Certificates > Always Use HTTPS.")]


# --- Headers ---

def check_headers(target, resp):
    cat = "Headers"
    findings = []
    https = target.scheme == "https"

    hsts = resp.header("strict-transport-security")
    max_age = re.search(r"max-age=(\d+)", hsts)
    if not https:
        pass
    elif not hsts:
        findings.append(Finding(cat, "Strict-Transport-Security", FAIL, "Missing. Browsers may still try plain HTTP first.",
                                "ASP.NET: app.UseHsts(). Next.js: add the header in next.config.js headers(). "
                                "Value: max-age=31536000; includeSubDomains"))
    elif max_age and int(max_age.group(1)) >= 15_552_000:
        findings.append(Finding(cat, "Strict-Transport-Security", PASS, hsts))
    else:
        findings.append(Finding(cat, "Strict-Transport-Security", WARN, f"Set, but short: {hsts}",
                                "Use max-age of at least 15552000 (180 days), ideally 31536000."))

    csp = resp.header("content-security-policy")
    if csp:
        lower = f" {csp.lower()} "
        issues = [w.strip(" ;") for w in ("'unsafe-inline'", "'unsafe-eval'") if w in lower]
        if " *;" in lower or " * " in lower:
            issues.append("* (any source)")
        missing = []
        if "object-src" not in lower and "default-src" not in lower:
            missing.append("object-src 'none'")
        if "base-uri" not in lower:
            missing.append("base-uri 'self'")
        notes = []
        if issues:
            notes.append("allows " + ", ".join(issues))
        if missing:
            notes.append("no " + ", ".join(missing))
        if notes:
            findings.append(Finding(cat, "Content-Security-Policy", WARN, "Set, but " + "; ".join(notes) + ".",
                                    "Remove unsafe-inline/unsafe-eval (use nonces or hashes); "
                                    "add object-src 'none' and base-uri 'self'."))
        else:
            findings.append(Finding(cat, "Content-Security-Policy", PASS, csp[:120] + ("..." if len(csp) > 120 else "")))
    else:
        findings.append(Finding(cat, "Content-Security-Policy", WARN,
                                "Missing. A CSP is the main defence that limits the damage of an XSS bug.",
                                "Start with: default-src 'self'; frame-ancestors 'none'; object-src 'none' "
                                "and loosen it for what the site really needs."))

    nosniff = resp.header("x-content-type-options").lower()
    findings.append(Finding(cat, "X-Content-Type-Options", PASS if nosniff == "nosniff" else WARN,
                            "nosniff" if nosniff == "nosniff" else "Missing. Browsers may guess file types.",
                            "" if nosniff == "nosniff" else "Add: X-Content-Type-Options: nosniff"))

    xfo = resp.header("x-frame-options").upper()
    if xfo in ("DENY", "SAMEORIGIN") or "frame-ancestors" in csp:
        findings.append(Finding(cat, "Clickjacking protection", PASS,
                                f"X-Frame-Options: {xfo}" if xfo else "CSP frame-ancestors is set."))
    else:
        findings.append(Finding(cat, "Clickjacking protection", WARN,
                                "Other sites can show this site in a hidden frame.",
                                "Add: X-Frame-Options: DENY (or CSP frame-ancestors 'none')."))

    referrer = resp.header("referrer-policy")
    findings.append(Finding(cat, "Referrer-Policy", PASS if referrer else WARN,
                            referrer or "Missing. Full URLs may leak to other sites.",
                            "" if referrer else "Add: Referrer-Policy: strict-origin-when-cross-origin"))

    permissions = resp.header("permissions-policy")
    findings.append(Finding(cat, "Permissions-Policy", PASS if permissions else INFO,
                            permissions[:120] if permissions else "Missing. Nice to have: turns off camera, mic, location.",
                            "" if permissions else "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()"))

    leaks = []
    server = resp.header("server")
    if server and re.search(r"\d", server):
        leaks.append(f"Server: {server}")
    for name in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        if resp.header(name):
            leaks.append(f"{name}: {resp.header(name)}")
    if leaks:
        findings.append(Finding(cat, "Technology leaks", WARN, "; ".join(leaks),
                                "Hide versions and frameworks. ASP.NET/Kestrel: "
                                "builder.WebHost.ConfigureKestrel(o => o.AddServerHeader = false). "
                                "Next.js: poweredByHeader: false in next.config.js."))
    else:
        findings.append(Finding(cat, "Technology leaks", PASS, "No version numbers or framework names in the headers."))
    return findings


# --- Cookies and CORS ---

def check_cookies(target, resp):
    cat = "Cookies"
    if not resp.cookies:
        return [Finding(cat, "Cookies", INFO, "The front page sets no cookies. Check the login page too.")]
    findings = []
    for raw in resp.cookies:
        name = raw.split("=", 1)[0].strip()
        flags = raw.lower()
        missing = []
        if target.scheme == "https" and "secure" not in flags:
            missing.append("Secure")
        if "httponly" not in flags:
            missing.append("HttpOnly")
        if "samesite" not in flags:
            missing.append("SameSite")
        prefix_problem = ""
        low_name = name.lower()
        if low_name.startswith("__host-"):
            bad = []
            if "secure" not in flags:
                bad.append("Secure")
            if "path=/" not in flags.replace(" ", ""):
                bad.append("Path=/")
            if "domain=" in flags:
                bad.append("no Domain")
            if bad:
                prefix_problem = "__Host- prefix needs " + ", ".join(bad)
        elif low_name.startswith("__secure-") and "secure" not in flags:
            prefix_problem = "__Secure- prefix needs Secure"
        if not missing and not prefix_problem:
            findings.append(Finding(cat, f"Cookie '{name}'", PASS, "Secure, HttpOnly and SameSite are set."))
        else:
            parts = []
            if missing:
                parts.append("missing " + ", ".join(missing))
            if prefix_problem:
                parts.append(prefix_problem)
            status = FAIL if "Secure" in missing else WARN
            findings.append(Finding(cat, f"Cookie '{name}'", status, "; ".join(parts) + ".",
                                    "Session and auth cookies need Secure, HttpOnly and SameSite=Lax or Strict. "
                                    "HttpOnly may be skipped only for cookies JavaScript must read."))
    return findings


# --- Page body: mixed content and Subresource Integrity ---

SRC_HTTP = re.compile(rb'\bsrc\s*=\s*["\']?(http://[^"\'>\s]+)', re.I)
LINK_HTTP = re.compile(rb'<link\b[^>]*\bhref\s*=\s*["\']?(http://[^"\'>\s]+)', re.I)
SCRIPT_TAG = re.compile(rb'<script\b[^>]*>', re.I)


def check_mixed_content(target, resp):
    cat = "HTTPS"
    if target.scheme != "https" or not resp.body:
        return []
    urls = set()
    for pattern in (SRC_HTTP, LINK_HTTP):
        for match in pattern.findall(resp.body):
            urls.add(match.decode("utf-8", "replace"))
    urls = {u for u in urls if not re.match(r"http://(localhost|127\.|0\.0\.0\.0)", u)}
    if urls:
        shown = ", ".join(sorted(urls)[:3])
        more = f" (+{len(urls) - 3} more)" if len(urls) > 3 else ""
        return [Finding(cat, "Mixed content", WARN, f"HTTPS page loads http:// resources: {shown}{more}.",
                        "Load every script, style and image over https://. Browsers block or warn on mixed content.")]
    return [Finding(cat, "Mixed content", PASS, "No http:// resources on the HTTPS page.")]


def check_sri(target, resp):
    cat = "Content"
    if not resp.body:
        return []
    external, protected = [], 0
    for tag in SCRIPT_TAG.findall(resp.body):
        text = tag.decode("utf-8", "replace")
        match = re.search(r'src\s*=\s*["\']?(https?://[^"\'>\s]+)', text, re.I)
        if not match:
            continue
        host = urlsplit(match.group(1)).hostname or ""
        if same_site(host, target.host):
            continue        # Same-site scripts don't need SRI
        if "integrity=" in text.lower():
            protected += 1
        else:
            external.append(match.group(1))
    if external:
        shown = ", ".join(external[:3])
        return [Finding(cat, "Subresource Integrity", WARN,
                        f"External script(s) without an integrity check: {shown}.",
                        "Add integrity=\"sha384-...\" and crossorigin to external <script> tags, "
                        "so a hacked CDN cannot inject code.")]
    if protected:
        return [Finding(cat, "Subresource Integrity", PASS, "External scripts carry an integrity hash.")]
    return []               # No external scripts: nothing to report


def check_cors(target, timeout=8.0):
    cat = "CORS"
    evil = "https://attacker.example"
    try:
        resp = request(target.base + "/", headers={"Origin": evil}, timeout=timeout)
    except OSError as error:
        return [Finding(cat, "Cross-origin access", INFO, f"Could not test: {error}")]
    allow = resp.header("access-control-allow-origin")
    credentials = resp.header("access-control-allow-credentials").lower() == "true"
    if allow == evil and credentials:
        return [Finding(cat, "Cross-origin access", FAIL,
                        "Any site may read responses with the visitor's cookies (origin is reflected, credentials allowed).",
                        "Allow only your own front-end origins. ASP.NET: policy.WithOrigins(\"https://yoursite\").")]
    if allow == evil:
        return [Finding(cat, "Cross-origin access", WARN, "The origin of any site is reflected back.",
                        "Use a fixed list of allowed origins.")]
    if allow == "*":
        return [Finding(cat, "Cross-origin access", INFO, "Access-Control-Allow-Origin: * (fine for public data, not for private APIs).")]
    return [Finding(cat, "Cross-origin access", PASS, "Other sites cannot read responses.")]


# --- Exposed files ---

def _text(body):
    return body.decode("utf-8", errors="replace")


EXPOSED = [
    # path, status if found, what it is, check that the body really is that file
    ("/.env", FAIL, "environment file with secrets", lambda b: re.search(r"(?m)^[A-Z][A-Z0-9_]*=", _text(b))),
    ("/.git/HEAD", FAIL, "Git repository (the whole source code can be downloaded)", lambda b: _text(b).startswith("ref:")),
    ("/.git/config", FAIL, "Git configuration", lambda b: "[core]" in _text(b)),
    ("/appsettings.json", FAIL, "ASP.NET settings (connection strings, keys)",
     lambda b: '"Logging"' in _text(b) or '"ConnectionStrings"' in _text(b)),
    ("/appsettings.Development.json", FAIL, "ASP.NET development settings",
     lambda b: '"Logging"' in _text(b) or '"ConnectionStrings"' in _text(b)),
    ("/web.config", FAIL, "IIS configuration", lambda b: "<configuration" in _text(b)),
    ("/docker-compose.yml", FAIL, "Docker setup (passwords, internal ports)", lambda b: "services:" in _text(b)),
    ("/.DS_Store", WARN, "macOS folder listing", lambda b: b[4:8] == b"Bud1"),
    ("/package.json", WARN, "Node dependency list (versions to look up)", lambda b: '"dependencies"' in _text(b)),
    ("/swagger/index.html", WARN, "Swagger UI (the full API map)", lambda b: "swagger" in _text(b).lower()),
    ("/swagger/v1/swagger.json", WARN, "OpenAPI document (the full API map)",
     lambda b: '"openapi"' in _text(b) or '"swagger"' in _text(b)),
    ("/server-status", WARN, "Apache status page", lambda b: "Server Status" in _text(b)),
    ("/backup.sql", FAIL, "SQL database dump", lambda b: re.search(r"(?i)(CREATE TABLE|INSERT INTO|mysqldump)", _text(b))),
    ("/dump.sql", FAIL, "SQL database dump", lambda b: re.search(r"(?i)(CREATE TABLE|INSERT INTO|mysqldump)", _text(b))),
    ("/backup.zip", FAIL, "site archive backup", lambda b: b[:4] == b"PK\x03\x04"),
    ("/wp-config.php.bak", FAIL, "WordPress backup config", lambda b: "DB_PASSWORD" in _text(b)),
    ("/.htpasswd", FAIL, "Apache password file", lambda b: re.search(r"(?m)^[^:\s]+:\$", _text(b))),
    ("/phpinfo.php", WARN, "PHP configuration leak", lambda b: "PHP Version" in _text(b)),
    ("/elmah.axd", WARN, "ASP.NET error log viewer", lambda b: "Error Log for" in _text(b)),

]


def check_exposed(target, timeout=8.0, on_progress=None):
    cat = "Exposed files"
    findings = []
    try:
        baseline = request(f"{target.base}/{secrets.token_hex(8)}-does-not-exist", timeout=timeout)
    except OSError as error:
        return [Finding(cat, "Exposed files", INFO, f"Could not test: {error}")]
    catch_all = baseline.status == 200     # Single-page apps answer 200 for every path
    for i, (path, status, what, looks_right) in enumerate(EXPOSED, start=1):
        if on_progress:
            on_progress(i, len(EXPOSED))
        try:
            resp = request(target.base + path, timeout=timeout)
        except OSError:
            continue
        same_as_missing = catch_all and resp.body == baseline.body
        if resp.status == 200 and not same_as_missing and looks_right(resp.body):
            fix = ("Block this path on the server or proxy and remove the file from the deployed folder. "
                   "If secrets were exposed, change them now.")
            if path.startswith("/swagger"):
                fix = "Only enable Swagger in development: if (app.Environment.IsDevelopment()) { app.UseSwagger(); ... }"
            findings.append(Finding(cat, path, status, f"Publicly readable: {what}.", fix))
    if not findings:
        note = " (the site answers 200 for unknown paths; the file contents were checked)" if catch_all else ""
        findings.append(Finding(cat, "Common sensitive files", PASS,
                                f"None of {len(EXPOSED)} known paths are readable{note}."))
    return findings


# --- Extras ---

def check_trace(target, timeout=8.0):
    try:
        resp = request(target.base + "/", method="TRACE", timeout=timeout)
    except OSError:
        return []
    if resp.status == 200 and b"TRACE" in resp.body:
        return [Finding("Server", "TRACE method", WARN, "TRACE is enabled and echoes requests back.",
                        "Disable the TRACE method on the server.")]
    return [Finding("Server", "TRACE method", PASS, f"TRACE is refused ({resp.status}).")]


def check_well_known(target, timeout=8.0):
    findings = []
    try:
        robots = request(target.base + "/robots.txt", timeout=timeout)
        hidden = re.findall(r"(?im)^disallow:\s*(\S+)", _text(robots.body)) if robots.status == 200 else []
        if hidden:
            findings.append(Finding("Info", "robots.txt", INFO,
                                    f"Lists {len(hidden)} hidden path(s): {', '.join(hidden[:6])}"
                                    f"{'...' if len(hidden) > 6 else ''}. Attackers read this file first.",
                                    "Never rely on robots.txt to hide admin pages; protect them with login."))
        security = request(target.base + "/.well-known/security.txt", timeout=timeout)
        has = security.status == 200 and "contact:" in _text(security.body).lower()
        findings.append(Finding("Info", "security.txt", INFO,
                                "Present." if has else "Missing. Tells researchers how to report a problem.",
                                "" if has else "Add /.well-known/security.txt with Contact: mailto:you@yoursite"))
    except OSError:
        pass
    return findings


REDIRECTS = (301, 302, 303, 307, 308)
MAX_REDIRECTS = 5


def same_site(a, b):
    """True for the same host, with or without www., or one being a subdomain of the other."""
    a, b = a.lower().removeprefix("www."), b.lower().removeprefix("www.")
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def load_front_page(target, timeout=8.0, verify=True):
    """Follow redirects within the same site to the page a visitor really sees.

    Returns (final target, response, list of URLs redirected to, URL of another site not followed).
    Headers on a redirect response are usually not the ones the real page sends.
    """
    url = target.base + "/"
    resp = request(url, timeout=timeout, verify=verify)
    chain = []
    while resp.status in REDIRECTS and resp.header("location") and len(chain) < MAX_REDIRECTS:
        next_url = urljoin(url, resp.header("location"))
        parts = urlsplit(next_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            break
        if not same_site(parts.hostname, target.host):
            return target, resp, chain, next_url      # Never check a site the user did not enter
        chain.append(next_url)
        url = next_url
        resp = request(url, timeout=timeout, verify=verify if parts.hostname == target.host else True)
    final = urlsplit(url)
    final_target = Target(final.scheme, final.hostname, final.port or (443 if final.scheme == "https" else 80))
    return final_target, resp, chain, None


def score(findings):
    rated = [f for f in findings if f.status != INFO]
    if not rated:
        return 0
    points = sum(1 if f.status == PASS else 0.5 if f.status == WARN else 0 for f in rated)
    return round(100 * points / len(rated))


def run_web_check(text, timeout=8.0, on_progress=None):
    """Run every check. on_progress(step_text) is called before each step."""
    target = parse_target(text)
    say = on_progress or (lambda _: None)
    findings = []

    say("Connecting...")
    info, cert_error = None, None
    if target.scheme == "https":
        try:
            info = certificate_info(target.host, target.port, timeout)
        except ssl.SSLCertVerificationError as error:
            cert_error = error.verify_message or str(error)
        except OSError as error:
            raise ConnectionError(f"Could not connect to {target.base}: {error}") from None
    findings += check_certificate(target, info, cert_error)

    say("Reading the front page...")
    try:
        page, front, chain, elsewhere = load_front_page(target, timeout, verify=cert_error is None)
    except OSError as error:
        raise ConnectionError(f"Could not load {target.base}: {error}") from None
    if chain:
        findings.append(Finding("Info", "Redirect", INFO,
                                f"{target.base}/ redirects to {' → '.join(chain)}. "
                                f"The checks below use {page.base}."))
    if elsewhere:
        findings.append(Finding("Info", "Redirect", INFO,
                                f"{target.base}/ redirects to another site ({elsewhere}), which was not checked. "
                                "The headers below are from the redirect itself."))

    findings += check_headers(page, front)
    findings += check_mixed_content(page, front)
    findings += check_sri(page, front)
    findings += check_cookies(page, front)
    say("Checking the HTTP redirect...")
    findings += check_redirect(target, timeout)
    say("Checking cross-origin access...")
    findings += check_cors(page, timeout)
    findings += check_exposed(page, timeout, lambda i, n: say(f"Looking for exposed files ({i}/{n})..."))
    say("Checking server settings...")
    findings += check_trace(page, timeout)
    findings += check_well_known(page, timeout)
    return target, findings


def format_report(target, findings, when=None):
    when = when or datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = [f"Web check: {target.base}", f"Date: {when}", f"Score: {score(findings)}/100", ""]
    for status in (FAIL, WARN, PASS, INFO):
        group = [f for f in findings if f.status == status]
        if not group:
            continue
        lines.append({FAIL: "PROBLEMS", WARN: "WARNINGS", PASS: "OK", INFO: "INFO"}[status])
        for f in group:
            lines.append(f"  {SYMBOLS[status]} [{f.category}] {f.check}: {f.detail}")
            if f.fix:
                lines.append(f"      Fix: {f.fix}")
        lines.append("")
    return "\n".join(lines)
