"""Tests for the web check, against small web sites running on this computer."""
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import web_check as wc

SPA_PAGE = b"<html><body><div id='root'></div></body></html>"


def make_site(routes, headers=None, cookies=(), catch_all=False, cors_reflect=False, trace=False):
    """routes: {path: body}. Unknown paths give 404, or the SPA page when catch_all."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def version_string(self):           # Otherwise Python adds "Server: BaseHTTP/0.6 Python/3.x"
            return (headers or {}).get("Server", "testsite")

        def send(self, status, body):
            self.send_response(status)
            for name, value in (headers or {}).items():
                if name != "Server":
                    self.send_header(name, value)
            for cookie in cookies:
                self.send_header("Set-Cookie", cookie)
            origin = self.headers.get("Origin")
            if cors_reflect and origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path in routes:
                self.send(200, routes[self.path])
            elif catch_all:
                self.send(200, SPA_PAGE)
            else:
                self.send(404, b"not found")

        def do_TRACE(self):
            if trace:
                self.send(200, b"TRACE / HTTP/1.1\r\n")
            else:
                self.send(405, b"no")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def by_check(findings):
    return {f.check: f for f in findings}


GOOD_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; base-uri 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=()",
    "Server": "cloudflare",
}


def test_parse_target():
    t = wc.parse_target("example.com")
    assert (t.scheme, t.host, t.port, t.base) == ("https", "example.com", 443, "https://example.com")
    t = wc.parse_target("http://127.0.0.1:8080/some/page")
    assert t.base == "http://127.0.0.1:8080"
    for bad in ["", "ftp://x.com", "https://"]:
        try:
            wc.parse_target(bad)
            raise AssertionError(bad)
        except ValueError:
            pass


def test_bad_site_problems_are_found():
    server, url = make_site(
        routes={"/": b"<html>home</html>",
                "/.env": b"DB_PASSWORD=secret\nJWT_KEY=abc\n",
                "/.git/HEAD": b"ref: refs/heads/main\n",
                "/swagger/index.html": b"<title>Swagger UI</title>",
                "/robots.txt": b"User-agent: *\nDisallow: /admin\n"},
        headers={"X-Powered-By": "Express", "Server": "nginx/1.18.0"},
        cookies=["session=abc123; Path=/"], cors_reflect=True, trace=True)
    try:
        target, findings = wc.run_web_check(url, timeout=3)
    finally:
        server.shutdown()
        server.server_close()
    f = by_check(findings)
    assert f["/.env"].status == wc.FAIL
    assert f["/.git/HEAD"].status == wc.FAIL
    assert f["/swagger/index.html"].status == wc.WARN
    assert f["Technology leaks"].status == wc.WARN and "Express" in f["Technology leaks"].detail
    assert f["Content-Security-Policy"].status == wc.WARN
    assert f["Clickjacking protection"].status == wc.WARN
    assert f["Cookie 'session'"].status == wc.WARN       # Plain HTTP, so Secure is not required here
    assert f["Cross-origin access"].status == wc.FAIL
    assert f["TRACE method"].status == wc.WARN
    assert "/admin" in f["robots.txt"].detail
    assert f["Certificate"].status == wc.FAIL            # Checked over plain HTTP
    assert wc.score(findings) < 50


def test_good_spa_site_has_no_false_alarms():
    server, url = make_site(routes={"/": SPA_PAGE}, headers=GOOD_HEADERS,
                            cookies=["session=x; Secure; HttpOnly; SameSite=Lax"], catch_all=True)
    try:
        _, findings = wc.run_web_check(url, timeout=3)
    finally:
        server.shutdown()
        server.server_close()
    f = by_check(findings)
    assert f["Common sensitive files"].status == wc.PASS, "SPA catch-all must not count as exposed files"
    for name in ["Content-Security-Policy", "X-Content-Type-Options", "Clickjacking protection",
                 "Referrer-Policy", "Technology leaks", "Cross-origin access", "TRACE method"]:
        assert f[name].status == wc.PASS, name
    assert f["Cookie 'session'"].status == wc.PASS


def test_catch_all_site_with_a_real_env_file_is_still_caught():
    server, url = make_site(routes={"/": SPA_PAGE, "/.env": b"API_KEY=123\n"}, catch_all=True)
    try:
        _, findings = wc.run_web_check(url, timeout=3)
    finally:
        server.shutdown()
        server.server_close()
    assert by_check(findings)["/.env"].status == wc.FAIL


def test_weak_csp_and_short_hsts():
    target = wc.parse_target("https://example.com")
    resp = wc.Response(200, {"content-security-policy": "default-src 'self' 'unsafe-inline'",
                             "strict-transport-security": "max-age=600"}, [], b"")
    f = by_check(wc.check_headers(target, resp))
    assert f["Content-Security-Policy"].status == wc.WARN and "unsafe-inline" in f["Content-Security-Policy"].detail
    assert f["Strict-Transport-Security"].status == wc.WARN
    resp.headers["strict-transport-security"] = "max-age=31536000; includeSubDomains"
    assert by_check(wc.check_headers(target, resp))["Strict-Transport-Security"].status == wc.PASS
    del resp.headers["strict-transport-security"]
    assert by_check(wc.check_headers(target, resp))["Strict-Transport-Security"].status == wc.FAIL


def test_https_cookie_without_secure_fails():
    target = wc.parse_target("https://example.com")
    resp = wc.Response(200, {}, ["token=1; HttpOnly; SameSite=Strict"], b"")
    assert wc.check_cookies(target, resp)[0].status == wc.FAIL


def test_certificate_checks():
    target = wc.parse_target("https://example.com")
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    cert = {"notAfter": "Mar  1 00:00:00 2026 GMT", "issuer": ((("organizationName", "Let's Encrypt"),),)}
    info = {"cert": cert, "version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384"}
    f = by_check(wc.check_certificate(target, info, now=now))
    assert f["Certificate expiry"].status == wc.PASS and "Let's Encrypt" in f["Certificate expiry"].detail
    assert f["TLS version"].status == wc.PASS
    soon = dict(info, cert=dict(cert, notAfter="Jan 20 00:00:00 2026 GMT"))
    assert by_check(wc.check_certificate(target, soon, now=now))["Certificate expiry"].status == wc.WARN
    old = dict(info, version="TLSv1")
    assert by_check(wc.check_certificate(target, old, now=now))["TLS version"].status == wc.FAIL
    assert wc.check_certificate(target, error="certificate has expired")[0].status == wc.FAIL


def test_score_and_report():
    findings = [wc.Finding("A", "one", wc.PASS, "ok"), wc.Finding("A", "two", wc.FAIL, "bad", "fix it"),
                wc.Finding("A", "three", wc.INFO, "note")]
    assert wc.score(findings) == 50
    report = wc.format_report(wc.parse_target("example.com"), findings, when="2026-11-30 03:00")
    assert "Score: 50/100" in report and "Fix: fix it" in report
    assert report.index("PROBLEMS") < report.index("OK")


def test_unreachable_site_raises_connection_error():
    try:
        wc.run_web_check("http://127.0.0.1:1", timeout=1)
        raise AssertionError("should fail")
    except ConnectionError:
        pass


if __name__ == "__main__":
    tests = [f for name, f in sorted(globals().items()) if name.startswith("test_")]
    for test in tests:
        test()
    print(f"All {len(tests)} tests passed")