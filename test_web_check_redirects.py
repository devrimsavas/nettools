import threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
import web_check as wc

SECURE = {"X-Content-Type-Options": "nosniff", "X-Frame-Options": "SAMEORIGIN",
          "Referrer-Policy": "strict-origin-when-cross-origin"}

def fake(routes):
    def request(url, method="GET", headers=None, timeout=8.0, verify=True):
        status, hdrs = routes[url]
        return wc.Response(status, {k.lower(): v for k, v in hdrs.items()}, [], b"")
    return request

class Redirects(unittest.TestCase):
    def tearDown(self):
        wc.request = ORIGINAL

    def test_follows_apex_to_www(self):
        wc.request = fake({"https://example.no/": (301, {"Location": "https://www.example.no/"}),
                           "https://www.example.no/": (200, SECURE)})
        page, resp, chain, elsewhere = wc.load_front_page(wc.parse_target("example.no"))
        self.assertEqual(page.host, "www.example.no")
        self.assertEqual(chain, ["https://www.example.no/"])
        self.assertIsNone(elsewhere)
        result = {f.check: f.status for f in wc.check_headers(page, resp)}
        self.assertEqual(result["X-Content-Type-Options"], wc.PASS)
        self.assertEqual(result["Clickjacking protection"], wc.PASS)
        self.assertEqual(result["Referrer-Policy"], wc.PASS)

    def test_follows_several_hops_and_303(self):
        wc.request = fake({"https://example.no/": (303, {"Location": "/no"}),
                           "https://example.no/no": (302, {"Location": "https://www.example.no/no/"}),
                           "https://www.example.no/no/": (200, SECURE)})
        page, resp, chain, _ = wc.load_front_page(wc.parse_target("example.no"))
        self.assertEqual(resp.status, 200)
        self.assertEqual(len(chain), 2)

    def test_does_not_follow_to_another_site(self):
        wc.request = fake({"https://example.no/": (302, {"Location": "https://other.com/"})})
        page, resp, chain, elsewhere = wc.load_front_page(wc.parse_target("example.no"))
        self.assertEqual(page.host, "example.no")
        self.assertEqual(elsewhere, "https://other.com/")

    def test_stops_redirect_loops(self):
        wc.request = fake({"https://example.no/": (302, {"Location": "https://www.example.no/"}),
                           "https://www.example.no/": (302, {"Location": "https://example.no/"})})
        page, resp, chain, _ = wc.load_front_page(wc.parse_target("example.no"))
        self.assertEqual(len(chain), wc.MAX_REDIRECTS)

    def test_same_site(self):
        self.assertTrue(wc.same_site("finn.no", "www.finn.no"))
        self.assertTrue(wc.same_site("api.devrimdev.no", "devrimdev.no"))
        self.assertFalse(wc.same_site("finn.no", "notfinn.no"))
        self.assertFalse(wc.same_site("finn.no", "other.com"))

class RealServer(unittest.TestCase):
    """Real HTTP: a redirect without headers, then the page with them."""
    def test_headers_come_from_final_page(self):
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/":
                    self.send_response(301); self.send_header("Location", "/home"); self.end_headers()
                else:
                    self.send_response(200)
                    for k, v in SECURE.items(): self.send_header(k, v)
                    self.end_headers(); self.wfile.write(b"ok")
            def log_message(self, *a): pass
        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            page, resp, chain, _ = wc.load_front_page(wc.parse_target(f"http://127.0.0.1:{srv.server_port}"))
            self.assertEqual(resp.header("x-content-type-options"), "nosniff")
            self.assertTrue(chain[0].endswith("/home"))
        finally:
            srv.shutdown()

ORIGINAL = wc.request
if __name__ == "__main__":
    unittest.main(verbosity=2)
