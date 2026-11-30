import unittest
import web_check as wc

def resp(headers=None, body=b"", cookies=None, status=200):
    return wc.Response(status, {k.lower(): v for k, v in (headers or {}).items()}, cookies or [], body)

HTTPS = wc.Target("https", "site.no", 443)

class CSPDeep(unittest.TestCase):
    def find(self, csp):
        r = resp({"Content-Security-Policy": csp})
        return {f.check: f for f in wc.check_headers(HTTPS, r)}["Content-Security-Policy"]
    def test_strong_csp_passes(self):
        self.assertEqual(self.find("default-src 'self'; object-src 'none'; base-uri 'self'").status, wc.PASS)
    def test_missing_base_uri_warns(self):
        f = self.find("default-src 'self'; object-src 'none'")
        self.assertEqual(f.status, wc.WARN); self.assertIn("base-uri", f.detail)
    def test_unsafe_inline_warns(self):
        f = self.find("default-src 'self'; base-uri 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'")
        self.assertEqual(f.status, wc.WARN); self.assertIn("unsafe-inline", f.detail)
    def test_object_src_covered_by_default_src(self):
        f = self.find("default-src 'none'; base-uri 'self'")
        self.assertEqual(f.status, wc.PASS)

class MixedContent(unittest.TestCase):
    def test_flags_http_script(self):
        f = wc.check_mixed_content(HTTPS, resp(body=b'<script src="http://cdn.com/a.js"></script>'))
        self.assertEqual(f[0].status, wc.WARN); self.assertIn("cdn.com", f[0].detail)
    def test_http_link_in_anchor_is_not_mixed(self):
        f = wc.check_mixed_content(HTTPS, resp(body=b'<a href="http://example.com">x</a>'))
        self.assertEqual(f[0].status, wc.PASS)
    def test_https_only_passes(self):
        f = wc.check_mixed_content(HTTPS, resp(body=b'<img src="https://site.no/a.png">'))
        self.assertEqual(f[0].status, wc.PASS)
    def test_http_target_skipped(self):
        self.assertEqual(wc.check_mixed_content(wc.Target("http", "x", 80), resp(body=b"<img src='http://a'>")), [])

class SRI(unittest.TestCase):
    def test_external_without_integrity_warns(self):
        f = wc.check_sri(HTTPS, resp(body=b'<script src="https://gc.zgo.at/count.js"></script>'))
        self.assertEqual(f[0].status, wc.WARN)
    def test_external_with_integrity_passes(self):
        f = wc.check_sri(HTTPS, resp(body=b'<script src="https://cdn.com/x.js" integrity="sha384-abc" crossorigin></script>'))
        self.assertEqual(f[0].status, wc.PASS)
    def test_same_site_script_ignored(self):
        self.assertEqual(wc.check_sri(HTTPS, resp(body=b'<script src="/_next/x.js"></script>')), [])
    def test_no_external_scripts_no_row(self):
        self.assertEqual(wc.check_sri(HTTPS, resp(body=b"<p>hi</p>")), [])

class CookiePrefix(unittest.TestCase):
    def one(self, raw):
        return wc.check_cookies(HTTPS, resp(cookies=[raw]))[0]
    def test_host_prefix_without_secure_warns(self):
        f = self.one("__Host-sid=abc; Path=/; HttpOnly; SameSite=Lax")
        self.assertEqual(f.status, wc.FAIL)  # missing Secure on https is already a fail
        self.assertIn("__Host-", f.detail)
    def test_host_prefix_correct_passes(self):
        f = self.one("__Host-sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
        self.assertEqual(f.status, wc.PASS)
    def test_host_prefix_with_domain_warns(self):
        f = self.one("__Host-sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax; Domain=site.no")
        self.assertEqual(f.status, wc.WARN); self.assertIn("no Domain", f.detail)

if __name__ == "__main__":
    unittest.main(verbosity=1)
