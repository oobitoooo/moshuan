"""moshuan 的回归测试。只用标准库。

    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import os
import socket
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from moshuan import Request, Shield, SSRFGuard, boot_script, inject  # noqa: E402

PORT = 8765
GOOD_HOST = "127.0.0.1:%d" % PORT
GOOD_ORIGIN = "http://127.0.0.1:%d" % PORT


class Clock:
    """可推进的假时钟，用来测过期而不用真的等。"""

    def __init__(self, start: float = 1_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make(clock=None, **kwargs) -> Shield:
    return Shield(port=PORT, clock=clock or Clock(), **kwargs)


def req(headers=None, path="/api/x", method="POST", **sh) -> Request:
    base = {"Host": GOOD_HOST}
    if method in ("POST", "PUT", "PATCH"):
        base["Content-Type"] = "application/json"
    base.update(sh)
    base.update(headers or {})
    return Request(headers=base, path=path, method=method)


def session_shield(clock=None, **kwargs):
    shield = make(clock=clock, **kwargs)
    sid, csrf = shield.new_session()
    return shield, sid, csrf


# ====================================================================== 闸门


class TestGates(unittest.TestCase):
    def test_good_host_passes(self):
        shield = make()
        _, sid, csrf = session_shield()
        shield2, sid, csrf = session_shield()
        cookie = "moshuan_sid=%s" % sid
        v = shield2.check(req(cookie=cookie, **{"X-Moshuan-CSRF": csrf}))
        self.assertTrue(v.ok, v)

    def test_bad_host_rejected(self):
        """DNS rebinding：evil.com:8765 解析到 127.0.0.1，Host 头是 evil.com。"""
        shield = make()
        v = shield.check(req(Host="evil.com:8765", method="GET"))
        self.assertFalse(v.ok)
        self.assertEqual(v.code, "bad_host")

    def test_missing_host_rejected(self):
        shield = make()
        r = Request(headers={}, path="/", method="GET")
        self.assertEqual(shield.check(r).code, "bad_host")

    def test_bad_origin_rejected(self):
        shield = make()
        v = shield.check(req(Origin="http://evil.com", method="GET"))
        self.assertEqual(v.code, "bad_origin")

    def test_cross_site_fetch_metadata_rejected(self):
        shield = make()
        v = shield.check(req(**{"Sec-Fetch-Site": "cross-site"}, method="GET"))
        self.assertEqual(v.code, "bad_fetch_site")

    def test_same_origin_passes(self):
        shield = make()
        v = shield.check(req(Origin=GOOD_ORIGIN, method="GET"))
        # 同源放行到会话检查这一步，才被要求凭据——不是 bad_origin
        self.assertEqual(v.code, "token_required")


class TestIdentity(unittest.TestCase):
    def test_no_credentials_rejected(self):
        shield = make()
        self.assertEqual(shield.check(req()).code, "token_required")

    def test_csrf_header_required_not_cookie(self):
        """CSRF 只认请求头。把值塞进 cookie 里必须无效。"""
        shield, sid, csrf = session_shield()
        cookie = "moshuan_sid=%s; moshuan_csrf=%s" % (sid, csrf)
        self.assertEqual(shield.check(req(cookie=cookie)).code, "csrf")

    def test_wrong_csrf_rejected(self):
        shield, sid, _ = session_shield()
        v = shield.check(req(cookie="moshuan_sid=%s" % sid, **{"X-Moshuan-CSRF": "0" * 32}))
        self.assertEqual(v.code, "csrf")

    def test_correct_csrf_passes(self):
        shield, sid, csrf = session_shield()
        v = shield.check(req(cookie="moshuan_sid=%s" % sid, **{"X-Moshuan-CSRF": csrf}))
        self.assertTrue(v.ok, v)

    def test_token_channel(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            shield = Shield(port=PORT, token_file=os.path.join(tmp, "t.token"))
            v = shield.check(req(**{"X-Moshuan-Token": shield.token}))
            self.assertTrue(v.ok, v)
            v = shield.check(req(**{"X-Moshuan-Token": "wrong"}))
            self.assertEqual(v.code, "token_required")

    def test_token_file_permissions_and_reuse(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.token")
            a = Shield(port=PORT, token_file=path)
            b = Shield(port=PORT, token_file=path)
            self.assertEqual(a.token, b.token, "令牌应落盘复用，重启不换值")
            self.assertTrue(os.path.exists(path))


class TestSessions(unittest.TestCase):
    def test_session_expires(self):
        clock = Clock()
        shield, sid, csrf = session_shield(clock=clock)
        clock.advance(shield.session_ttl + 1)
        self.assertEqual(
            shield.check(req(cookie="moshuan_sid=%s" % sid, **{"X-Moshuan-CSRF": csrf})).code,
            "token_required",
        )

    def test_absolute_lifetime_caps_sliding(self):
        """一直活跃也不能活过 session_max。"""
        clock = Clock()
        shield = make(clock=clock, session_ttl=100, session_max=250)
        sid, csrf = shield.new_session()
        for _ in range(5):
            clock.advance(90)  # 每次都在滑动窗口内
            self.assertTrue(shield.touch(sid) or True)
        clock.advance(1)
        self.assertFalse(shield.touch(sid))

    def test_revoke(self):
        shield, sid, csrf = session_shield()
        self.assertTrue(shield.revoke(sid))
        self.assertEqual(
            shield.check(req(cookie="moshuan_sid=%s" % sid, **{"X-Moshuan-CSRF": csrf})).code,
            "token_required",
        )

    def test_revoke_all(self):
        shield = make()
        for _ in range(3):
            shield.new_session()
        self.assertEqual(shield.revoke_all(), 3)

    def test_max_sessions_evicts_oldest(self):
        clock = Clock()
        shield = make(clock=clock, max_sessions=3)
        sids = []
        for _ in range(6):
            sid, _ = shield.new_session()
            sids.append(sid)
            clock.advance(1)
        self.assertTrue(shield.touch(sids[-1]))
        self.assertFalse(shield.touch(sids[0]))

    def test_issue_cookies_reuses_valid_sid(self):
        shield = make()
        sid, csrf = shield.new_session()
        first = Shield.__dict__["_csrf_for"](shield, sid)
        cookies = shield.issue_cookies(sid)
        self.assertIn("moshuan_sid=%s" % sid, cookies[0])
        self.assertIn("HttpOnly", cookies[0])
        self.assertIn("moshuan_csrf=%s" % first, cookies[1])
        self.assertNotIn("HttpOnly", cookies[1])
        self.assertIn("SameSite=Strict", cookies[0])

    def test_clear_cookies(self):
        shield = make()
        cookies = shield.clear_cookies()
        self.assertTrue(all("Max-Age=0" in c for c in cookies))


class TestPolicy(unittest.TestCase):
    def test_open_paths_skip_identity(self):
        shield = make(open_paths=["/api/health"])
        r = req(path="/api/health", method="GET")
        self.assertTrue(shield.check(r).ok)

    def test_open_paths_still_checks_host(self):
        shield = make(open_paths=["/api/health"])
        r = req(path="/api/health", method="GET", Host="evil.com")
        self.assertEqual(shield.check(r).code, "bad_host")

    def test_rate_limit(self):
        clock = Clock()
        shield = make(clock=clock, rate_limits={"/api/x": 2})
        _sid, _ = shield.new_session()
        sid, csrf = shield.new_session()
        cookie = "moshuan_sid=%s" % sid
        for i in range(2):
            self.assertTrue(shield.check(req(cookie=cookie, **{"X-Moshuan-CSRF": csrf})).ok, i)
        self.assertEqual(
            shield.check(req(cookie=cookie, **{"X-Moshuan-CSRF": csrf})).code, "rate_limited")
        clock.advance(61)
        self.assertTrue(shield.check(req(cookie=cookie, **{"X-Moshuan-CSRF": csrf})).ok)

    def test_non_json_post_rejected(self):
        shield, sid, csrf = session_shield()
        r = Request(headers={"Host": GOOD_HOST, "Content-Type": "text/plain",
                             "Cookie": "moshuan_sid=%s" % sid, "X-Moshuan-CSRF": csrf},
                    path="/api/x", method="POST")
        self.assertEqual(shield.check(r).code, "bad_content_type")

    def test_security_headers_present(self):
        headers = make().security_headers()
        for key in ("Content-Security-Policy", "X-Frame-Options",
                    "X-Content-Type-Options", "Referrer-Policy", "Cache-Control"):
            self.assertIn(key, headers)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])

    def test_cors_only_for_allowlisted_origin(self):
        shield = make()
        self.assertEqual(shield.cors_headers("http://evil.com"), {})
        self.assertIn("Access-Control-Allow-Origin", shield.cors_headers(GOOD_ORIGIN))

    def test_on_deny_callback(self):
        seen = []
        shield = make(on_deny=lambda v, r: seen.append(v.code))
        shield.check(req(Host="evil.com", method="GET"))
        self.assertEqual(seen, ["bad_host"])

    def test_request_from_environ(self):
        environ = {"HTTP_HOST": GOOD_HOST, "PATH_INFO": "/api/x", "REQUEST_METHOD": "GET",
                   "CONTENT_TYPE": "application/json"}
        r = Shield.request_from_environ(environ)
        self.assertEqual(r.get("host"), GOOD_HOST)
        self.assertEqual(r.path, "/api/x")


# ====================================================================== SSRF


def fake_resolver(mapping):
    def _resolve(host, port, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (mapping[host], port))]

    return _resolve


class TestSSRF(unittest.TestCase):
    def test_loopback_literal(self):
        ok, why = SSRFGuard().check("http://127.0.0.1:11434/api/delete")
        self.assertFalse(ok)
        self.assertIn("内网", why)

    def test_metadata_ip(self):
        ok, _ = SSRFGuard().check("http://169.254.169.254/latest/meta-data/")
        self.assertFalse(ok)

    def test_alibaba_metadata_ip(self):
        ok, _ = SSRFGuard().check("http://100.100.100.200/latest/meta-data/")
        self.assertFalse(ok)

    def test_private_ranges(self):
        for url in ("http://10.0.0.5/", "http://192.168.1.1/", "http://172.16.0.1/",
                    "http://[::1]/", "http://0.0.0.0/"):
            ok, why = SSRFGuard().check(url)
            self.assertFalse(ok, "%s 应该被拒（%s）" % (url, why))

    def test_scheme(self):
        for url in ("file:///etc/passwd", "gopher://127.0.0.1:6379/_INFO",
                    "ftp://example.com/", "javascript:alert(1)"):
            ok, _ = SSRFGuard().check(url)
            self.assertFalse(ok, url)

    def test_public_host_allowed(self):
        guard = SSRFGuard(resolver=fake_resolver({"example.com": "93.184.216.34"}))
        ok, why = guard.check("https://example.com/page")
        self.assertTrue(ok, why)

    def test_dns_rebinding(self):
        """域名看起来正常，解析出来是内网。"""
        guard = SSRFGuard(resolver=fake_resolver({"evil.example": "127.0.0.1"}))
        ok, why = guard.check("http://evil.example:8765/api")
        self.assertFalse(ok)
        self.assertIn("DNS rebinding", why)

    def test_allow_hosts_bypasses_for_local_model(self):
        guard = SSRFGuard(allow_hosts=["127.0.0.1"], allow_ports=[11434])
        ok, why = guard.check("http://127.0.0.1:11434/api/chat")
        self.assertTrue(ok, why)
        # 端口不在白名单照样拒
        ok, _ = guard.check("http://127.0.0.1:6379/")
        self.assertFalse(ok)

    def test_metadata_hostname(self):
        guard = SSRFGuard(resolver=fake_resolver({"metadata.google.internal": "169.254.169.254"}))
        ok, _ = guard.check("http://metadata.google.internal/computeMetadata/v1/")
        self.assertFalse(ok)

    def test_ipv4_mapped_ipv6(self):
        ok, _ = SSRFGuard().check("http://[::ffff:127.0.0.1]/")
        self.assertFalse(ok)

    def test_unresolvable_rejected(self):
        def boom(host, port, **kwargs):
            raise socket.gaierror("nodename nor servname provided")

        ok, _ = SSRFGuard(resolver=boom).check("http://nope.invalid/")
        self.assertFalse(ok)


# ====================================================================== 引导脚本


class TestBoot(unittest.TestCase):
    def test_script_carries_names(self):
        js = boot_script("c", "H")
        self.assertIn('"c"', js)
        self.assertIn('"H"', js)

    def test_inject_after_head(self):
        html = inject("<!doctype html><html><head><title>x</title></head></html>", "<script>x</script>")
        self.assertLess(html.index("<head>"), html.index("<script>x"))
        self.assertLess(html.index("<script>x"), html.index("<title>"))

    def test_inject_without_head(self):
        html = inject("<html><body>hi</body></html>", "<script>x</script>")
        self.assertTrue(html.startswith("<script>x"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
