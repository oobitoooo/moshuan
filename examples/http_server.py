"""最小可运行示范：一个被 moshuan 闩住的本地服务。

    python examples/http_server.py
    # 打开 http://127.0.0.1:8765

它做三件朴素的事：
  1. 首页注入引导脚本，下发 HttpOnly 会话 + CSRF cookie；
  2. ``/api/echo`` 只有带着正确会话和 CSRF 头才回；
  3. ``/api/fetch`` 先过 SSRF 守卫，再出站——所以它抓不了内网和云元数据。

想验证防护生效，在任意**别的**网页的控制台里执行：

    fetch("http://127.0.0.1:8765/api/echo", {method: "POST", body: "{}"})
    // → 跨源，被 Origin / Sec-Fetch-Site 挡住

    fetch("http://127.0.0.1:8765/api/fetch", {method: "POST",
          body: JSON.stringify({url: "http://169.254.169.254/latest/meta-data/"})})
    // → 即使同源，也被 SSRF 守卫挡住
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from moshuan import Shield, SSRFGuard, boot_script, inject  # noqa: E402

PORT = int(os.environ.get("MOSHUAN_DEMO_PORT", "8765"))

shield = Shield(
    port=PORT,
    token_file=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".moshuan.token"),
    rate_limits={"/api/fetch": 30, "/api/echo": 120},
)
ssrf = SSRFGuard()

PAGE = """<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>moshuan 示范</title></head>
<body style="font:15px/1.7 system-ui;max-width:46em;margin:6em auto;padding:0 1.5em">
<h1>闩上了</h1>
<p>这个页面带着 HttpOnly 会话 cookie，引导脚本会给同源请求补上 CSRF 头。</p>
<button id="go">调一次 /api/echo</button>
<pre id="out" style="background:#f4f4f4;padding:1em;border-radius:6px"></pre>
<script>
document.getElementById("go").onclick = async function () {
  var resp = await fetch("/api/echo", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({hello: "world"})
  });
  document.getElementById("out").textContent = resp.status + "\\n" + await resp.text();
};
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "moshuan-demo/0.1"

    # ------------------------------------------------------------------ 工具

    def _send(self, code: int, body: bytes, ctype: str, extra=None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            if key == "Set-Cookie":
                for cookie in (value if isinstance(value, list) else [value]):
                    self.send_header("Set-Cookie", cookie)
            else:
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send(code, body, "application/json; charset=utf-8", shield.security_headers())

    def _guard(self) -> bool:
        verdict = shield.check(Shield.request_from_handler(self))
        if verdict.ok:
            return True
        self._send(verdict.status, verdict.json().encode("utf-8"),
                   "application/json; charset=utf-8", shield.security_headers())
        return False

    def _body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > 1 << 20:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            return {}

    # ------------------------------------------------------------------ 路由

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            html = inject(PAGE, boot_script(shield.csrf_cookie, shield.csrf_header))
            headers = shield.security_headers()
            headers["Set-Cookie"] = shield.issue_cookies(
                Shield.request_from_handler(self).cookies.get(shield.sid_cookie))
            self._send(200, html.encode("utf-8"), "text/html; charset=utf-8", headers)
            return
        if not self._guard():
            return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:
        if not self._guard():
            return
        path = self.path.split("?", 1)[0]
        body = self._body()

        if path == "/api/echo":
            self._json(200, {"ok": True, "echo": body})
            return

        if path == "/api/fetch":
            url = str(body.get("url") or "").strip()
            if not url:
                self._json(400, {"error": "缺 url"})
                return
            allowed, reason = ssrf.check(url)
            if not allowed:
                self._json(403, {"error": reason, "code": "ssrf_blocked"})
                return
            try:
                with urllib.request.urlopen(url, timeout=10) as resp:
                    raw = resp.read(200_000)
                    text = raw.decode(resp.headers.get_content_charset() or "utf-8", "replace")
            except Exception as exc:  # 示范而已，真实项目按类型分
                self._json(502, {"error": str(exc)[:200]})
                return
            self._json(200, {"url": url, "chars": len(text)})
            return

        self._json(404, {"error": "not found"})

    def log_message(self, fmt, *args) -> None:
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print("http://127.0.0.1:%d" % PORT)
    if shield.token:
        print("命令行令牌：%s" % shield.token_file)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
