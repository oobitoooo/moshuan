"""moshuan.guard —— 本地服务的四道闸。

威胁模型只有一句话：

    你开着 127.0.0.1:8765，浏览器里任何一个页面都能 POST 它。

不需要模型同意，不需要过危险命令黑名单，请求从浏览器直接进来。
``Shield`` 就是挡在那条路上的东西。

设计约束：
  * 只用标准库。
  * 不绑定框架：核心是纯状态对象 + ``check()``，附带 http.server / WSGI 适配。
  * 默认拒绝，放行要显式。
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

__all__ = ["Request", "Verdict", "Shield", "DEFAULT_CSP"]

#: 默认内容安全策略。单文件内联脚本的应用必须先放行 ``'unsafe-inline'``，
#: 否则页面直接白屏；有构建链的项目请把它收紧到 nonce。
DEFAULT_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


@dataclass(frozen=True)
class Request:
    """一次请求里跟鉴权有关的最小信息集。

    故意不依赖任何框架的 request 对象，这样 Flask / FastAPI / http.server /
    自写 socket 服务都能构造出来。
    """

    headers: Mapping[str, str]
    path: str = "/"
    method: str = "GET"

    def get(self, name: str, default: str = "") -> str:
        """大小写不敏感的 header 取值。"""
        low = name.lower()
        for k, v in self.headers.items():
            if k.lower() == low:
                return v or ""
        return default

    @property
    def cookies(self) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for part in self.get("Cookie").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out


@dataclass(frozen=True)
class Verdict:
    """``ok`` 为真表示放行；其余字段只在拒绝时有意义。"""

    ok: bool
    code: Optional[str] = None
    status: int = 403
    message: str = ""

    def to_dict(self) -> Dict[str, object]:
        d: Dict[str, object] = {"ok": False}
        if self.code:
            d["code"] = self.code
        if self.message:
            d["error"] = self.message
        return d

    def json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)


OK = Verdict(True)


class Shield:
    """本地服务的鉴权与暴露面控制。

    典型用法::

        shield = Shield(port=8765)
        req = Shield.request_from_handler(handler)
        verdict = shield.check(req)
        if not verdict.ok:
            return send(verdict.status, verdict.json(), shield.security_headers())
    """

    def __init__(
        self,
        port: int = 8765,
        *,
        hosts: Optional[Sequence[str]] = None,
        origins: Optional[Sequence[str]] = None,
        open_paths: Iterable[str] = (),
        rate_limits: Optional[Mapping[str, int]] = None,
        token_file: Optional[str] = None,
        sid_cookie: str = "moshuan_sid",
        csrf_cookie: str = "moshuan_csrf",
        csrf_header: str = "X-Moshuan-CSRF",
        token_header: str = "X-Moshuan-Token",
        session_ttl: int = 12 * 3600,
        session_max: int = 24 * 3600,
        max_sessions: int = 500,
        require_json_post: bool = True,
        clock: Optional[Callable[[], float]] = None,
        on_deny: Optional[Callable[[Verdict, Request], None]] = None,
    ) -> None:
        self.port = port
        self.hosts = {h.lower() for h in (hosts or _default_hosts(port))}
        self.origins = {o.lower() for o in (origins or _default_origins(port))}
        self.open_paths = set(open_paths)
        self.rate_limits = dict(rate_limits or {})
        self.sid_cookie = sid_cookie
        self.csrf_cookie = csrf_cookie
        self.csrf_header = csrf_header
        self.token_header = token_header
        self.session_ttl = session_ttl
        self.session_max = session_max
        self.max_sessions = max_sessions
        self.require_json_post = require_json_post
        self._clock = clock or time.time
        self._on_deny = on_deny

        self._sessions: Dict[str, Tuple[float, float]] = {}
        self._sess_lock = threading.Lock()
        # 重启即换 key：旧 cookie 一律失效，被顶回登录态，不会留下可重放的凭据。
        self._session_key = secrets.token_bytes(32)

        self._rate: Dict[Tuple[str, int], int] = {}
        self._rate_lock = threading.Lock()

        self.token_file = token_file
        self._token: Optional[str] = self._load_token() if token_file else None

    # ------------------------------------------------------------------ 令牌

    def _load_token(self) -> Optional[str]:
        """令牌落盘复用：重启后命令行不必换值，也不用改脚本。"""
        assert self.token_file is not None
        try:
            with open(self.token_file, "r", encoding="utf-8") as f:
                t = f.read().strip()
            if len(t) >= 16:
                return t
        except OSError:
            pass
        t = secrets.token_urlsafe(24)
        try:
            parent = os.path.dirname(os.path.abspath(self.token_file))
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(self.token_file, "w", encoding="utf-8") as f:
                f.write(t)
            os.chmod(self.token_file, 0o600)  # Windows 上无效，但别在别的平台上漏
        except OSError:
            pass
        return t

    @property
    def token(self) -> Optional[str]:
        return self._token

    # ------------------------------------------------------------------ 会话

    def _csrf_for(self, sid: str) -> str:
        return hmac.new(self._session_key, sid.encode("utf-8"), "sha256").hexdigest()[:32]

    def new_session(self) -> Tuple[str, str]:
        """发放一个会话，返回 ``(sid, csrf)``。sid 只进 HttpOnly cookie。"""
        sid = secrets.token_urlsafe(32)
        now = self._clock()
        with self._sess_lock:
            for k, (created, last) in list(self._sessions.items()):
                if now - last > self.session_ttl or now - created > self.session_max:
                    self._sessions.pop(k, None)
            if len(self._sessions) >= self.max_sessions:
                order = sorted(self._sessions.items(), key=lambda kv: kv[1][1])
                for k, _v in order[: len(self._sessions) - self.max_sessions + 1]:
                    self._sessions.pop(k, None)
            self._sessions[sid] = (now, now)
        return sid, self._csrf_for(sid)

    def touch(self, sid: str) -> bool:
        """滑动过期 + 绝对上限，两道闸都要有。"""
        now = self._clock()
        with self._sess_lock:
            ent = self._sessions.get(sid)
            if ent is None:
                return False
            created, last = ent
            if now - last > self.session_ttl or now - created > self.session_max:
                self._sessions.pop(sid, None)
                return False
            self._sessions[sid] = (created, now)
            return True

    def revoke(self, sid: str) -> bool:
        with self._sess_lock:
            return self._sessions.pop(sid, None) is not None

    def revoke_all(self) -> int:
        with self._sess_lock:
            n = len(self._sessions)
            self._sessions.clear()
        return n

    def issue_cookies(self, sid: Optional[str] = None) -> List[str]:
        """下发两个 cookie。已有有效会话就沿用，刷新页面不会把别的标签页踢掉。"""
        if sid and self.touch(sid):
            return [self._cookie(self.sid_cookie, sid, http_only=True),
                    self._cookie(self.csrf_cookie, self._csrf_for(sid))]
        sid, csrf = self.new_session()
        return [self._cookie(self.sid_cookie, sid, http_only=True),
                self._cookie(self.csrf_cookie, csrf)]

    def clear_cookies(self) -> List[str]:
        return [self._cookie(self.sid_cookie, "", http_only=True, max_age=0),
                self._cookie(self.csrf_cookie, "", max_age=0)]

    def _cookie(self, name: str, value: str, http_only: bool = False,
                max_age: Optional[int] = None) -> str:
        age = self.session_ttl if max_age is None else max_age
        parts = ["%s=%s" % (name, value), "Path=/", "SameSite=Strict", "Max-Age=%d" % age]
        if http_only:
            parts.append("HttpOnly")
        return "; ".join(parts)

    # ---------------------------------------------------------------- 鉴权主路径

    def check(self, req: Request, path: Optional[str] = None) -> Verdict:
        """放行返回 ``Verdict.ok``；拒绝时已记录审计，调用方直接回错误包。"""
        target = path if path is not None else req.path
        target = (target or "/").split("?", 1)[0]

        verdict = self._gate_host(req)
        if verdict:
            return self._deny(req, verdict)

        verdict = self._gate_origin(req)
        if verdict:
            return self._deny(req, verdict)

        verdict = self._gate_fetch_site(req)
        if verdict:
            return self._deny(req, verdict)

        if target in self.open_paths:
            return OK

        verdict = self._gate_identity(req)
        if verdict:
            return self._deny(req, verdict)

        if self.require_json_post and req.method.upper() in ("POST", "PUT", "PATCH"):
            ct = req.get("Content-Type").lower()
            if ct and "json" not in ct:
                return self._deny(req, Verdict(False, "bad_content_type", 415,
                                               "只接受 JSON 请求体"))

        if not self.rate_ok(target):
            return self._deny(req, Verdict(False, "rate_limited", 429, "请求过于频繁"))

        return OK

    def _gate_host(self, req: Request) -> Optional[Verdict]:
        """Host 必须是白名单里的回环地址。

        防的是 DNS rebinding：``evil.com:8765`` 解析到 127.0.0.1，浏览器认为同源，
        攻击者就能读完整个 API。静态页也要过这一关——页面会下发会话 cookie。
        缺 Host 同样拒绝：HTTP/1.0 和裸 socket 可以不带。
        """
        host = req.get("Host").lower()
        if host in self.hosts:
            return None
        return Verdict(False, "bad_host", 403,
                       "Host 不在白名单（DNS rebinding 防护）：%s" % (host or "<缺失>"))

    def _gate_origin(self, req: Request) -> Optional[Verdict]:
        origin = req.get("Origin").lower()
        if origin and origin not in self.origins:
            return Verdict(False, "bad_origin", 403, "跨源请求已拒绝：%s" % origin)
        return None

    def _gate_fetch_site(self, req: Request) -> Optional[Verdict]:
        """OWASP Fetch Metadata：现代浏览器必带，cross-site 一律拒。

        比 Origin 更早生效——有些跨站表单提交不带 Origin。
        """
        if req.get("Sec-Fetch-Site").lower() == "cross-site":
            return Verdict(False, "bad_fetch_site", 403, "Sec-Fetch-Site: cross-site")
        return None

    def _gate_identity(self, req: Request) -> Optional[Verdict]:
        """两条通道：浏览器走 HttpOnly 会话 + 双提交 CSRF；命令行走令牌。"""
        sid = req.cookies.get(self.sid_cookie) or ""
        if sid and self.touch(sid):
            got = req.get(self.csrf_header)
            # 只认请求头，不认 cookie 里的同名值——否则等于没校验。
            if hmac.compare_digest(got.encode(), self._csrf_for(sid).encode()):
                return None
            return Verdict(False, "csrf", 403, "CSRF 校验失败（刷新页面一次）")

        tok = req.get(self.token_header)
        if tok and self._token and hmac.compare_digest(tok, self._token):
            return None

        where = ("命令行令牌见 %s" % self.token_file) if self.token_file else "本服务未开命令行通道"
        return Verdict(False, "token_required", 403, "缺会话。刷新页面一次；" + where)

    def rate_ok(self, path: str) -> bool:
        """每分钟粗略配额：防本机脚本误循环把上游刷爆。不是防外网——外网进不来。"""
        limit = self.rate_limits.get(path)
        if not limit:
            return True
        win = int(self._clock() // 60)
        key = (path, win)
        with self._rate_lock:
            n = self._rate.get(key, 0) + 1
            if len(self._rate) > 600:
                # 只淘汰过期窗口。整表清空等于给限流自己开后门。
                for k in [k for k in self._rate if k[1] < win - 1]:
                    self._rate.pop(k, None)
            self._rate[key] = n
        return n <= limit

    # ------------------------------------------------------------------ 审计

    def _deny(self, req: Request, verdict: Verdict) -> Verdict:
        if self._on_deny is not None:
            try:
                self._on_deny(verdict, req)
            except Exception:
                pass  # 审计坏了不能连累鉴权
        return verdict

    # ------------------------------------------------------------------ 响应头

    def security_headers(self, csp: Optional[str] = None) -> Dict[str, str]:
        return {
            "Content-Security-Policy": csp or DEFAULT_CSP,
            "X-Frame-Options": "DENY",          # 配合 CSP 的 frame-ancestors，防点击劫持
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cache-Control": "no-store",
        }

    def cors_headers(self, origin: str) -> Dict[str, str]:
        """只有白名单来源才回 CORS 头。同源请求本来不需要，跨源请求一律拿不到。"""
        if origin.lower() in self.origins:
            return {"Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true",
                    "Vary": "Origin"}
        return {}

    # ------------------------------------------------------------------ 适配层

    @classmethod
    def request_from_handler(cls, handler) -> Request:
        """从 ``http.server.BaseHTTPRequestHandler`` 实例构造 Request。"""
        headers = {k: v for k, v in (handler.headers or {}).items()}
        return Request(headers=headers,
                       path=getattr(handler, "path", "/"),
                       method=getattr(handler, "command", "GET"))

    @classmethod
    def request_from_environ(cls, environ: Mapping[str, str]) -> Request:
        """从 WSGI environ 构造 Request（Flask / Django / FastAPI 的 WSGI 模式通用）。"""
        headers: Dict[str, str] = {}
        for key, value in environ.items():
            if key.startswith("HTTP_"):
                headers[key[5:].replace("_", "-")] = str(value)
        if environ.get("CONTENT_TYPE"):
            headers["Content-Type"] = str(environ["CONTENT_TYPE"])
        return Request(headers=headers,
                       path=str(environ.get("PATH_INFO") or "/"),
                       method=str(environ.get("REQUEST_METHOD") or "GET"))


def _default_hosts(port: int) -> Sequence[str]:
    return ["127.0.0.1:%d" % port, "localhost:%d" % port, "[::1]:%d" % port]


def _default_origins(port: int) -> Sequence[str]:
    return ["http://127.0.0.1:%d" % port, "http://localhost:%d" % port,
            "http://[::1]:%d" % port]
