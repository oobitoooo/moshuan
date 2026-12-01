"""moshuan.boot —— 浏览器侧的引导脚本。

会话 ID 放在 HttpOnly cookie 里，JS 读不到，XSS 也外带不走。
但双提交 CSRF 需要页面能读到那个**非** HttpOnly 的值，并且把它塞进请求头。

这段脚本由服务端在响应 HTML 时注入，不出现在磁盘上的 index.html 里——
页面文件保持干净，才拿得去发、去开源、去给人看。
"""

from __future__ import annotations

import re
from typing import Optional

__all__ = ["boot_script", "inject"]

_TEMPLATE = """<script>
/* moshuan —— 同源会话引导。由服务端在响应时注入，磁盘上的 HTML 不含它。 */
(function () {
  var CSRF_COOKIE = "__CSRF_COOKIE__";
  var CSRF_HEADER = "__CSRF_HEADER__";
  var RELOAD_ON_403 = __RELOAD__;

  function readCookie(name) {
    var parts = ("; " + document.cookie).split("; " + name + "=");
    return parts.length === 2 ? decodeURIComponent(parts[1].split(";")[0]) : "";
  }

  var rawFetch = window.fetch.bind(window);
  window.fetch = function (input, init) {
    init = init || {};
    var url;
    try {
      url = new URL(typeof input === "string" ? input : input.url, location.href);
    } catch (e) {
      return rawFetch(input, init);
    }
    /* 跨源请求不加头：加了会触发预检，被 CORS 挡回来 */
    if (url.origin !== location.origin) {
      return rawFetch(input, init);
    }
    var headers = new Headers(init.headers || (input && input.headers) || {});
    var token = readCookie(CSRF_COOKIE);
    if (token) {
      headers.set(CSRF_HEADER, token);
    }
    init.headers = headers;
    init.credentials = "same-origin";
    return rawFetch(input, init).then(function (resp) {
      /* 服务重启过、页面还是旧的：刷一次就好 */
      if (RELOAD_ON_403 && resp.status === 403 && !window.__moshuanReload) {
        window.__moshuanReload = 1;
        setTimeout(function () { location.reload(); }, 60);
      }
      return resp;
    });
  };
})();
</script>
"""


def boot_script(csrf_cookie: str = "moshuan_csrf",
                csrf_header: str = "X-Moshuan-CSRF",
                reload_on_403: bool = True) -> str:
    """生成引导脚本。参数要和 ``Shield`` 上的 cookie / header 名一致。"""
    js = _TEMPLATE.replace("__CSRF_COOKIE__", csrf_cookie)
    js = js.replace("__CSRF_HEADER__", csrf_header)
    js = js.replace("__RELOAD__", "true" if reload_on_403 else "false")
    return js


def inject(html: str, script: Optional[str] = None) -> str:
    """把脚本插到 ``<head>`` 之后；没有 head 就放最前面。"""
    script = script if script is not None else boot_script()
    match = re.search(r"<head[^>]*>", html, re.IGNORECASE)
    if not match:
        return script + html
    cut = match.end()
    return html[:cut] + "\n" + script + html[cut:]
