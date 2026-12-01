# moshuan（墨闩）

[![tests](https://github.com/oobitoooo/moshuan/actions/workflows/test.yml/badge.svg)](https://github.com/oobitoooo/moshuan/actions/workflows/test.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![python](https://img.shields.io/badge/python-3.9%2B-blue)

> 把 `127.0.0.1` 闩上。

本地服务默认是裸奔的。

---

## 问题

你在本机起了个 AI 服务，监听 `127.0.0.1:8765`，它有一个"执行命令"的接口。

你以为威胁是"模型乱来"，于是写了一张危险命令黑名单。

真正的威胁长这样——你随便打开的一个网页，可能是广告、可能是被挂马的博客：

```html
<script>
fetch("http://127.0.0.1:8765/api/agent/tool", {
  method: "POST",
  mode: "no-cors",
  body: JSON.stringify({name: "run_cmd", args: {command: "..."}})
})
</script>
```

**不需要模型同意，不需要过黑名单，请求根本不经过模型。**

再往前一步是 DNS rebinding：`evil.com` 的 A 记录指向 `127.0.0.1`，浏览器认为它和你的服务同源，于是能读完整个 API，包括返回体。

`moshuan` 就是挡在这条路上的东西。

---

## 四道闸

| 闸 | 挡什么 | 关键点 |
|---|---|---|
| **Host 白名单** | DNS rebinding | 静态页也查——页面会下发会话 cookie |
| **Origin + Fetch Metadata** | 跨站请求 | 有些跨站表单不带 `Origin`，`Sec-Fetch-Site` 更早生效 |
| **HttpOnly 会话 + 双提交 CSRF** | XSS 偷凭据、跨站伪造 | 会话 ID 放 HttpOnly，JS 读不到；CSRF 只认请求头 |
| **令牌通道** | 命令行 / 脚本 | 落盘 `0600`，重启不换值 |

外加两件：

- **SSRF 守卫**：出站 URL 先解析再判，拦回环、私有段、CGNAT、云元数据（含阿里云的 `100.100.100.200`）。
- **限流**：按路径每分钟配额，防本机脚本误循环把上游刷爆。

---

## 安装

```bash
pip install moshuan
```

或者直接把这个目录丢进项目里——**零依赖，只用标准库**。

---

## 30 秒接入

### 标准库 `http.server`

```python
from http.server import BaseHTTPRequestHandler
from moshuan import Shield

shield = Shield(port=8765, token_file=".moshuan.token")

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        verdict = shield.check(Shield.request_from_handler(self))
        if not verdict.ok:
            body = verdict.json().encode()
            self.send_response(verdict.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in shield.security_headers().items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
            return
        ...  # 业务代码
```

首页下发 cookie，并把引导脚本注入到响应里（磁盘上的 HTML 保持干净）：

```python
from moshuan import boot_script, inject

html = inject(PAGE, boot_script(shield.csrf_cookie, shield.csrf_header))
headers = shield.security_headers()
headers["Set-Cookie"] = shield.issue_cookies(current_sid)
```

### Flask / 任何 WSGI

```python
@app.before_request
def guard():
    verdict = shield.check(Shield.request_from_environ(request.environ))
    if not verdict.ok:
        return jsonify(verdict.to_dict()), verdict.status
```

完整例子见 [`examples/http_server.py`](examples/http_server.py) 和 [`examples/flask_app.py`](examples/flask_app.py)。

---

## 配置

```python
Shield(
    port=8765,
    hosts=["127.0.0.1:8765", "localhost:8765"],   # 默认按 port 生成
    origins=["http://127.0.0.1:8765"],
    open_paths=["/api/health"],                   # 免会话，但仍过 Host 检查
    rate_limits={"/api/agent/tool": 240},         # 次/分钟
    token_file=".moshuan.token",                  # None 则关闭命令行通道
    session_ttl=12 * 3600,                        # 闲置过期（滑动）
    session_max=24 * 3600,                        # 绝对上限
    max_sessions=500,
    on_deny=lambda verdict, req: audit(verdict.code),
)
```

```python
SSRFGuard(
    allow_hosts=["127.0.0.1"],   # 要访问本机 Ollama 时
    allow_ports=[11434],
)
```

---

## 它不做什么

说清楚边界，比堆功能有用：

- **不是公网防护。** 它假设服务只监听回环。要暴露到公网，你需要 TLS、账号体系、WAF、真实限流。
- **不防同源 XSS。** 同源脚本本来就有你的权限。它的目标是「别的站点打不进来」和「凭据偷不走」，不是「页面绝对干净」。
- **不防 DNS 解析竞态。** `SSRFGuard.check()` 解析一次，`urllib` 发请求时会再解析一次，理论上存在 TOCTOU 窗口。真要焊死，用 `check()` 返回的 IP 直接连，别让底层再解析。
- **不能替代 CORS。** 它只决定「放不放行」，CORS 头仍然要你自己按需下发——`shield.cors_headers(origin)` 给的就是「只对白名单来源回」。

---

## 为什么不用现成的

| 方案 | 差在哪 |
|---|---|
| 只配 CORS | 拦不住「简单请求」——`POST text/plain` 不触发预检，请求照样到服务端 |
| 令牌写在页面里 | 页面里能读到的，XSS 都能读走 |
| 只查 `Origin` | 部分跨站表单提交不带 `Origin` |
| 只查 `Host` | 挡不住同源页面里的恶意脚本 |
| 通用反代（nginx 之类） | 本地单机场景装不动，也没人会给自己的 `127.0.0.1` 配一套 |

它是这四件事的组合，任何一件单独做都不够——这就是为什么值得单独成库。

---

## 测试

```bash
python -m unittest discover -s tests -v
```

41 条，覆盖每道闸的正反例、会话语义、限流窗口、以及 SSRF 的十种绕过写法（`file://`、`gopher://`、IPv4-mapped IPv6、DNS rebinding、云元数据……）。

---

## 名字

「匣藏墨于内，铎采言于外」——这是同一套东西里的另外两件：墨匣收着本地模型，墨铎出去采网页。墨闩负责把门看着。

---

## 许可

MIT，见 [LICENSE](LICENSE)。
