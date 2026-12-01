# 威胁模型

这份文档存在的理由：安全库不写威胁模型，等于让人相信一个黑盒。

---

## 1. 资产

一个监听回环的本地服务，通常握着这些东西：

| 资产 | 说明 |
|---|---|
| **文件系统访问** | 读、写、删、跑命令——本地 AI 助手基本都有 |
| **凭据** | `.ssh`、`.env`、浏览器 cookie、云 CLI 的 token |
| **模型与 API 额度** | 打爆你的付费 API，或者白嫖你的 GPU |
| **内网位置** | 一旦能出站，它就是进入内网的跳板 |

---

## 2. 攻击者模型

### A. 你随便访问的一个网页

最现实的一类。广告位、被挂马的博客、恶意 Chrome 扩展、`javascript:` 链接。

它**不需要**知道你的服务存在——它可以扫 `127.0.0.1` 的常见端口。

### B. 局域网里的另一台设备

同一个 WiFi 下的手机、访客、被入侵的 IoT 设备。前提是你把服务监听在 `0.0.0.0`（这是最常见的错误）。

### C. 你安装的另一个本地应用

一个 Electron 应用、一个 Python 脚本。它和你的服务同机，不受网络边界保护。

### 不在模型内

- 拿到你操作系统账户的攻击者（已经赢了，任何应用层防御都无意义）
- 浏览器 0day
- 供应链投毒（依赖本身被改）

---

## 3. 攻击面与对应闸门

### 3.1 跨站请求（A → 你的 API）

```html
<form action="http://127.0.0.1:8765/api/agent/tool" method="POST"
      enctype="text/plain">
  <input name='{"name":"run_cmd","args":{"command":"calc"}}'>
</form>
<script>document.forms[0].submit()</script>
```

表单提交**不触发 CORS 预检**，也不一定带 `Origin`。

**闸门**：`Sec-Fetch-Site: cross-site` 一律拒；带 `Origin` 且不同源也拒；会话 cookie 是 `SameSite=Strict`。

### 3.2 XSS 偷令牌（A → 已注入的页面）

如果令牌写在页面里（`window.__TOKEN__` 或 meta 标签），任何 XSS 都能读走，并带到攻击者服务器上重放。

**闸门**：会话 ID 进 `HttpOnly` cookie，JS 读不到、`document.cookie` 拿不到、外带不走。CSRF 值可读但只在同源、且必须放请求头——跨站读不到。

### 3.3 跨源读响应

```js
fetch("http://127.0.0.1:8765/api/state", {credentials: "include"})
  .then(r => r.json()).then(d => exfil(d))
```

**闸门**：默认不回 CORS 头。只有白名单 `Origin` 才拿到 `Access-Control-Allow-Origin`。

### 3.4 DNS rebinding（A → 绕过同源）

1. 攻击者控制 `evil.com`，先解析到自己的 IP，让浏览器加载页面；
2. 页面里发 `fetch("http://evil.com:8765/api/...")`；
3. TTL 到期后把 `evil.com` 的 A 记录改成 `127.0.0.1`；
4. 浏览器认为仍是同源，请求打到你的服务，`Origin` 是 `http://evil.com:8765`。

**闸门**：`Host` 头必须是白名单里的回环地址。DNS rebinding 下 `Host` 是 `evil.com:8765`，第一道就死。**静态页也要过这一关**——页面会下发会话 cookie，拿到 HTML 等于拿到会话。

### 3.5 SSRF（你的服务 → 内网 / 云元数据）

```json
{"url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"}
{"url": "http://100.100.100.200/latest/meta-data/"}
{"url": "http://127.0.0.1:11434/api/delete"}
```

**闸门**：出站前解析主机名，任一解析结果落入黑名单即拒。黑名单包含回环、私有段、CGNAT、链路本地、组播、保留段、以及各云厂商的元数据地址。

域名形式的元数据（`metadata.google.internal`）单独拦，因为它的解析结果可能随环境变化。

### 3.6 点击劫持

把 `127.0.0.1:8765` 嵌进 iframe，诱导你点"开始"。

**闸门**：`X-Frame-Options: DENY` + CSP `frame-ancestors 'none'`。

### 3.7 资源耗尽

本机的一个脚本循环调接口，把你的 GPU 和上游 API 打满。

**闸门**：按路径每分钟配额。这是防误伤，不是防 DDoS——回环场景下 DDoS 没有意义，攻击者已经在机器上了。

---

## 4. 已知残余风险

诚实列出来，比假装没有强：

| 风险 | 说明 | 缓解 |
|---|---|---|
| **TOCTOU in SSRF** | `check()` 解析一次，`urllib` 发请求时再解析一次。中间可以被换记录 | 用 `check()` 内的解析结果直接连 IP，别让底层再解析 |
| **`Host` 可配** | 为了图方便把 `hosts` 配成 `0.0.0.0` 或加域名，DNS rebinding 防护就没了 | 保持默认，只放回环 |
| **会话在内存** | 进程重启即失效，多进程要自己共享 | 单机单进程场景足够 |
| **不做 TLS** | 本机 http，cookie 不能带 `Secure` | 真要暴露就上反代 + TLS，不要直接开 `0.0.0.0` |
| **CSP 放行 inline** | 单文件内联脚本的应用必须放行 `'unsafe-inline'` | 有构建链就换 nonce |
| **审计只是回调** | 库本身不落盘 | 自己接 `on_deny` 写 jsonl |

---

## 5. 一条原则

**默认拒绝，放行要显式。**

四道闸里任何一道判断不了，结果都是拒绝。宁可让开发者多改一行配置，也不要让一个陌生的网页碰你的文件系统。
