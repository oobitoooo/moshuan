# 变更记录

## 0.1.0 — 2026-12-01

首个公开版本。

- `Shield`：Host 白名单（DNS rebinding）、Origin、Fetch Metadata、HttpOnly 会话 + 双提交 CSRF、命令行令牌、按路径限流、安全响应头。
- `SSRFGuard`：出站 URL 解析后校验，拦回环 / 私有段 / CGNAT / 链路本地 / 组播 / 保留段 / 云元数据（含阿里云 `100.100.100.200`）/ IPv4-mapped IPv6。
- `boot_script` + `inject`：同源 CSRF 引导脚本，运行时注入，磁盘 HTML 不含凭据。
- 适配层：`request_from_handler`（http.server）、`request_from_environ`（WSGI）。
- 测试 41 条。
