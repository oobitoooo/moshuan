"""moshuan.ssrf —— 出站 URL 守卫。

一个本地服务只要提供"帮我抓个网页"的功能，就等于把服务器变成了跳板：

    fetch("http://127.0.0.1:11434/api/delete", {method:"POST", ...})
    fetch("http://169.254.169.254/latest/meta-data/iam/security-credentials/")

用户以为它只是"读取网页"，实际它连内网、连云元数据都能碰。
``SSRFGuard`` 在发起请求之前把这类目标拦下来。
"""

from __future__ import annotations

import ipaddress
import socket
import urllib.parse
from typing import Iterable, List, Optional, Sequence, Tuple

__all__ = ["SSRFGuard", "BLOCKED_NETS", "METADATA_HOSTS"]

#: 云厂商元数据地址。169.254.169.254 已被链路本地覆盖，阿里云这个不在任何私有段里。
METADATA_IPS = ("169.254.169.254", "100.100.100.200", "fd00:ec2::254")
METADATA_HOSTS = ("metadata.google.internal", "metadata.goog", "instance-data")

#: 默认黑名单。全部是"不该被一个读网页的功能碰到"的地址段。
BLOCKED_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",        # 本网络
        "10.0.0.0/8",       # 私有
        "100.64.0.0/10",    # CGNAT
        "127.0.0.0/8",      # 回环
        "169.254.0.0/16",   # 链路本地 + 元数据
        "172.16.0.0/12",    # 私有
        "192.0.0.0/24",     # IETF 协议分配
        "192.0.2.0/24",     # 文档用
        "192.88.99.0/24",   # 6to4 中继
        "192.168.0.0/16",   # 私有
        "198.18.0.0/15",    # 基准测试
        "198.51.100.0/24",  # 文档用
        "203.0.113.0/24",   # 文档用
        "224.0.0.0/4",      # 组播
        "240.0.0.0/4",      # 保留
        "255.255.255.255/32",
        "::/128",
        "::1/128",          # IPv6 回环
        "100::/64",         # 丢弃前缀
        "2001:db8::/32",    # 文档用
        "fc00::/7",         # IPv6 唯一本地
        "fe80::/10",        # IPv6 链路本地
        "ff00::/8",         # IPv6 组播
        "2002::/16",        # 6to4
    )
]

_ALLOWED_SCHEMES = {"http", "https"}


class SSRFGuard:
    """出站 URL 白名单哨兵。

    :param allow_hosts: 显式放行的主机名，例如 ``["127.0.0.1"]`` 用来访问本机 Ollama。
    :param allow_ports: 显式放行的端口，``None`` 表示不限制（配合 allow_hosts 使用）。
    :param allow_private: 关掉私有网段拦截。危险，只在完全自控的内网环境开。
    """

    def __init__(
        self,
        allow_hosts: Iterable[str] = (),
        allow_ports: Optional[Iterable[int]] = None,
        allow_private: bool = False,
        resolver=None,
    ) -> None:
        self.allow_hosts = {h.lower() for h in allow_hosts}
        self.allow_ports = set(allow_ports) if allow_ports is not None else None
        self.allow_private = allow_private
        self._resolver = resolver or socket.getaddrinfo

    # ------------------------------------------------------------------ 主入口

    def check(self, url: str, resolve: bool = True) -> Tuple[bool, str]:
        """返回 ``(是否放行, 原因)``。原因在放行时为空串。"""
        try:
            parts = urllib.parse.urlsplit(url)
        except ValueError as exc:
            return False, "URL 无法解析：%s" % exc

        scheme = (parts.scheme or "").lower()
        if scheme not in _ALLOWED_SCHEMES:
            return False, "只允许 http/https，收到：%s" % (scheme or "<空>")

        host = (parts.hostname or "").lower().rstrip(".")
        if not host:
            return False, "URL 里没有主机名"

        try:
            port = parts.port
        except ValueError:
            return False, "端口非法"
        if port is not None and self.allow_ports is not None and port not in self.allow_ports:
            return False, "端口 %d 不在白名单" % port

        allowed = host in self.allow_hosts
        if host in METADATA_HOSTS and not allowed:
            return False, "云元数据域名：%s" % host

        literal = _as_ip(host)
        if literal is not None:
            if allowed or self.allow_private:
                return True, ""
            if _blocked(literal):
                return False, "目标是内网/保留地址：%s" % literal
            return True, ""

        if self.allow_private or allowed:
            return True, ""

        if not resolve:
            return True, ""  # 只做语法检查，交给调用方自己 pin IP

        addrs, err = self._resolve(host, port or (443 if scheme == "https" else 80))
        if err:
            # 解析不出来通常意味着域名不存在；放行会变成"失败的开销"，拒绝更安全。
            return False, "无法解析 %s：%s" % (host, err)
        if not addrs:
            return False, "无法解析 %s" % host

        for ip in addrs:
            if _blocked(ip):
                return False, "%s 解析到内网/保留地址 %s（DNS rebinding 防护）" % (host, ip)
        return True, ""

    # ------------------------------------------------------------------ 工具

    def _resolve(self, host: str, port: int) -> Tuple[List[ipaddress._BaseAddress], str]:
        try:
            infos = self._resolver(host, port, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            return [], str(exc)
        except OSError as exc:
            return [], str(exc)
        out: List[ipaddress._BaseAddress] = []
        for info in infos:
            sockaddr = info[4] if len(info) > 4 else None
            if not sockaddr:
                continue
            ip = _as_ip(str(sockaddr[0]))
            if ip is not None and ip not in out:
                out.append(ip)
        return out, ""


def _as_ip(value: str) -> Optional[ipaddress._BaseAddress]:
    """能当 IP 解析就返回，否则 None。去掉了 IPv6 方括号和 zone id。"""
    text = value.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if "%" in text:  # fe80::1%eth0
        text = text.split("%", 1)[0]
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _blocked(ip: ipaddress._BaseAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _blocked(ip.ipv4_mapped)
    if str(ip) in METADATA_IPS:
        return True
    for net in BLOCKED_NETS:
        if ip.version == net.version and ip in net:
            return True
    return bool(getattr(ip, "is_private", False))
