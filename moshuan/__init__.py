"""moshuan —— 把 127.0.0.1 闩上。

本地服务默认是裸奔的。任何一个网页都能 POST 它，不需要模型同意，
不需要过危险命令黑名单——请求根本不经过模型。

    from moshuan import Shield, SSRFGuard, boot_script

    shield = Shield(port=8765, token_file=".moshuan.token")
    verdict = shield.check(Shield.request_from_handler(handler))
"""

from .boot import boot_script, inject
from .guard import DEFAULT_CSP, OK, Request, Shield, Verdict
from .ssrf import BLOCKED_NETS, METADATA_HOSTS, SSRFGuard

__version__ = "0.1.0"

__all__ = [
    "Shield",
    "Request",
    "Verdict",
    "OK",
    "DEFAULT_CSP",
    "SSRFGuard",
    "BLOCKED_NETS",
    "METADATA_HOSTS",
    "boot_script",
    "inject",
    "__version__",
]
