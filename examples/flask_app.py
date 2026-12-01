"""用 Flask 接 moshuan 的示范（WSGI 通道，不依赖 Flask 自身的安全机制）。

    pip install flask
    python examples/flask_app.py
"""

from __future__ import annotations

import os
import sys

from flask import Flask, jsonify, request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from moshuan import Shield  # noqa: E402

PORT = 8766
shield = Shield(port=PORT, token_file=os.path.join(os.path.dirname(__file__), ".moshuan.token"))

app = Flask(__name__)


@app.before_request
def _guard():
    verdict = shield.check(Shield.request_from_environ(request.environ))
    if verdict.ok:
        return None
    resp = jsonify(verdict.to_dict())
    resp.status_code = verdict.status
    for key, value in shield.security_headers().items():
        resp.headers[key] = value
    return resp


@app.after_request
def _headers(resp):
    for key, value in shield.security_headers().items():
        resp.headers.setdefault(key, value)
    return resp


@app.get("/")
def index():
    resp = app.response_class("<h1>ok</h1>", mimetype="text/html")
    for cookie in shield.issue_cookies(request.cookies.get(shield.sid_cookie)):
        resp.headers.add("Set-Cookie", cookie)
    return resp


@app.post("/api/echo")
def echo():
    return jsonify({"ok": True, "got": request.get_json(silent=True)})


if __name__ == "__main__":
    print("http://127.0.0.1:%d" % PORT)
    app.run(host="127.0.0.1", port=PORT, debug=False)
