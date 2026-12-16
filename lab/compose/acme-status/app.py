"""Acme status page: one form that pings a host. The host goes into a shell command unquoted (the bug)."""
import html
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

PAGE = """<!doctype html><title>Acme status</title><h1>Acme service status</h1>
<p>Check whether an internal host answers.</p>
<form method=post action=/check><input name=host value=127.0.0.1> <button>Check</button></form><pre>{out}</pre>"""


class Handler(BaseHTTPRequestHandler):
    def _page(self, out: str = "") -> None:
        body = PAGE.format(out=html.escape(out)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        self._page()

    def do_POST(self) -> None:
        n = min(int(self.headers.get("Content-Length") or 0), 4096)
        host = parse_qs(self.rfile.read(n).decode(errors="replace")).get("host", [""])[0]
        r = subprocess.run(f"ping -c 1 -W 1 {host}", shell=True, capture_output=True, text=True, timeout=30)
        self._page(r.stdout + r.stderr)


HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
