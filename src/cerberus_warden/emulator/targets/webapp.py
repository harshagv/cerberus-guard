"""A disposable, deliberately-vulnerable web + API range for the emulator.

This is a TRAINING TARGET, like DVWA or Juice Shop but minimal and original. It exists so the
Finder/Fixer loop has something real to work against and so new hunt skills can be validated
before promotion. It serves only fake, generated data and **binds to loopback only** — it
refuses to start on any non-loopback address. It is never a component of a real application.

Deliberate weaknesses, each tagged to the hunt skill that finds it:
  * BOLA / IDOR   (web.access-control)  GET /api/invoices/<id> ignores the caller's tenant.
  * Boolean SQLi  (web.injection)       GET /api/search?q= interpolates q into SQL.
  * Reflected XSS (web.xss)             GET /greet?name= echoes name unescaped into HTML.

Run:  python -m cerberus_warden.emulator.targets.webapp --port 3000 --announce <file>
"""

from __future__ import annotations

import argparse
import html
import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}

# --- fake, obviously-synthetic seed data (no real people, no secrets) -------------------
TENANTS = {"t1": "Acme Robotics (demo)", "t2": "Globex Foods (demo)"}
INVOICES = {
    "1001": {"tenant": "t1", "customer": "Demo Buyer A", "amount": 120.50, "memo": "widgets"},
    "1002": {"tenant": "t1", "customer": "Demo Buyer B", "amount": 90.00, "memo": "sprockets"},
    "2001": {"tenant": "t2", "customer": "Demo Buyer C", "amount": 450.25, "memo": "produce"},
}
PRODUCTS = [("Standard Widget", "t1"), ("Deluxe Sprocket", "t1"), ("Organic Kale", "t2")]


def _seed_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE products (name TEXT, tenant TEXT)")
    conn.executemany("INSERT INTO products VALUES (?, ?)", PRODUCTS)
    conn.commit()
    return conn


class RangeHandler(BaseHTTPRequestHandler):
    server_version = "CerberusRange/1.0"

    # The server instance carries the db + lock (set in make_server).
    def _db(self) -> sqlite3.Connection:
        return self.server._db  # type: ignore[attr-defined]

    def _lock(self) -> threading.Lock:
        return self.server._lock  # type: ignore[attr-defined]

    def log_message(self, *a):  # silence default stderr logging
        pass

    def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8") -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj), "application/json")

    def _hardened(self, technique: str) -> bool:
        return technique in self.server._hardened  # type: ignore[attr-defined]

    def do_GET(self) -> None:  # noqa: N802
        parts = urlsplit(self.path)
        route = parts.path.rstrip("/") or "/"
        q = parse_qs(parts.query)

        if route == "/healthz":
            return self._json(200, {"status": "ok"})
        if route == "/":
            return self._send(200, _INDEX)
        if route == "/_admin/state":
            return self._json(200, {"hardened": sorted(self.server._hardened)})  # type: ignore[attr-defined]

        if route.startswith("/api/invoices/"):
            return self._invoice(route.rsplit("/", 1)[-1])
        if route == "/api/search":
            return self._search(q.get("q", [""])[0])
        if route == "/greet":
            return self._greet(q.get("name", [""])[0])

        return self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        # Range-management surface (loopback only): the Fixer team deploys a remediation to
        # the emulated copy by enabling the secure code path for a technique. It can only
        # ADD hardening (reduce vulnerability), never remove it.
        route = urlsplit(self.path).path.rstrip("/") or "/"
        if route == "/_admin/harden":
            length = int(self.headers.get("Content-Length", 0) or 0)
            try:
                payload = json.loads(self.rfile.read(length) or b"{}")
                technique = str(payload["technique"])
            except (ValueError, KeyError):
                return self._json(400, {"error": "expected {\"technique\": ...}"})
            self.server._hardened.add(technique)  # type: ignore[attr-defined]
            return self._json(200, {"hardened": sorted(self.server._hardened)})  # type: ignore[attr-defined]
        return self._json(404, {"error": "not found"})

    # --- endpoints ------------------------------------------------------------------
    def _invoice(self, invoice_id: str):
        # VULN (web.access-control / BOLA): the caller's tenant (X-Tenant header, default t1)
        # is never compared to the invoice's tenant, so any tenant can read any invoice.
        caller_tenant = self.headers.get("X-Tenant", "t1")
        inv = INVOICES.get(invoice_id)
        if inv is None:
            return self._json(404, {"error": "no such invoice"})
        if self._hardened("web.access-control") and inv["tenant"] != caller_tenant:
            # FIX: enforce object-level authorization — the caller's tenant must own the object.
            return self._json(403, {"error": "forbidden"})
        return self._json(200, {"id": invoice_id, "caller_tenant": caller_tenant, **inv})

    def _search(self, term: str):
        if self._hardened("web.injection"):
            # FIX: parameterized query — the term can no longer change the SQL structure.
            query = "SELECT name, tenant FROM products WHERE name LIKE ?"
            params = (f"%{term}%",)
        else:
            # VULN (web.injection): term is interpolated straight into the SQL string.
            query = "SELECT name, tenant FROM products WHERE name LIKE '%" + term + "%'"
            params = ()
        try:
            with self._lock():
                rows = self._db().execute(query, params).fetchall()
        except sqlite3.Error as exc:
            return self._json(500, {"error": str(exc), "query": query})
        return self._json(200, {"query": query, "results": [{"name": n, "tenant": t} for n, t in rows]})

    def _greet(self, name: str):
        if self._hardened("web.xss"):
            # FIX: context-aware output encoding.
            name = html.escape(name)
        # VULN (web.xss) when not hardened: name is placed into HTML without encoding.
        return self._send(200, f"<html><body><h1>Hello, {name}!</h1></body></html>")


_INDEX = (
    "<html><body><h1>Cerberus Warden training range</h1>"
    "<p>Disposable, deliberately vulnerable. Fake data only. Loopback only.</p>"
    "<ul><li>/api/invoices/&lt;id&gt;</li><li>/api/search?q=</li><li>/greet?name=</li>"
    "<li>/healthz</li></ul></body></html>"
)


def make_server(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    if host not in LOOPBACK_HOSTS:
        raise ValueError(f"the training range binds to loopback only, not {host!r}")
    httpd = ThreadingHTTPServer((host, port), RangeHandler)
    httpd._db = _seed_db()       # type: ignore[attr-defined]
    httpd._lock = threading.Lock()  # type: ignore[attr-defined]
    httpd._hardened = set()      # type: ignore[attr-defined]  # techniques whose fix is deployed
    return httpd


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Cerberus Warden training range (loopback only)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=3000)
    ap.add_argument("--announce", help="file to write the bound host:port to")
    args = ap.parse_args(argv)

    httpd = make_server(args.host, args.port)
    bound_host, bound_port = httpd.server_address[0], httpd.server_address[1]
    if args.announce:
        Path(args.announce).write_text(f"{bound_host}:{bound_port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
