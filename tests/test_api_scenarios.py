"""Scenario tests: a realistic JSON API the way people actually point apicheck at one.

Each test is a situation a user is in (API under a prefix, API-key auth, an OpenAPI spec with
path parameters, CI, Burp in the middle) and asserts what they would expect to see.
"""
import contextlib
import io
import json
import select
import socket
import socketserver
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from apicheck import checks, cli

KEY = "k123"
SPEC = {
    "openapi": "3.0.0",
    "security": [{"key": []}],
    "components": {"securitySchemes": {"key": {"type": "apiKey", "in": "header", "name": "X-API-Key"}}},
    "paths": {
        "/users": {"get": {}},
        "/users/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "example": 7}]}},
        "/health": {"get": {"security": []}},
        "/orders": {"get": {}},
    },
}


class LeakyApi(BaseHTTPRequestHandler):
    """JSON API at /api/v1 with API-key auth. /users and /users/{id} forget to check the key."""
    server_version = "LeakyApi/0.9"
    sys_version = ""
    secure = False

    def j(self, code, obj, extra=()):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Content-Type-Options", "nosniff")
        if self.secure:
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
        origin = self.headers.get("Origin", "")
        if not self.secure and origin.startswith("https://") and "127.0.0.1" in origin:
            self.send_header("Access-Control-Allow-Origin", origin)  # endswith/contains check, bypassable
            self.send_header("Access-Control-Allow-Credentials", "true")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        authed = self.headers.get("X-API-Key") == KEY
        if self.path == "/":
            self.send_response(301)
            self.send_header("Location", "/api/v1/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if not self.path.startswith("/api/v1"):
            return self.j(404, {"error": "not found"})
        p = self.path[len("/api/v1"):] or "/"
        if p == "/":
            return self.j(200, {"name": "demo api", "time": time.time()})
        if p == "/openapi.json":
            return self.j(200, SPEC)
        if p == "/health":
            return self.j(200, {"ok": True, "time": time.time()})
        if p == "/users":
            if self.secure and not authed:
                return self.j(401, {"error": "auth required"})
            return self.j(200, {"users": [{"id": 7, "email": "a@b.c"}], "requestId": str(time.time())})
        if p.startswith("/users/"):
            if self.secure and not authed:
                return self.j(401, {"error": "auth required"})
            return self.j(200, {"id": p.rsplit("/", 1)[-1], "email": "a@b.c", "ts": time.time()})
        if p == "/orders":
            return self.j(200, {"orders": []}) if authed else self.j(401, {"error": "auth required"})
        return self.j(404, {"error": "not found"})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if not self.secure and self.path == "/api/v1/graphql" and b"__schema" in body:
            return self.j(200, {"data": {"__schema": {"queryType": {"name": "Query"}}}})
        return self.j(404, {"error": "not found"})

    def log_message(self, *a):
        pass


class SecureApi(LeakyApi):
    server_version = "api"
    secure = True


class ConnectProxy(socketserver.ThreadingTCPServer):
    """Minimal CONNECT proxy, standing in for Burp. Counts the tunnels it opens."""
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self):
        self.tunnels = 0
        super().__init__(("127.0.0.1", 0), self.Handler)

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                head += chunk
            line = head.split(b"\r\n", 1)[0].decode()
            method, target, _ = line.split(" ", 2)
            if method != "CONNECT":
                return
            host, port = target.rsplit(":", 1)
            upstream = socket.create_connection((host, int(port)))
            self.server.tunnels += 1
            self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            socks = [self.request, upstream]
            try:
                while True:
                    r, _, _ = select.select(socks, [], [], 5)
                    if not r:
                        break
                    for s in r:
                        data = s.recv(65536)
                        if not data:
                            return
                        (upstream if s is self.request else self.request).sendall(data)
            finally:
                upstream.close()


def serve(handler):
    s = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s, f"http://127.0.0.1:{s.server_address[1]}"


def scan(args):
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "r.json"
        with contextlib.redirect_stderr(io.StringIO()):
            rc = cli.run(args + ["-o", str(out)])
        data = json.loads(out.read_text()) if out.exists() else {"findings": []}
    return rc, data["findings"]


class ApiScenarios(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.leaky, cls.lurl = serve(LeakyApi)
        cls.secure, cls.surl = serve(SecureApi)

    @classmethod
    def tearDownClass(cls):
        cls.leaky.shutdown()
        cls.secure.shutdown()

    def titles(self, findings):
        return [f["title"] for f in findings]

    def test_root_redirect_is_followed_before_checking_headers(self):
        t = checks.Target(self.lurl)
        res = t.root()
        self.assertEqual(res.status, 200)
        self.assertEqual(res.url, "/api/v1/")

    def test_json_api_gets_api_header_advice_not_html_advice(self):
        titles = [f.title for f in checks.check_headers(checks.Target(self.lurl + "/api/v1"))]
        self.assertNotIn("Content-Security-Policy missing", titles)
        self.assertNotIn("Referrer-Policy missing", titles)
        self.assertIn("API response may be cached", titles)
        self.assertIn("API response can be framed", titles)

    def test_spec_security_turns_anonymous_access_into_a_high(self):
        rc, f = scan([self.lurl + "/api/v1"])
        highs = [x["title"] for x in f if x["severity"] == "high" and x["check"] == "auth"]
        self.assertTrue(any(t.startswith("/users answers") for t in highs), highs)
        self.assertTrue(any("/users/{id} (as /users/7)" in t for t in highs), highs)
        self.assertFalse(any("/health" in t for t in self.titles(f)), "an operation the spec marks public must not be flagged")
        self.assertFalse(any("/orders" in t for t in self.titles(f)), "a protected endpoint must not be flagged")

    def test_dynamic_fields_do_not_hide_a_missing_auth_check(self):
        t = checks.Target(self.lurl + "/api/v1", auth_headers={"X-API-Key": KEY})
        f = checks.check_auth(t, ["/users"])
        self.assertEqual(f[0].severity, "high", "requestId differs per response, the structure does not")

    def test_api_key_header_is_sent_only_on_authenticated_requests(self):
        t = checks.Target(self.lurl + "/api/v1", auth_headers={"X-API-Key": KEY})
        self.assertEqual(t.request("GET", "/orders").status, 401)
        self.assertEqual(t.request("GET", "/orders", auth=True).status, 200)

    def test_cors_suffix_bypass(self):
        f = checks.check_cors(checks.Target(self.lurl + "/api/v1"))
        self.assertEqual(f[0].severity, "high")
        self.assertIn("bypassed", f[0].title)

    def test_graphql_introspection(self):
        self.assertEqual(checks.check_graphql(checks.Target(self.lurl + "/api/v1"))[0].title, "GraphQL introspection enabled")

    def test_rate_limit_check(self):
        f = checks.check_rate_limit(checks.Target(self.lurl + "/api/v1"), "/health", 10)
        self.assertEqual(f[0].check, "ratelimit")

    def test_hardened_api_is_quiet(self):
        rc, f = scan([self.surl + "/api/v1", "--auth-header", f"X-API-Key: {KEY}", "--fail-on", "low"])
        self.assertEqual([x for x in f if x["severity"] != "info"], [])
        self.assertEqual(rc, 0)

    def test_fail_on_gives_ci_a_nonzero_exit(self):
        rc, _ = scan([self.lurl + "/api/v1", "--fail-on", "high"])
        self.assertEqual(rc, 1)
        rc, _ = scan([self.lurl + "/api/v1"])
        self.assertEqual(rc, 0, "without --fail-on the exit code stays 0")

    def test_unreachable_target_is_an_error_not_a_clean_report(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.run(["http://127.0.0.1:1"]), 2)

    def test_sarif_output(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "r.sarif"
            with contextlib.redirect_stderr(io.StringIO()):
                cli.run([self.lurl + "/api/v1", "-o", str(out)])
            sarif = json.loads(out.read_text())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(any(r["level"] == "error" for r in sarif["runs"][0]["results"]))

    def test_spec_from_file(self):
        with tempfile.TemporaryDirectory() as d:
            spec = Path(d) / "spec.json"
            spec.write_text(json.dumps({"paths": {"/orders": {"get": {"security": [{"key": []}]}}}}))
            rc, f = scan([self.surl + "/api/v1", "--spec", str(spec)])
        self.assertFalse(any(x["check"] == "auth" for x in f))

    def test_through_a_proxy_like_burp(self):
        proxy = ConnectProxy()
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        try:
            t = checks.Target(self.lurl + "/api/v1", proxy=f"http://127.0.0.1:{proxy.server_address[1]}")
            self.assertEqual(t.request("GET", "/health").status, 200)
            self.assertGreater(proxy.tunnels, 0)
        finally:
            proxy.shutdown()
            proxy.server_close()

    def test_bad_header_syntax_is_a_clear_error(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.run([self.lurl, "-H", "no-colon-here"]), 2)


if __name__ == "__main__":
    unittest.main()
