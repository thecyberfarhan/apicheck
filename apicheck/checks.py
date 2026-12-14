"""Individual checks. Each returns a list of Finding. Standard library only.

Every check sends a small number of ordinary requests. Nothing here exploits anything:
findings are indicators to verify by hand.
"""
from __future__ import annotations

import http.client
import json
import socket
import ssl
import time
import urllib.parse
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    detail: str
    fix: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Response:
    status: int
    headers: dict
    cookies: list
    body: bytes
    url: str = ""
    redirects: list = field(default_factory=list)

    # keep tuple-style access working: (status, headers, cookies, body)
    def __getitem__(self, i):
        return (self.status, self.headers, self.cookies, self.body)[i]

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()

    def json(self):
        try:
            return json.loads(self.body)
        except ValueError:
            return None


def parse_header(line: str) -> tuple[str, str]:
    name, sep, value = line.partition(":")
    if not sep or not name.strip():
        raise ValueError(f'header must look like "Name: value", got {line!r}')
    return name.strip(), value.strip()


class Target:
    """Small HTTP client bound to one base URL."""

    def __init__(self, base: str, timeout: float = 5.0, token: str | None = None, headers: dict | None = None,
                 auth_headers: dict | None = None, cookie: str | None = None, proxy: str | None = None, delay: float = 0.0):
        u = urllib.parse.urlparse(base)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("base URL must look like http://host[:port]")
        self.scheme, self.host = u.scheme, u.hostname
        self.port = u.port or (443 if u.scheme == "https" else 80)
        self.prefix = u.path.rstrip("/")
        self.timeout, self.token, self.delay = timeout, token, delay
        self.headers = dict(headers or {})
        self.auth_headers = dict(auth_headers or {})
        if token:
            self.auth_headers.setdefault("Authorization", f"Bearer {token}")
        if cookie:
            self.auth_headers["Cookie"] = cookie
        self.proxy = None
        if proxy:
            p = urllib.parse.urlparse(proxy if "://" in proxy else "http://" + proxy)
            if not p.hostname:
                raise ValueError("proxy must look like http://127.0.0.1:8080")
            self.proxy = (p.hostname, p.port or 8080)
        self.requests = 0
        self._root = None

    @property
    def base(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}{self.prefix}"

    @property
    def has_credentials(self) -> bool:
        return bool(self.auth_headers)

    def _conn(self):
        host, port = self.proxy or (self.host, self.port)
        if self.scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(host, port, timeout=self.timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=self.timeout)
        if self.proxy:
            conn.set_tunnel(self.host, self.port)
        return conn

    def request(self, method: str, path: str, headers: dict | None = None, auth: bool = False, body: bytes | None = None,
                follow: int = 0, raw_path: bool = False) -> Response | None:
        """Send one request (following up to `follow` same-host redirects). Returns a Response or None."""
        url_path = path if raw_path else self.prefix + path
        redirects = []
        for _ in range(follow + 1):
            if self.delay and self.requests:
                time.sleep(self.delay)
            conn = self._conn()
            h = {"User-Agent": "apicheck/1.1", "Accept": "*/*"}
            h.update(self.headers)
            if auth:
                h.update(self.auth_headers)
            h.update(headers or {})
            try:
                conn.request(method, url_path, body=body, headers=h)
                r = conn.getresponse()
                data = r.read(262144)
                cookies = r.msg.get_all("Set-Cookie") or []
                self.requests += 1
                res = Response(r.status, {k.lower(): v for k, v in r.getheaders()}, cookies, data, url_path, redirects)
            except (OSError, http.client.HTTPException):
                return None
            finally:
                conn.close()
            loc = res.headers.get("location")
            if res.status in (301, 302, 303, 307, 308) and loc and len(redirects) < follow:
                nxt = urllib.parse.urlparse(urllib.parse.urljoin(url_path, loc))
                if nxt.hostname and (nxt.hostname != self.host or (nxt.scheme or self.scheme) != self.scheme):
                    res.redirects = redirects + [loc]
                    return res
                redirects.append(loc)
                url_path = (nxt.path or "/") + (f"?{nxt.query}" if nxt.query else "")
                if res.status == 303:
                    method, body = "GET", None
                continue
            return res
        return res

    def root(self) -> Response | None:
        """The landing response, after following redirects. Fetched once and shared by the checks."""
        if self._root is None:
            self._root = self.request("GET", "/", follow=5) or False
        return self._root or None


def is_html(res: Response) -> bool:
    return res.content_type in ("text/html", "application/xhtml+xml") or (not res.content_type and res.body[:200].lstrip().lower().startswith((b"<!doctype", b"<html")))


def looks_json(body: bytes) -> bool:
    s = body.lstrip()[:1]
    if s not in (b"{", b"["):
        return False
    try:
        json.loads(body)
        return True
    except ValueError:
        return False


def check_headers(t: Target) -> list:
    res = t.root()
    if not res:
        return [Finding("connect", "info", "Target did not answer", f"No response from {t.base}", "Check the URL and that the service is up.")]
    h = res.headers
    out = []
    where = f"GET {res.url or '/'}" + (f" (after redirect from {t.prefix or '/'})" if res.redirects else "")
    csp = h.get("content-security-policy", "")
    if is_html(res):
        wanted = {
            "content-security-policy": ("medium", "Content-Security-Policy missing", "Add a CSP that limits script and frame sources."),
            "x-content-type-options": ("low", "X-Content-Type-Options missing", "Send X-Content-Type-Options: nosniff."),
            "x-frame-options": ("low", "Clickjacking protection missing", "Send X-Frame-Options: DENY or a CSP frame-ancestors rule."),
            "referrer-policy": ("low", "Referrer-Policy missing", "Send Referrer-Policy: strict-origin-when-cross-origin."),
        }
        for key, (sev, title, fix) in wanted.items():
            if key == "x-frame-options" and "frame-ancestors" in csp:
                continue
            if key not in h:
                out.append(Finding("headers", sev, title, f"Response to {where} has no {key} header.", fix))
    else:
        # API responses: the OWASP REST Security Cheat Sheet set, not the HTML page set
        if "x-content-type-options" not in h:
            out.append(Finding("headers", "low", "X-Content-Type-Options missing", f"API response to {where} has no X-Content-Type-Options header.", "Send X-Content-Type-Options: nosniff so browsers never sniff the response type."))
        if "no-store" not in h.get("cache-control", "").lower():
            out.append(Finding("headers", "low", "API response may be cached", f"{where} sends Cache-Control: {h.get('cache-control', '(none)')}.", "Send Cache-Control: no-store on API responses, especially authenticated ones (OWASP REST Security Cheat Sheet)."))
        if "frame-ancestors" not in csp and "x-frame-options" not in h:
            out.append(Finding("headers", "low", "API response can be framed", f"{where} has no CSP frame-ancestors or X-Frame-Options.", "Send Content-Security-Policy: frame-ancestors 'none' on API responses."))
        if not res.content_type:
            out.append(Finding("headers", "low", "Content-Type missing", f"{where} has no Content-Type header.", "Always send the right Content-Type, e.g. application/json."))
        elif res.content_type == "text/html" or (looks_json(res.body) and "json" not in res.content_type):
            out.append(Finding("headers", "low", "JSON served with the wrong Content-Type", f"{where} returns JSON as {res.content_type}.", "Serve JSON as application/json so browsers never render it as HTML."))
    if t.scheme == "https" and "strict-transport-security" not in h:
        out.append(Finding("headers", "medium", "HSTS missing", f"Response to {where} has no Strict-Transport-Security header.", "Send Strict-Transport-Security with a long max-age."))
    for key in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        if key in h and any(c.isdigit() for c in h[key]):
            out.append(Finding("headers", "info", "Version disclosed in header", f"{key}: {h[key]}", "Hide or genericise version strings."))
    return out


AUTH_COOKIE = ("sess", "token", "auth", "jwt", "sid", "login", "remember")


def check_cookies(t: Target) -> list:
    res = t.root()
    if not res:
        return []
    out = []
    for c in res.cookies:
        name = c.split("=", 1)[0].strip()
        attrs = [a.strip().lower() for a in c.split(";")[1:]]
        missing = []
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if t.scheme == "https" and "secure" not in attrs:
            missing.append("Secure")
        if not any(a.startswith("samesite") for a in attrs):
            missing.append("SameSite")
        if missing:
            sensitive = any(k in name.lower() for k in AUTH_COOKIE)
            out.append(Finding("cookies", "medium" if sensitive and ("HttpOnly" in missing or "Secure" in missing) else "low",
                               f"Cookie '{name}' lacks {', '.join(missing)}", c[:120],
                               "Set HttpOnly, Secure (on HTTPS) and SameSite on session cookies."))
    return out


def check_cors(t: Target) -> list:
    res = t.root()
    path = (res.url[len(t.prefix):] if res and res.url.startswith(t.prefix) else "/") or "/"
    probes = [("https://evil.example", "arbitrary"), ("null", "null"), (f"https://{t.host}.evil.example", "suffix"), (f"https://evil{t.host}", "prefix")]
    for origin, kind in probes:
        r = t.request("GET", path, headers={"Origin": origin})
        if not r:
            return []
        acao, acac = r.headers.get("access-control-allow-origin", ""), r.headers.get("access-control-allow-credentials", "").lower()
        if kind == "arbitrary":
            if acao == origin:
                sev = "high" if acac == "true" else "medium"
                return [Finding("cors", sev, "CORS reflects any origin" + (" with credentials" if acac == "true" else ""), f"Origin {origin} was echoed" + (" with Allow-Credentials: true." if acac == "true" else "."),
                                "Use an allow-list of origins; never reflect Origin when credentials are allowed.")]
            if acao == "*" and acac == "true":
                return [Finding("cors", "medium", "Wildcard CORS with credentials header", "Allow-Origin * together with Allow-Credentials true.", "Remove the wildcard or the credentials header.")]
        elif acao == origin:
            what = {"null": "the 'null' origin (sandboxed iframes and local files can send it)", "suffix": f"{origin}, a domain that only starts with the real host name", "prefix": f"{origin}, a domain that only ends with the real host name"}[kind]
            return [Finding("cors", "high" if acac == "true" else "medium", f"CORS allow-list can be bypassed ({kind})", f"The server trusts {what}" + (", with credentials." if acac == "true" else "."),
                            "Compare the full Origin against an exact allow-list; do not use startswith/endswith/regex without anchors, and never allow 'null'.")]
    return []


def check_methods(t: Target) -> list:
    out = []
    res = t.request("TRACE", "/")
    if res and res.status == 200 and b"TRACE" in res.body[:200]:
        out.append(Finding("methods", "low", "TRACE method enabled", "The server echoed a TRACE request.", "Disable TRACE."))
    res = t.request("OPTIONS", "/")
    if res:
        allow = res.headers.get("allow", "")
        risky = [m for m in ("PUT", "DELETE", "PATCH") if m in allow.upper()]
        if risky:
            out.append(Finding("methods", "low", "Write methods advertised", f"Allow: {allow}", "Confirm these methods need authentication and are intended on this path."))
    return out


SENSITIVE = [
    ("/.git/HEAD", b"ref:", "high", "Git repository exposed"),
    ("/.git/config", b"[core]", "high", "Git repository exposed"),
    ("/.env", b"=", "high", "Environment file exposed"),
    ("/.env.local", b"=", "high", "Environment file exposed"),
    ("/.env.production", b"=", "high", "Environment file exposed"),
    ("/.aws/credentials", b"aws_access_key_id", "high", "AWS credentials file exposed"),
    ("/docker-compose.yml", b"services:", "medium", "docker-compose file exposed"),
    ("/actuator/env", b"propertySources", "high", "Spring Boot actuator /env exposed"),
    ("/actuator/heapdump", b"JAVA PROFILE", "high", "Spring Boot heap dump exposed"),
    ("/actuator", b'"_links"', "low", "Spring Boot actuator index exposed"),
    ("/.DS_Store", b"Bud1", "low", "macOS metadata file exposed"),
    ("/phpinfo.php", b"phpinfo", "medium", "phpinfo page exposed"),
    ("/server-status", b"Apache Server Status", "medium", "Apache server-status exposed"),
    ("/backup.zip", b"PK", "high", "Backup archive exposed"),
    ("/config.php.bak", b"<?php", "high", "Config backup exposed"),
    ("/robots.txt", b"Disallow", "info", "robots.txt lists paths worth a look"),
    ("/swagger.json", b'"paths"', "info", "OpenAPI document published"),
    ("/openapi.json", b'"paths"', "info", "OpenAPI document published"),
    ("/v3/api-docs", b'"paths"', "info", "OpenAPI document published"),
    ("/api/docs", b"", "info", "API docs path answers"),
]


def check_sensitive(t: Target) -> list:
    out = []
    seen = set()
    baseline = t.request("GET", "/apicheck-does-not-exist-9f3a")
    soft404 = bool(baseline and baseline.status == 200)
    for path, marker, sev, title in SENSITIVE:
        res = t.request("GET", path)
        if not res or res.status != 200:
            continue
        if soft404 and baseline and res.body[:200] == baseline.body[:200]:
            continue
        if marker and marker not in res.body[:4096]:
            continue
        if not marker and not res.body:
            continue
        if (title, sev) in seen and sev != "high":
            continue
        seen.add((title, sev))
        out.append(Finding("exposure", sev, title, f"GET {t.prefix}{path} returned 200 ({len(res.body)} bytes).",
                           "Remove the file from the web root or block access to it."))
    return out


def check_listing(t: Target, paths=("/", "/uploads/", "/images/", "/static/", "/config/", "/docs/", "/backup/")) -> list:
    out = []
    for p in paths:
        res = t.request("GET", p)
        if res and res.status == 200 and (b"Index of /" in res.body[:2048] or b"<title>Directory listing" in res.body[:2048]):
            out.append(Finding("listing", "medium", "Directory listing enabled", f"GET {p} shows a file index.", "Disable autoindex or add an index file."))
    return out


def check_errors(t: Target) -> list:
    res = t.request("GET", "/%27%22%3C%00")
    if not res:
        return []
    body = res.body[:8192].lower()
    for marker, what in ((b"traceback (most recent call last)", "Python stack trace"), (b"at java.", "Java stack trace"),
                         (b"fatal error", "PHP fatal error"), (b"sql syntax", "SQL error text"), (b"stack trace:", "stack trace"),
                         (b"at system.", ".NET stack trace"), (b"node_modules/", "Node.js stack trace"), (b"sqlstate[", "SQL error text")):
        if marker in body:
            return [Finding("errors", "medium", f"Verbose error output ({what})", "A malformed path produced an error page that exposes internals.",
                            "Return a generic error page and log details server-side.")]
    return []


GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql", "/query")


def check_graphql(t: Target) -> list:
    q = json.dumps({"query": "query{__schema{queryType{name}}}"}).encode()
    for p in GRAPHQL_PATHS:
        res = t.request("POST", p, headers={"Content-Type": "application/json"}, body=q)
        if res and res.status == 200 and b'"__schema"' in res.body:
            return [Finding("graphql", "medium", "GraphQL introspection enabled", f"POST {t.prefix}{p} answered an introspection query without credentials.",
                            "Disable introspection in production; attackers use it to map every query, mutation and field.")]
    return []


def check_tls(t: Target) -> list:
    if t.scheme != "https" or t.proxy:
        return []
    out = []
    try:
        with socket.create_connection((t.host, t.port), timeout=t.timeout) as sock:
            ctx = ssl.create_default_context()
            try:
                with ctx.wrap_socket(sock, server_hostname=t.host) as s:
                    cert = s.getpeercert()
                    version = s.version()
            except ssl.SSLCertVerificationError as e:
                out.append(Finding("tls", "medium", "Certificate is not trusted", str(e.verify_message or e)[:160], "Use a certificate from a trusted CA that matches the host name."))
                return out
        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (exp - datetime.now(timezone.utc)).days
        if days < 0:
            out.append(Finding("tls", "high", "Certificate has expired", f"Expired {-days} days ago ({exp.date()}).", "Renew the certificate."))
        elif days < 14:
            out.append(Finding("tls", "low", "Certificate expires soon", f"Expires in {days} days ({exp.date()}).", "Renew the certificate and automate renewal."))
        if version in ("TLSv1", "TLSv1.1"):
            out.append(Finding("tls", "medium", f"Negotiated outdated {version}", "The server picked a deprecated protocol version.", "Disable TLS 1.0 and 1.1."))
    except (OSError, ValueError, KeyError):
        pass
    for old in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            ctx.minimum_version = ctx.maximum_version = old
            with socket.create_connection((t.host, t.port), timeout=t.timeout) as sock, ctx.wrap_socket(sock, server_hostname=t.host):
                out.append(Finding("tls", "medium", f"Server still accepts {old.name.replace('v', ' v').replace('_', '.')}", "An old-protocol-only handshake succeeded.", "Disable TLS 1.0 and 1.1."))
        except (OSError, ValueError, ssl.SSLError):
            pass
    return out


def check_rate_limit(t: Target, path: str = "/", n: int = 30) -> list:
    """Opt-in: send n quick requests and see whether anything pushes back (OWASP API4)."""
    seen_headers = False
    for _ in range(n):
        res = t.request("GET", path, auth=t.has_credentials)
        if not res:
            return []
        if res.status == 429:
            return []
        if any(k.startswith(("ratelimit", "x-ratelimit", "x-rate-limit")) or k == "retry-after" for k in res.headers):
            seen_headers = True
    if seen_headers:
        return []
    return [Finding("ratelimit", "low", "No rate limiting observed", f"{n} rapid requests to {t.prefix}{path} were all served, with no 429 and no RateLimit headers.",
                    "Rate-limit per client and per token, and send RateLimit headers so clients can back off (OWASP API4: Unrestricted Resource Consumption).")]


# ---------- authentication ----------

SPEC_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/api-docs", "/swagger/v1/swagger.json", "/api/openapi.json")


def load_spec(t: Target, source: str | None = None) -> dict | None:
    """Spec from a file path, a URL, or auto-discovery under the target (prefix first, then the host root)."""
    if source:
        if source.startswith(("http://", "https://")):
            u = urllib.parse.urlparse(source)
            res = t.request("GET", u.path + (f"?{u.query}" if u.query else ""), raw_path=True)
            body = res.body if res and res.status == 200 else b""
        else:
            with open(source, "rb") as fh:
                body = fh.read()
        try:
            return json.loads(body)
        except ValueError:
            raise ValueError("the spec must be JSON (YAML specs: convert with any online or CLI YAML-to-JSON tool first)")
    for raw in ([False, True] if t.prefix else [False]):
        for p in SPEC_PATHS:
            res = t.request("GET", p, raw_path=raw)
            if res and res.status == 200 and looks_json(res.body):
                doc = res.json()
                if isinstance(doc, dict) and isinstance(doc.get("paths"), dict):
                    return doc
    return None


def _example(param: dict) -> str:
    for src in (param, param.get("schema") or {}):
        for k in ("example", "default"):
            if k in src:
                return str(src[k])
        if src.get("enum"):
            return str(src["enum"][0])
    t = (param.get("schema") or param).get("type")
    return "1" if t in (None, "integer", "number") else "test"


def endpoints_from_spec(doc: dict) -> list[dict]:
    """GET operations as {path, requires_auth} with path parameters filled in from examples."""
    out = []
    global_sec = doc.get("security")
    for path, ops in (doc.get("paths") or {}).items():
        if not isinstance(ops, dict):
            continue
        op = next((v for k, v in ops.items() if k.lower() == "get"), None)
        if op is None:
            continue
        params = {p.get("name"): p for p in (ops.get("parameters") or []) + (op.get("parameters") or []) if isinstance(p, dict) and p.get("in") == "path"}
        filled = path
        for name in [seg[1:-1] for seg in path.split("/") if seg.startswith("{") and seg.endswith("}")]:
            filled = filled.replace("{" + name + "}", urllib.parse.quote(_example(params.get(name, {})), safe=""))
        sec = op.get("security", global_sec)
        requires = None if sec is None else bool(sec) and not any(s == {} for s in sec)
        out.append({"path": filled, "template": path, "requires_auth": requires})
    return out


def endpoints_from_openapi(t: Target) -> list:
    """Kept for compatibility: plain GET paths from an auto-discovered spec."""
    doc = load_spec(t)
    return [e["path"] for e in endpoints_from_spec(doc)] if doc else []


def _shape(obj, depth=0):
    if depth > 3:
        return "…"
    if isinstance(obj, dict):
        return {k: _shape(v, depth + 1) for k, v in sorted(obj.items())}
    if isinstance(obj, list):
        return [_shape(obj[0], depth + 1)] if obj else []
    return type(obj).__name__


def same_data(a: Response, b: Response) -> bool:
    """Same body, or the same JSON structure (so timestamps and request IDs do not hide a match)."""
    if a.body == b.body:
        return True
    ja, jb = a.json(), b.json()
    return ja is not None and jb is not None and _shape(ja) == _shape(jb)


def check_auth(t: Target, endpoints: list) -> list:
    """endpoints: plain paths or dicts from endpoints_from_spec. Flags data served without credentials."""
    out = []
    for ep in endpoints:
        e = ep if isinstance(ep, dict) else {"path": ep, "template": ep, "requires_auth": None}
        anon = t.request("GET", e["path"])
        if not anon or not 200 <= anon.status < 300:
            continue
        label = e["path"] if e["path"] == e["template"] else f"{e['template']} (as {e['path']})"
        if e["requires_auth"]:
            out.append(Finding("auth", "high", f"{label} answers without credentials, but the spec requires auth",
                               f"The OpenAPI document declares security for this operation, yet an anonymous GET returned {anon.status}.",
                               "Enforce the declared security scheme on this endpoint (verify by hand)."))
            continue
        if e["requires_auth"] is False:
            continue
        if t.has_credentials:
            authed = t.request("GET", e["path"], auth=True)
            if authed and 200 <= authed.status < 300 and same_data(anon, authed):
                out.append(Finding("auth", "high", f"{label} answers without credentials", "The anonymous response has the same data structure as the authenticated one.",
                                   "Require authentication and authorisation on this endpoint (verify by hand)."))
        else:
            out.append(Finding("auth", "info", f"{label} answers without credentials", "Returned 2xx with no credentials. Pass --token, --auth-header or --cookie to compare; verify whether this data is meant to be public.",
                               "If the endpoint is private, require authentication."))
    return out


ALL_CHECKS = [check_headers, check_cookies, check_cors, check_methods, check_sensitive, check_listing, check_errors, check_graphql, check_tls]
