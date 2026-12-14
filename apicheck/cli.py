"""python -m apicheck URL [options]"""
from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import sys
from pathlib import Path

from . import __version__, checks

NOTE = "apicheck: only test systems you own or have written permission to test."
EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def in_scope(host: str, authorized: bool) -> None:
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror as exc:
        raise SystemExit(f"error: cannot resolve {host}: {exc}")
    a = ipaddress.ip_address(ip)
    if not (a.is_private or a.is_loopback or a.is_link_local) and not authorized:
        raise SystemExit(f"error: {host} resolves to the public address {ip}. Repeat with --authorized only if you have written permission.")


def to_markdown(base: str, findings: list, requests: int, notes: list | None = None) -> str:
    lines = [f"# apicheck report: {base}", "", f"Requests sent: {requests}. Findings: {len(findings)}.", "",
             "Findings are indicators to verify by hand, not proof of exploitability.", ""]
    for n in notes or []:
        lines.append(f"> {n}")
    if notes:
        lines.append("")
    if not findings:
        lines.append("No findings.")
    for f in findings:
        lines += [f"## [{f['severity'].upper()}] {f['title']}", "", f"- Check: {f['check']}", f"- Detail: {f['detail']}", f"- Fix: {f['fix']}", ""]
    return "\n".join(lines)


SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(base: str, findings: list) -> str:
    rules, results = {}, []
    for f in findings:
        rid = f"apicheck/{f['check']}/{f['title'].split(' (')[0].lower().replace(' ', '-')[:60]}"
        rules.setdefault(rid, {"id": rid, "shortDescription": {"text": f["title"]}, "help": {"text": f["fix"]}})
        results.append({"ruleId": rid, "level": SARIF_LEVEL[f["severity"]], "message": {"text": f"{f['title']}: {f['detail']}"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": base}}}],
                        "properties": {"severity": f["severity"]}})
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                       "runs": [{"tool": {"driver": {"name": "apicheck", "version": __version__, "informationUri": "https://github.com/thecyberfarhan/apicheck", "rules": list(rules.values())}},
                                 "results": results}]}, indent=2)


def run(argv=None) -> int:
    p = argparse.ArgumentParser(prog="apicheck", description="Small web and API misconfiguration checker. " + NOTE)
    p.add_argument("url", help="base URL, for example http://192.168.1.10:8080 or http://10.0.0.5/api/v1")
    auth = p.add_argument_group("credentials (used to compare authenticated and anonymous responses)")
    auth.add_argument("--token", help="bearer token, sent as Authorization: Bearer <token>")
    auth.add_argument("--auth-header", action="append", default=[], metavar="'NAME: VALUE'", help="credential header, e.g. 'X-API-Key: abc' (repeatable)")
    auth.add_argument("--cookie", help="session cookie string, e.g. 'session=abc; csrftoken=xyz'")
    p.add_argument("-H", "--header", action="append", default=[], metavar="'NAME: VALUE'", help="extra header sent on every request (repeatable)")
    p.add_argument("--spec", help="OpenAPI/Swagger JSON file or URL (default: auto-discover)")
    p.add_argument("--endpoints", help="file with one path per line to test for missing authentication")
    p.add_argument("--proxy", help="send everything through an HTTP proxy such as Burp, e.g. http://127.0.0.1:8080")
    p.add_argument("--delay", type=float, default=0.0, help="seconds to wait between requests (default 0)")
    p.add_argument("--rate-check", type=int, nargs="?", const=30, metavar="N", help="also send N rapid requests to look for rate limiting (default N=30)")
    p.add_argument("--timeout", type=float, default=5.0)
    p.add_argument("--fail-on", choices=["high", "medium", "low", "info", "none"], default="none",
                   help="exit with code 1 if any finding is at or above this severity (for CI)")
    p.add_argument("--authorized", action="store_true", help="confirm written permission for a public target")
    p.add_argument("-o", "--out", help="write report to .md, .json or .sarif")
    p.add_argument("--version", action="version", version=f"apicheck {__version__}")
    a = p.parse_args(argv)
    try:
        headers = dict(checks.parse_header(h) for h in a.header)
        auth_headers = dict(checks.parse_header(h) for h in a.auth_header)
        t = checks.Target(a.url, a.timeout, a.token, headers=headers, auth_headers=auth_headers, cookie=a.cookie, proxy=a.proxy, delay=a.delay)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    in_scope(t.host, a.authorized)
    print(NOTE, file=sys.stderr)
    if not t.root():
        print(f"error: no response from {t.base}" + (f" through the proxy {a.proxy}" if a.proxy else "") + ". Check the URL and that the service is up.", file=sys.stderr)
        return EXIT_ERROR

    found: list = []
    notes: list = []
    for fn in checks.ALL_CHECKS:
        found += fn(t)

    eps: list = []
    try:
        spec = checks.load_spec(t, a.spec)
    except (OSError, ValueError) as exc:
        print(f"error: could not read the spec: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if spec:
        eps = checks.endpoints_from_spec(spec)
        notes.append(f"OpenAPI spec loaded: {len(eps)} GET operations tested for missing authentication.")
    if a.endpoints:
        eps += [e.strip() for e in Path(a.endpoints).read_text().splitlines() if e.strip().startswith("/")]
    if eps:
        found += checks.check_auth(t, eps)
    if a.rate_check:
        first = next((e["path"] if isinstance(e, dict) else e for e in eps), "/")
        found += checks.check_rate_limit(t, first, a.rate_check)

    found.sort(key=lambda f: checks.SEVERITY_ORDER[f.severity])
    rows = [f.to_dict() for f in found]
    out = (a.out or "").lower()
    if out.endswith(".json"):
        text = json.dumps({"target": t.base, "requests": t.requests, "notes": notes, "findings": rows}, indent=2)
    elif out.endswith(".sarif"):
        text = to_sarif(t.base, rows)
    else:
        text = to_markdown(t.base, rows, t.requests, notes)
    if a.out:
        Path(a.out).write_text(text)
        print(f"report written to {a.out}", file=sys.stderr)
    else:
        print(text)
    if a.fail_on != "none" and any(checks.SEVERITY_ORDER[f.severity] <= checks.SEVERITY_ORDER[a.fail_on] for f in found):
        return EXIT_FINDINGS
    return EXIT_OK


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
