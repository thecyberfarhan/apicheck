# apicheck

> A read-only web and API misconfiguration checker: headers, cookies, CORS, leftover sensitive
> files, verbose errors, GraphQL introspection, TLS, and endpoints that answer without authentication.

![Python](https://img.shields.io/badge/-Python-3776AB?style=flat-square&logo=python&logoColor=white)
![Stdlib only](https://img.shields.io/badge/dependencies-stdlib%20only-B4232C?style=flat-square)
![CI](https://github.com/thecyberfarhan/apicheck/actions/workflows/ci.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-444?style=flat-square)

## At a glance

| | |
| --- | --- |
| **Kind** | Original |
| **Status** | Active |
| **Language** | Python |
| **Requires** | Python 3.10+, no dependencies |
| **License** | MIT |
| **Scope** | Authorized testing only |
| **Skill area** | Web and API testing |

## Why

Most of the mistakes that turn into real incidents aren't exotic. They're a missing header, an
exposed `.env`, or an endpoint nobody remembered to lock down. This checks for the common ones
quickly, so the interesting manual work can start sooner.

## What this shows

- Web and API testing: the low-hanging misconfigurations that show up in almost every real
  assessment, automated into one pass, with API responses judged by the OWASP REST Security Cheat
  Sheet instead of browser-page rules.
- Using the target's own OpenAPI spec against it: every operation the spec says needs
  authentication is requested anonymously, path parameters included.
- Built and tested against realistic scenarios (API under a prefix, API-key auth, dynamic
  responses, a proxy in the middle, CI), not just a single happy path.

## Requirements

- Python 3.10 or newer
- No third-party packages, standard library only
- Tried on: Arch Linux, Kali Linux

## Install

```bash
git clone https://github.com/thecyberfarhan/apicheck
cd apicheck
python3 -m apicheck --help
```

No `pip install` needed.

## Usage

### Basic scan of a lab target

```bash
python3 -m apicheck http://192.168.1.10:8080
```

### An API under a prefix, with API-key auth

```bash
python3 -m apicheck http://192.168.1.10:8080/api/v1 --auth-header "X-API-Key: abc123"
```

Credentials are only sent on the comparison requests, so apicheck can tell what the API serves
anonymously. Use `--token` for a bearer token or `--cookie` for a session cookie instead.

### Use the API's own spec

```bash
python3 -m apicheck http://192.168.1.10:8080/api/v1 --spec openapi.json
```

Without `--spec`, apicheck looks for `openapi.json`, `swagger.json`, `/v3/api-docs` and the other
usual locations, under the prefix first and then at the host root.

### Through Burp

```bash
python3 -m apicheck http://192.168.1.10:8080 --proxy http://127.0.0.1:8080
```

### In CI

```bash
python3 -m apicheck http://localhost:8080/api --fail-on high -o apicheck.sarif
```

Exit code 1 means a finding at or above `--fail-on`; 2 means the target could not be reached or an
option was wrong. The `.sarif` report can be uploaded to GitHub code scanning with
`github/codeql-action/upload-sarif`.

## Options

| Flag | What it does | Default |
| --- | --- | --- |
| `url` | Base URL, e.g. `http://192.168.1.10:8080` or `http://10.0.0.5/api/v1` | required |
| `--token` | Bearer token, sent as `Authorization: Bearer ...` on comparison requests | off |
| `--auth-header` | Credential header such as `'X-API-Key: abc'` (repeatable) | off |
| `--cookie` | Session cookie string, sent on comparison requests | off |
| `-H`, `--header` | Extra header sent on every request (repeatable) | off |
| `--spec` | OpenAPI/Swagger JSON file or URL | auto-discover |
| `--endpoints` | File of one path per line, tested for missing authentication | off |
| `--proxy` | HTTP proxy for every request, e.g. Burp on `http://127.0.0.1:8080` | off |
| `--delay` | Seconds between requests, to stay gentle on fragile targets | 0 |
| `--rate-check [N]` | Send N rapid requests and report if nothing pushes back | off (N=30) |
| `--timeout` | Request timeout, seconds | 5 |
| `--fail-on` | Exit 1 if any finding is at or above `high`, `medium`, `low` or `info` | `none` |
| `--authorized` | Confirm written permission for a public target | required for public IPs |
| `-o`, `--out` | Write the report to `.md`, `.json` or `.sarif` | stdout |

## Example output

```text
$ python3 -m apicheck http://127.0.0.1:8080/api/v1 --auth-header "X-API-Key: k123" --fail-on high
apicheck: only test systems you own or have written permission to test.
# apicheck report: http://127.0.0.1:8080/api/v1

Requests sent: 42. Findings: 7.

> OpenAPI spec loaded: 4 GET operations tested for missing authentication.

## [HIGH] /users answers without credentials, but the spec requires auth
## [HIGH] /users/{id} (as /users/7) answers without credentials, but the spec requires auth
## [MEDIUM] GraphQL introspection enabled
## [LOW] API response may be cached
## [LOW] API response can be framed
## [INFO] Version disclosed in header
## [INFO] OpenAPI document published
```

## What it checks

| Check | Looks for |
| --- | --- |
| `headers` | HTML pages: missing CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy. API responses: missing `Cache-Control: no-store`, framing protection, `nosniff`, wrong or missing Content-Type. Both: HSTS on HTTPS, version strings. Redirects from the base URL are followed first. |
| `cookies` | Cookies missing `HttpOnly`, `Secure` or `SameSite`; session, token and JWT cookies rated higher |
| `cors` | Arbitrary origins reflected (worse with credentials), `null` origin trusted, and allow-lists that a look-alike domain can bypass |
| `methods` | `TRACE` enabled; `PUT`, `DELETE`, `PATCH` advertised via `OPTIONS` |
| `exposure` | `.git`, `.env` variants, AWS credentials, docker-compose, Spring Boot actuator `/env` and heap dumps, backups, `phpinfo`, `server-status`, published API docs |
| `listing` | Directory listing on common paths |
| `errors` | Python, Java, .NET, Node.js, PHP stack traces and SQL error text from a malformed request |
| `graphql` | Introspection answered without credentials |
| `tls` | Expired, untrusted or soon-expiring certificates, and servers that still accept TLS 1.0 or 1.1 |
| `auth` | Spec operations that declare security but answer anonymously; with credentials, endpoints whose anonymous response has the same data structure as the authenticated one (so timestamps and request IDs do not hide a match) |
| `ratelimit` | Optional: no 429 and no RateLimit headers after N rapid requests (OWASP API4) |

Pages that answer 200 to everything (soft-404 sites) are detected and excluded from the `exposure`
check, to avoid false positives.

## Testing

```bash
python3 -m unittest discover -s tests -v
```

28 tests. One set spins up a deliberately misconfigured site and a hardened one. A second set runs
real-use scenarios against a JSON API: a root redirect, a prefix, API-key auth, an OpenAPI spec
with path parameters and per-operation security, responses with timestamps, a CORS allow-list
bypass, GraphQL introspection, a CONNECT proxy standing in for Burp, CI exit codes, SARIF output,
and the hardened version of the same API staying quiet. GitHub Actions runs them on Python 3.10,
3.12 and 3.13.

## Limitations

- This is a checker, not an exploit tool: every finding is an indicator to verify by hand, not
  proof that a vulnerability exists.
- Specs must be JSON. Convert YAML specs first.
- Read-only: the `auth` check only sends GET requests, so write endpoints are not tested.
- It can't see authorization bugs inside one auth level, such as one user reading another user's
  data. That is what [idorproof](https://github.com/thecyberfarhan/idorproof) is for.

## Responsible use

Only test systems you own or have written permission to test. A public target needs
`--authorized`.

## License

MIT. See [LICENSE](LICENSE).
