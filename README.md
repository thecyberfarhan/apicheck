# apicheck

> A read-only web and API misconfiguration checker: headers, cookies, CORS, leftover sensitive
> files, directory listing, verbose errors, and endpoints that answer without authentication.

![Python](https://img.shields.io/badge/-Python-3776AB?style=flat-square&logo=python&logoColor=white)
![Stdlib only](https://img.shields.io/badge/dependencies-stdlib%20only-B4232C?style=flat-square)
![CI](https://github.com/thecyberfarhan/apicheck/actions/workflows/tests.yml/badge.svg)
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

Most of the mistakes that turn into real incidents aren't exotic — they're a missing header, an
exposed `.env`, or an endpoint nobody remembered to lock down. This checks for the common ones
quickly, so the interesting manual work can start sooner.

## What this shows

- Web and API testing: the exact class of low-hanging misconfiguration that shows up in almost
  every real assessment, automated into one pass.
- A checker that knows the difference between "indicator" and "proof": every finding says where to
  look, not that a vulnerability is confirmed, and soft-404 sites are detected and excluded from
  the exposure check to avoid false positives.
- Tested against both a deliberately misconfigured server and a hardened one, so it's shown to
  flag the first and stay quiet on the second — not just to run without crashing.

## Requirements

- Python 3.10 or newer
- No third-party packages — standard library only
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

### Compare an authenticated vs. anonymous response on specific endpoints

```bash
python3 -m apicheck http://192.168.1.10:8080 --token eyJhbGciOi... --endpoints paths.txt
```

### Write a report

```bash
python3 -m apicheck http://192.168.1.10:8080 -o report.md
python3 -m apicheck http://192.168.1.10:8080 -o report.json
```

## Options

| Flag | What it does | Default |
| --- | --- | --- |
| `url` | Base URL, e.g. `http://192.168.1.10:8080` | required |
| `--token` | Bearer token; compares authenticated vs. anonymous responses | off |
| `--endpoints` | File of one path per line, tested for missing authentication | off |
| `--timeout` | Request timeout, seconds | tool default |
| `--authorized` | Confirm written permission for a public target | required for public IPs |
| `-o`, `--out` | Write the report to `.md` or `.json` | stdout |

## Example output

```text
$ python3 -m apicheck http://192.168.1.10:4280
apicheck: only test systems you own or have written permission to test.
# apicheck report: http://192.168.1.10:4280

Requests sent: 28. Findings: 9.

## [MEDIUM] Content-Security-Policy missing
...
## [MEDIUM] Cookie 'PHPSESSID' lacks HttpOnly, SameSite
...
```

## What it checks

| Check | Looks for |
| --- | --- |
| `headers` | Missing CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy; version strings in `Server`/`X-Powered-By` |
| `cookies` | Session cookies missing `HttpOnly`, `Secure` or `SameSite` |
| `cors` | `Access-Control-Allow-Origin` reflecting an arbitrary origin, especially combined with credentials |
| `methods` | `TRACE` enabled; risky methods (`PUT`, `DELETE`, `PATCH`) advertised via `OPTIONS` |
| `exposure` | Leftover `.git/HEAD`, `.env`, backup files, `phpinfo.php`, `server-status`, published API docs |
| `listing` | Directory listing enabled on common paths |
| `errors` | Stack traces or SQL error text leaking from a malformed request |
| `auth` | Endpoints (from `--endpoints` or auto-discovered via an OpenAPI/Swagger document) that return the same data with and without a bearer token |

Pages that answer 200 to everything (soft-404 sites) are detected and excluded from the `exposure`
check, to avoid false positives.

## Testing

```bash
python3 -m unittest discover -s tests -v
```

13 tests spin up two local servers — one deliberately misconfigured, one hardened — and assert the
checker flags the first and stays quiet on the second. GitHub Actions runs them on Python 3.10,
3.12 and 3.13.

## Limitations

- This is a checker, not an exploit tool: every finding is an indicator to verify by hand, not
  proof that a vulnerability exists.
- Read-only, GET-based checks; it doesn't attempt authentication bypass or injection itself.
- The `auth` check compares response shape with and without a token; it can miss subtler
  authorization bugs (e.g. one user reading another user's data at the same auth level).

## Responsible use

Only test systems you own or have written permission to test. A public target needs
`--authorized`.

## License

MIT. See [LICENSE](LICENSE).
