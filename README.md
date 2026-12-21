# Headers Check

![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=flat-square&logo=python&logoColor=white)
![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue?style=flat-square)

An HTTP security header auditor that follows redirects, scores each URL from 0 to 100 and explains every point lost. Single Python script, standard library only.

**Author:** Fran Rudes ([@Erothan-11](https://github.com/Erothan-11))

---

## Features

- Follows up to 10 redirects by hand and shows the full chain with status codes
- Detects whether HTTP redirects to HTTPS and whether the chain ever drops back to HTTP
- Score from 0 to 100 and a letter grade, with points per header so the result is easy to act on
- Flags information leaks in `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version` and `X-Generator`
- Checks every `Set-Cookie` in the chain for `Secure`, `HttpOnly` and `SameSite`
- Multiple URLs checked in parallel, from arguments or a file
- `--insecure` for staging hosts with self-signed certificates
- JSON output and exit codes suitable for CI pipelines

## Checks

| Header | What it checks |
|---|---|
| **HTTPS** | Final URL is HTTPS, HTTP redirects to HTTPS, no HTTPS to HTTP downgrade in the chain |
| **Strict-Transport-Security** | Present, `max-age` of at least 15552000 (180 days), `includeSubDomains`, `preload` |
| **Content-Security-Policy** | Enforced (not only `-Report-Only`), has `script-src` or `default-src`, no `'unsafe-inline'` (unless nonces or hashes are used), no `'unsafe-eval'`, no `*`, `http:`, `https:` or `data:` script sources |
| **X-Content-Type-Options** | `nosniff` |
| **Framing** | CSP `frame-ancestors`, or `X-Frame-Options: DENY / SAMEORIGIN` |
| **Referrer-Policy** | Present and not `unsafe-url` or `no-referrer-when-downgrade` |
| **Permissions-Policy** | Present |
| **Cross-Origin-Opener-Policy** | `same-origin` or `same-origin-allow-popups` |

## Requirements

- Python 3.8+
- No third-party packages
- Linux, macOS or Windows

## Installation

```bash
git clone https://github.com/Erothan-11/headers-check.git
cd headers-check
chmod +x headers.py
```

## Usage

```
python3 headers.py [OPTIONS] url [url ...]

Options:
  -f, --file FILE       Read URLs from FILE, one per line (# comments allowed)
  -t, --timeout SEC     Request timeout in seconds (default: 10)
  -k, --insecure        Do not verify TLS certificates
  -v, --verbose         Always show redirect chain and good cookies
  --json                Print results as JSON
  --no-color            Disable colors
  -h, --help            Show help message
```

URLs without a scheme are treated as `https://`. Pass `http://` explicitly to test the HTTP to HTTPS redirect.

### Examples

Audit a site, starting from plain HTTP to see the redirect:

```bash
./headers.py http://www.example.com
```

Check several URLs at once, including a login page that sets cookies:

```bash
./headers.py https://www.example.com https://www.example.com/login https://api.example.org
```

Staging server with a self-signed certificate:

```bash
./headers.py -k https://staging.example.net
```

Fail a CI job if a deployed site drops below 80:

```bash
./headers.py --no-color https://www.example.com || exit 1
```

Read URLs from a file and list the scores:

```bash
./headers.py -f urls.txt --json | jq -r '.[] | "\(.score)\t\(.grade)\t\(.url)"'
```

### Sample output

```
  http://www.example.com  Grade D (65/100)
  --------------------------------------------------------------------------
  301  http://www.example.com
  200  https://www.example.com/

  OK    HTTPS                   10/10  HTTP redirects to HTTPS
  INFO  HSTS                    20/25  max-age=31536000, no includeSubDomains
  WARN  CSP                     10/25  present: 'unsafe-inline' in scripts, 'unsafe-eval' in scripts
  OK    X-Content-Type-Options  10/10  nosniff
  OK    Framing                 10/10  CSP frame-ancestors 'self'
  OK    Referrer-Policy         10/10  strict-origin-when-cross-origin
  INFO  Permissions-Policy       0/5   missing
  OK    COOP                     5/5   same-origin
  LEAK  Server: nginx/1.24.0
  COOKIE sessionid: missing SameSite
```

## Scoring

Points are awarded per header, for a maximum of 100:

| Check | Points | How they are given |
|---|---|---|
| HTTPS | 10 | 10 if served over HTTPS without a downgrade, 3 if the chain passes through HTTP, 0 if the final URL is HTTP |
| HSTS | 25 | 20 for `max-age` >= 180 days (10 if shorter), +3 `includeSubDomains`, +2 `preload` |
| CSP | 25 | 25 if enforced; -10 no `script-src`/`default-src`, -10 `'unsafe-inline'`, -5 `'unsafe-eval'`, -5 wildcard or scheme sources; 5 if report-only |
| X-Content-Type-Options | 10 | `nosniff` |
| Framing | 10 | `frame-ancestors` or a valid `X-Frame-Options` |
| Referrer-Policy | 10 | 10 for a safe policy, 3 for `unsafe-url` / `no-referrer-when-downgrade` |
| Permissions-Policy | 5 | Present |
| COOP | 5 | `same-origin` or `same-origin-allow-popups` |

Then deductions:

- **Information leaks:** -5 per leaking header, at most -10. `Server` only counts if it contains a version number.
- **Cookies:** -5 per cookie missing `Secure` (on HTTPS), `HttpOnly` or `SameSite`, at most -15.

The score is clamped to 0-100. Grades: **A** 90+, **B** 80-89, **C** 70-79, **D** 60-69, **F** below 60.

Some findings are judgement calls. A session cookie that JavaScript must read cannot be `HttpOnly`, and an API that only serves JSON gets little from a CSP. Use the per-header breakdown, not only the grade.

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Every URL scored 80 or more |
| `1` | Lowest score between 60 and 79 |
| `2` | At least one URL below 60, a request error, or invalid arguments |

## Notes

- Headers are taken from the final response of the redirect chain. Cookies are collected from every hop.
- Requests are plain `GET` with a `headers-check/1.0` User-Agent. Some CDNs and WAFs serve different headers to non-browser clients.
- `--insecure` only skips certificate validation; the HTTPS checks still run.

## License

This project is licensed under the [GNU General Public License v3.0](https://www.gnu.org/licenses/gpl-3.0.en.html).

```
Copyright (c) 2026 Fran Rudes (@Erothan-11)
SPDX-License-Identifier: GPL-3.0-or-later
```
