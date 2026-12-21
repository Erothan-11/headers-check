#!/usr/bin/env python3
# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""
Headers Check - HTTP security header auditor with scoring
Usage: python3 headers.py [options] url [url ...]
"""

import argparse
import http.client
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

EXIT_OK, EXIT_WARN, EXIT_CRIT = 0, 1, 2
MAX_REDIRECTS = 10
HSTS_MIN_AGE = 15552000  # 180 days
USER_AGENT = "headers-check/1.0"


# --- Colors ---
class C:
    RED = "\033[0;31m"
    GREEN = "\033[0;32m"
    YELLOW = "\033[1;33m"
    CYAN = "\033[0;36m"
    MAGENTA = "\033[0;35m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    NC = "\033[0m"

    @staticmethod
    def disable():
        for attr in ["RED", "GREEN", "YELLOW", "CYAN", "MAGENTA", "BOLD", "DIM", "NC"]:
            setattr(C, attr, "")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Make 3xx responses surface as HTTPError so each hop can be inspected."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def build_opener(insecure):
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))


def fetch_chain(url, opener, timeout):
    """Follow redirects by hand. Returns list of hops: {url, status, headers}."""
    hops = []
    for _ in range(MAX_REDIRECTS + 1):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        try:
            resp = opener.open(req, timeout=timeout)
            status, headers = resp.status, resp.headers
            resp.close()
        except urllib.error.HTTPError as e:
            status, headers = e.code, e.headers
            e.close()
        hops.append({"url": url, "status": status, "headers": headers})
        location = headers.get("Location")
        if status in (301, 302, 303, 307, 308) and location:
            url = urllib.parse.urljoin(url, location)
            continue
        return hops
    raise RuntimeError(f"more than {MAX_REDIRECTS} redirects")


def parse_csp(value):
    directives = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return directives


def audit(url, args):
    if "://" not in url:
        url = "https://" + url
    parts = urllib.parse.urlsplit(url)
    out = {"url": url, "final_url": None, "chain": [], "score": 0, "grade": "F",
           "checks": [], "leaks": [], "cookies": [], "error": None}
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        out["error"] = "invalid URL (need http:// or https:// and a host)"
        return out

    try:
        hops = fetch_chain(url, build_opener(args.insecure), args.timeout)
    except urllib.error.URLError as e:
        reason = e.reason
        if isinstance(reason, ssl.SSLCertVerificationError):
            out["error"] = f"certificate verification failed: {reason.verify_message} (use --insecure to skip)"
        elif isinstance(reason, (socket.timeout, TimeoutError)):
            out["error"] = f"timeout after {args.timeout}s"
        elif isinstance(reason, socket.gaierror):
            out["error"] = "DNS resolution failed"
        else:
            out["error"] = f"request failed: {reason}"
        return out
    except (socket.timeout, TimeoutError):
        out["error"] = f"timeout after {args.timeout}s"
        return out
    except (OSError, RuntimeError, ValueError, http.client.HTTPException) as e:
        out["error"] = f"request failed: {e}"
        return out

    out["chain"] = [{"url": h["url"], "status": h["status"]} for h in hops]
    final = hops[-1]
    out["final_url"] = final["url"]
    h = final["headers"]
    final_https = final["url"].lower().startswith("https://")
    checks = out["checks"]

    def add(name, points, max_points, level, msg):
        checks.append({"name": name, "points": points, "max": max_points, "level": level, "msg": msg})

    # HTTPS / redirect behaviour (10)
    start_http = url.lower().startswith("http://")
    downgrade = any(a["url"].startswith("https://") and b["url"].startswith("http://")
                    for a, b in zip(hops, hops[1:]))
    if not final_https:
        add("HTTPS", 0, 10, "crit", "final URL is served over plain HTTP")
    elif downgrade:
        add("HTTPS", 3, 10, "warn", "redirect chain passes through plain HTTP")
    elif start_http:
        add("HTTPS", 10, 10, "ok", "HTTP redirects to HTTPS")
    else:
        add("HTTPS", 10, 10, "ok", "served over HTTPS")

    # Strict-Transport-Security (25)
    hsts = h.get("Strict-Transport-Security")
    if not final_https:
        add("HSTS", 0, 25, "crit", "not applicable over HTTP")
    elif not hsts:
        add("HSTS", 0, 25, "crit", "missing")
    else:
        m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
        age = int(m.group(1)) if m else 0
        sub = "includesubdomains" in hsts.lower()
        pre = "preload" in hsts.lower()
        pts = 20 if age >= HSTS_MIN_AGE else (10 if age > 0 else 0)
        pts += 3 if sub else 0
        pts += 2 if pre else 0
        notes = [f"max-age={age}"]
        if age < HSTS_MIN_AGE:
            notes.append(f"below {HSTS_MIN_AGE}")
        notes.append("includeSubDomains" if sub else "no includeSubDomains")
        if pre:
            notes.append("preload")
        level = "ok" if pts == 25 else ("info" if age >= HSTS_MIN_AGE else "warn")
        add("HSTS", pts, 25, level, ", ".join(notes))

    # Content-Security-Policy (25)
    csp_raw = h.get("Content-Security-Policy")
    csp = parse_csp(csp_raw) if csp_raw else {}
    if csp_raw:
        pts, notes = 25, []
        script = csp.get("script-src", csp.get("default-src"))
        if script is None:
            pts -= 10
            notes.append("no script-src or default-src")
            script = []
        if "'unsafe-inline'" in script and not any(t.startswith(("'nonce-", "'sha")) for t in script):
            pts -= 10
            notes.append("'unsafe-inline' in scripts")
        if "'unsafe-eval'" in script:
            pts -= 5
            notes.append("'unsafe-eval' in scripts")
        if any(t in ("*", "http:", "https:", "data:") for t in script):
            pts -= 5
            notes.append("wildcard/scheme source in scripts")
        pts = max(pts, 0)
        add("CSP", pts, 25, "ok" if pts == 25 else "warn",
            "present" + (": " + ", ".join(notes) if notes else f", {len(csp)} directives"))
    elif h.get("Content-Security-Policy-Report-Only"):
        add("CSP", 5, 25, "warn", "report-only, not enforced")
    else:
        add("CSP", 0, 25, "crit", "missing")

    # X-Content-Type-Options (10)
    xcto = (h.get("X-Content-Type-Options") or "").strip().lower()
    if xcto == "nosniff":
        add("X-Content-Type-Options", 10, 10, "ok", "nosniff")
    else:
        add("X-Content-Type-Options", 0, 10, "warn", f"invalid value '{xcto}'" if xcto else "missing")

    # Framing (10): X-Frame-Options or CSP frame-ancestors
    xfo = (h.get("X-Frame-Options") or "").strip().upper()
    fa = csp.get("frame-ancestors")
    if fa is not None:
        add("Framing", 10, 10, "ok", "CSP frame-ancestors " + " ".join(fa))
    elif xfo in ("DENY", "SAMEORIGIN"):
        add("Framing", 10, 10, "ok", f"X-Frame-Options {xfo}")
    else:
        add("Framing", 0, 10, "warn", f"X-Frame-Options '{xfo}' not valid" if xfo else
            "no X-Frame-Options or frame-ancestors")

    # Referrer-Policy (10). The last valid token wins per spec.
    rp_raw = h.get("Referrer-Policy")
    rp = rp_raw.split(",")[-1].strip().lower() if rp_raw else ""
    if not rp:
        add("Referrer-Policy", 0, 10, "warn", "missing")
    elif rp in ("unsafe-url", "no-referrer-when-downgrade"):
        add("Referrer-Policy", 3, 10, "warn", f"{rp} leaks full URLs to other sites")
    else:
        add("Referrer-Policy", 10, 10, "ok", rp)

    # Permissions-Policy (5)
    if h.get("Permissions-Policy"):
        add("Permissions-Policy", 5, 5, "ok", "present")
    else:
        add("Permissions-Policy", 0, 5, "info", "missing")

    # Cross-Origin-Opener-Policy (5)
    coop = (h.get("Cross-Origin-Opener-Policy") or "").strip().lower()
    if coop in ("same-origin", "same-origin-allow-popups"):
        add("COOP", 5, 5, "ok", coop)
    else:
        add("COOP", 0, 5, "info", coop or "missing")

    score = sum(c["points"] for c in checks)

    # Information leaks: -5 each, at most -10
    leaks = out["leaks"]
    server = h.get("Server", "")
    if re.search(r"\d", server):
        leaks.append(f"Server: {server}")
    for name in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"):
        if h.get(name):
            leaks.append(f"{name}: {h.get(name)}")
    score -= min(5 * len(leaks), 10)

    # Cookies from every hop (last one wins per name): -5 per cookie with a problem, at most -15
    cookies = {}
    for hop in hops:
        hop_https = hop["url"].lower().startswith("https://")
        for raw in hop["headers"].get_all("Set-Cookie") or []:
            name = raw.split("=", 1)[0].strip()
            attrs = [a.strip().lower() for a in raw.split(";")[1:]]
            missing = []
            if "secure" not in attrs and hop_https:
                missing.append("Secure")
            if "httponly" not in attrs:
                missing.append("HttpOnly")
            if not any(a.startswith("samesite") for a in attrs):
                missing.append("SameSite")
            cookies[name] = {"name": name, "missing": missing}
    out["cookies"] = list(cookies.values())
    bad_cookies = sum(1 for c in out["cookies"] if c["missing"])
    score -= min(5 * bad_cookies, 15)

    out["score"] = max(0, min(100, score))
    out["grade"] = grade(out["score"])
    return out


def grade(score):
    for limit, letter in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if score >= limit:
            return letter
    return "F"


def print_report(r, verbose):
    lvl_color = {"ok": C.GREEN, "info": C.CYAN, "warn": C.YELLOW, "crit": C.RED}
    print(f"\n  {C.BOLD}{r['url']}{C.NC}", end="")
    if r["error"]:
        print(f"  {C.RED}error: {r['error']}{C.NC}")
        return
    gcol = C.GREEN if r["grade"] in "AB" else (C.YELLOW if r["grade"] in "CD" else C.RED)
    print(f"  {gcol}{C.BOLD}Grade {r['grade']}{C.NC} {C.DIM}({r['score']}/100){C.NC}")
    print(f"  {C.DIM}{'-' * 74}{C.NC}")
    if len(r["chain"]) > 1 or verbose:
        for hop in r["chain"]:
            print(f"  {C.DIM}{hop['status']}  {hop['url']}{C.NC}")
        print()
    for c in r["checks"]:
        col = lvl_color[c["level"]]
        print(f"  {col}{c['level'].upper():<5s}{C.NC} {c['name']:<23s} "
              f"{C.DIM}{c['points']:>2d}/{c['max']:<2d}{C.NC}  {c['msg']}")
    for leak in r["leaks"]:
        print(f"  {C.YELLOW}LEAK {C.NC} {leak}")
    for ck in r["cookies"]:
        if ck["missing"]:
            print(f"  {C.YELLOW}COOKIE{C.NC} {ck['name']}: missing {', '.join(ck['missing'])}")
        elif verbose:
            print(f"  {C.GREEN}COOKIE{C.NC} {ck['name']}: Secure, HttpOnly, SameSite")


def main():
    parser = argparse.ArgumentParser(
        description="Audit HTTP security headers and grade each URL from 0 to 100",
        epilog="Exit codes: 0 every URL scored 80+, 1 lowest score 60-79, 2 below 60 or request error",
    )
    parser.add_argument("urls", nargs="*", metavar="url", help="URLs to audit (https:// assumed if no scheme)")
    parser.add_argument("-f", "--file", help="Read URLs from FILE, one per line (# comments allowed)")
    parser.add_argument("-t", "--timeout", type=float, default=10, help="Request timeout in seconds (default: 10)")
    parser.add_argument("-k", "--insecure", action="store_true", help="Do not verify TLS certificates")
    parser.add_argument("-v", "--verbose", action="store_true", help="Always show redirect chain and good cookies")
    parser.add_argument("--json", action="store_true", help="Print results as JSON")
    parser.add_argument("--no-color", action="store_true", help="Disable colors")
    args = parser.parse_intermixed_args()

    if args.no_color or args.json or not sys.stdout.isatty():
        C.disable()
    elif os.name == "nt":
        os.system("")  # enables ANSI escape processing on Windows consoles

    urls = list(args.urls)
    if args.file:
        try:
            with open(args.file, encoding="utf-8") as fh:
                # '#' starts a comment only at line start or after whitespace (URLs may have fragments)
                lines = (re.split(r"(?:^|\s)#", l, 1)[0].strip() for l in fh)
                urls += [l for l in lines if l]
        except OSError as e:
            parser.error(f"cannot read {args.file}: {e.strerror}")
    if not urls:
        parser.error("no URLs given (use url arguments or -f FILE)")

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda u: audit(u, args), urls))

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print_report(r, args.verbose)
        print()

    if any(r["error"] or r["score"] < 60 for r in results):
        sys.exit(EXIT_CRIT)
    if any(r["score"] < 80 for r in results):
        sys.exit(EXIT_WARN)
    sys.exit(EXIT_OK)


if __name__ == "__main__":
    main()
