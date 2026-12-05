#!/usr/bin/env python3
"""A small, passive HTTP response security checker using only the standard library."""

import argparse
import json
import math
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from reporting import render_html, severity_summary
from audit_checks import check_tls


def _display_url(url):
    """Avoid putting potentially sensitive query strings in reports."""
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _validate_url(url):
    try:
        parts = urllib.parse.urlsplit(url)
        # Accessing port validates it and catches malformed values.
        _ = parts.port
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise ValueError("URL must start with http:// or https:// and include a hostname")
        if parts.username is not None or parts.password is not None:
            raise ValueError("URLs containing credentials are not supported")
    except ValueError as exc:
        raise ValueError(f"Invalid URL: {exc}") from exc
    return parts


def analyze_response(url, status, headers):
    """Analyze response headers. Cookie values are never included in findings."""
    parts = _validate_url(url)
    findings = []

    def add(severity, title, details, recommendation):
        findings.append({"severity": severity, "title": title, "details": details,
                         "recommendation": recommendation})

    if parts.scheme.lower() != "https":
        add("high", "Connection uses HTTP", "The response was received over an unencrypted connection.",
            "Use HTTPS and redirect HTTP requests to HTTPS.")

    checks = [
        ("Content-Security-Policy", "medium", "Define a Content Security Policy appropriate for your application."),
        ("X-Content-Type-Options", "medium", "Set X-Content-Type-Options to nosniff."),
        ("X-Frame-Options", "low", "Set X-Frame-Options to DENY or SAMEORIGIN, or use CSP frame-ancestors."),
        ("Referrer-Policy", "low", "Choose a restrictive Referrer-Policy, such as strict-origin-when-cross-origin."),
        ("Permissions-Policy", "low", "Set a Permissions-Policy to limit browser features your site does not need."),
    ]
    if parts.scheme.lower() == "https":
        checks.insert(1, ("Strict-Transport-Security", "medium", "Configure HSTS after confirming the site is ready to use HTTPS consistently."))

    # frame-ancestors is the modern framing control and supersedes X-Frame-Options.
    csp = headers.get("Content-Security-Policy", "")
    csp_directives = {}
    for directive in csp.split(";"):
        tokens = directive.split()
        if tokens:
            csp_directives.setdefault(tokens[0].lower(), [token.lower() for token in tokens[1:]])

    for name, severity, recommendation in checks:
        value = headers.get(name, "").strip()
        if not value:
            if name == "X-Frame-Options" and csp_directives.get("frame-ancestors"):
                continue
            add(severity, f"Missing {name}", f"The {name} response header is absent or empty.", recommendation)
        elif name == "X-Content-Type-Options" and value.lower() != "nosniff":
            add(severity, f"Unexpected {name}", "The header value is not nosniff.", recommendation)
        elif name == "X-Frame-Options" and value.lower() not in ("deny", "sameorigin"):
            add(severity, f"Unexpected {name}", "The header value is not DENY or SAMEORIGIN.", recommendation)
        elif name == "Strict-Transport-Security":
            directives = [item.strip().lower() for item in value.split(";")]
            ages = [item.partition("=")[2].strip() for item in directives if item.partition("=")[0].strip() == "max-age"]
            if not ages or not ages[0].isdigit() or int(ages[0]) == 0:
                add(severity, "Ineffective Strict-Transport-Security", "The HSTS max-age is missing, invalid, or zero.", recommendation)

    scripts = csp_directives.get("script-src", csp_directives.get("default-src", []))
    if "'unsafe-inline'" in scripts:
        add("medium", "CSP permits inline scripts",
            "The script-src (or default-src fallback) includes 'unsafe-inline'; other directives, nonces, and hashes can affect its behavior.",
            "Review the script policy and use nonces or hashes where appropriate.")
    if "'unsafe-eval'" in scripts:
        add("medium", "CSP permits unsafe evaluation",
            "The script-src (or default-src fallback) includes 'unsafe-eval'.",
            "Remove 'unsafe-eval' if the application can work without it.")
    if "*" in scripts:
        add("low", "CSP permits scripts from broad sources",
            "The script-src (or default-src fallback) includes a wildcard source; other directives may restrict it.",
            "Restrict script sources to the origins the application needs.")

    referrer = headers.get("Referrer-Policy", "").strip().lower()
    if referrer and referrer.split(",")[-1].strip() == "unsafe-url":
        add("low", "Permissive Referrer-Policy",
            "The policy may send full referring URLs, including paths and query strings, to other sites.",
            "Consider strict-origin-when-cross-origin or a stricter policy.")

    cors = headers.get("Access-Control-Allow-Origin", "").strip()
    credentials = headers.get("Access-Control-Allow-Credentials", "").strip().lower()
    if cors == "*" and credentials == "true":
        add("low", "Incompatible CORS credentials configuration",
            "Wildcard Access-Control-Allow-Origin cannot be used for credentialed browser requests.",
            "Use a specific allowed origin when credentials are required; review the CORS policy.")

    if any(re.search(r"/\d", headers.get(header, "")) for header in ("Server", "X-Powered-By")):
        add("low", "Server version disclosed",
            "A response header appears to reveal a software version.",
            "Consider removing unnecessary version details and keep server software updated.")

    if hasattr(headers, "get_all"):
        cookies = headers.get_all("Set-Cookie", [])
    else:
        value = headers.get("Set-Cookie")
        cookies = [value] if value else []
    for index, cookie in enumerate(cookies, start=1):
        segments = [part.strip() for part in cookie.split(";")]
        attributes = {}
        for segment in segments[1:]:
            key, separator, value = segment.partition("=")
            attributes[key.strip().lower()] = value.strip() if separator else ""
        label = f"Cookie {index}"
        cookie_name = segments[0].partition("=")[0].strip()
        if "secure" not in attributes:
            add("medium", "Cookie missing Secure", f"{label} does not have the Secure attribute.",
                "Set Secure for cookies sent over HTTPS.")
        if "httponly" not in attributes:
            add("medium", "Cookie missing HttpOnly", f"{label} does not have the HttpOnly attribute.",
                "Set HttpOnly for cookies that do not need access from JavaScript.")
        if "samesite" not in attributes:
            add("low", "Cookie missing SameSite", f"{label} does not specify SameSite.",
                "Choose an appropriate SameSite value, normally Lax or Strict.")
        elif attributes["samesite"].lower() not in ("strict", "lax", "none"):
            add("low", "Cookie has invalid SameSite", f"{label} has an unrecognized SameSite value.",
                "Set SameSite to Strict, Lax, or None as appropriate.")
        elif attributes["samesite"].lower() == "none" and "secure" not in attributes:
            add("medium", "SameSite=None requires Secure", f"{label} uses SameSite=None without Secure.",
                "Set Secure when using SameSite=None.")

        if cookie_name.startswith("__Secure-") and ("secure" not in attributes or parts.scheme.lower() != "https"):
            add("medium", "Invalid __Secure- cookie prefix", f"{label} lacks Secure or was not issued over HTTPS.",
                "Set Secure and issue the cookie over HTTPS.")
        if cookie_name.startswith("__Host-") and (
            "secure" not in attributes or "domain" in attributes or attributes.get("path") != "/" or parts.scheme.lower() != "https"
        ):
            add("medium", "Invalid __Host- cookie prefix",
                f"{label} uses the __Host- prefix without its required attributes.",
                "Set Secure and Path=/, omit Domain, and issue the cookie over HTTPS.")

    return {"url": _display_url(url), "status": status, "findings": findings}


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, hostname):
        super().__init__()
        self.hostname = hostname.lower()

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            destination = _validate_url(newurl)
            if destination.hostname.lower() != self.hostname:
                raise ValueError("redirect to a different hostname is outside the scan scope")
        except ValueError as exc:
            raise urllib.error.URLError(str(exc)) from exc
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def scan_url(url, timeout=10):
    """Make one GET request (following same-host redirects) and inspect its headers."""
    parts = _validate_url(url)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Timeout must be a finite number greater than zero")
    opener = urllib.request.build_opener(_SameHostRedirect(parts.hostname))
    request = urllib.request.Request(url, headers={"User-Agent": "WebSecurityScanner/1.0"}, method="GET")
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        # Non-success responses still provide useful headers.
        response = exc
    with response:
        final_url = response.geturl()
        result = analyze_response(final_url, response.status, response.headers)
        result["url"] = _display_url(url)
        result["final_url"] = _display_url(final_url)
        return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="Passively inspect a web response for common security configuration issues.")
    parser.add_argument("url", help="HTTP(S) URL you are authorized to check")
    parser.add_argument("--timeout", type=float, default=10, help="network timeout in seconds (default: 10)")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--html", metavar="FILE", help="save a standalone HTML report")
    parser.add_argument("--tls", action="store_true", help="also check the final URL's TLS certificate and negotiated connection")
    parser.add_argument("--fail-on", choices=("high", "medium", "low"),
                        help="exit with code 1 if findings meet or exceed this severity")
    args = parser.parse_args(argv)
    try:
        result = scan_url(args.url, args.timeout)
    except (ValueError, urllib.error.URLError, OSError) as exc:
        parser.exit(2, f"Error: {exc}\n")
    if args.tls:
        tls = check_tls(result['final_url'], args.timeout)
        result['findings'].extend(tls.pop('findings'))
        result['tls'] = tls
    if args.html:
        try:
            Path(args.html).write_text(render_html(result), encoding="utf-8")
        except OSError as exc:
            parser.exit(2, f"Error writing HTML report: {exc}\n")
        print(f"HTML report saved to {args.html}", file=sys.stderr)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"URL: {result['url']}\nFinal URL: {result['final_url']}\nHTTP status: {result['status']}")
        if args.tls:
            print(f"TLS check: {tls['status']}" + (f" — {tls['reason']}" if tls.get('reason') else ''))
            if tls.get('certificate_expires'):
                days = tls.get('days_remaining')
                print(f"Certificate expires: {tls['certificate_expires']}" + (f" ({days} days remaining)" if days is not None else ''))
        counts = severity_summary(result)
        print(f"Findings: {len(result['findings'])} (high: {counts['high']}, medium: {counts['medium']}, low: {counts['low']})")
        for finding in result["findings"]:
            print(f"\n[{finding['severity'].upper()}] {finding['title']}\n  {finding['details']}\n  Recommendation: {finding['recommendation']}")
        print("\nThis is a limited configuration check, not a complete security assessment.")
    if args.tls and tls['status'] != 'ok':
        return 2
    severity_rank = {"high": 3, "medium": 2, "low": 1}
    if args.fail_on and any(severity_rank.get(finding["severity"].lower(), 0) >= severity_rank[args.fail_on]
                            for finding in result["findings"]):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
