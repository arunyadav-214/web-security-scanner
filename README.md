# Web Security Scanner

A Python command-line tool that inspects a website's HTTP response for common security configuration issues. It presents findings by severity and can create a standalone HTML report for reviewing or sharing. The project also includes a manual audit checklist and a report template.

**Only scan websites you own or have explicit permission to test.** The scanner makes an HTTP GET request and follows permitted redirects. It does not exploit vulnerabilities.

## Features

- Checks the connection, security headers, and cookie settings.
- Optionally checks the final HTTPS endpoint's TLS certificate and expiry.
- Summarizes findings by severity and explains each recommendation.
- Saves a portable HTML report that opens in a browser and needs no external assets.
- Outputs JSON for scripts and automation.
- Optionally exits with a failure code when findings meet a severity threshold.
- Includes a manual audit checklist and a report template for areas that require human review.
- Uses only Python's standard library; no packages to install.

These checks are **hints for review**, not proof that an application is secure or vulnerable. Security settings depend on how a site works. For example, a cookie used by JavaScript may intentionally omit `HttpOnly`.

## Use this project for an audit

1. Obtain written permission and agree on the systems, dates, and testing methods in scope.
2. Run the scanner on each individually authorized URL. Save an HTML report using the command below.
3. Work through [the manual checklist](audit/MANUAL-CHECKLIST.md) with the site owner or a qualified reviewer. Mark items as not tested when access, evidence, or expertise is missing.
4. Copy [the report template](audit/REPORT-TEMPLATE.md), record evidence and limitations, and propose fixes appropriate to the site. Do not mark a finding resolved until it has been retested.
5. Review reports for sensitive details before sharing them with authorized people.

An automated scan plus the checklist does not guarantee a complete audit: coverage depends on the agreed scope, access, reviewer skills, and evidence. The scanner does not test logins, application source code, infrastructure, or business logic.

## What it checks

- HTTPS and Strict-Transport-Security (HSTS) on HTTPS responses.
- Common security headers: Content-Security-Policy (CSP), X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy.
- Selected CSP patterns, including `unsafe-inline`, `unsafe-eval`, and a wildcard script source. These are heuristic checks: nonce and hash settings can affect how a browser applies a policy.
- Wildcard CORS combined with credentials and apparent server version disclosure.
- Cookie `Secure`, `HttpOnly`, and `SameSite` settings, plus selected `__Host-` and `__Secure-` prefix rules. Cookie names and values are not included in findings.
- With `--tls`, opens an additional direct TLS connection to the final HTTPS hostname and port. It checks the certificate using Python's default trust settings and hostname verification, reports its expiry, and records the negotiated TLS version and cipher.

## Requirements

Python 3.9 or later. Check your version with:

```sh
python --version
```

If your system uses `python3`, replace `python` with `python3` in the examples below.

## Get started

Open a terminal in the folder containing `scanner.py`, then run:

```sh
python scanner.py https://your-authorized-site.example
```

Replace the example URL with a site you own or have permission to test. Include `http://` or `https://`. The scanner displays the HTTP status, findings, and recommendations.

On Windows, you can open Command Prompt in the project folder by typing `cmd` in File Explorer's address bar and pressing Enter. Do not type the terminal prompt itself (such as `C:\Users\YourName>`).

### Create an HTML report

```sh
python scanner.py https://your-authorized-site.example --html report.html
```

Open `report.html` in your browser. The file is a standalone report, so you can view it offline. The usual terminal output still appears.

### Include the TLS certificate check

```sh
python scanner.py https://your-authorized-site.example --tls --html report.html
```

The optional TLS check opens another direct connection to the final HTTPS endpoint. It flags certificates expiring within 30 days, with higher severity within seven days. This is a point-in-time check; it does not enumerate all supported protocols and ciphers or check revocation. It may not work if your network requires an HTTP proxy. An error or partial result means that part of the review is incomplete; it is not, by itself, proof of a vulnerability. If the final URL is HTTP, the TLS check is skipped. Any requested TLS check with a status other than `ok` returns exit code `2`; the scanner still prints and saves the available report. The initial HTTPS request also validates the certificate and can fail before a report is created.

### Export JSON

```sh
python scanner.py https://your-authorized-site.example --json > report.json
```

This writes machine-readable results to `report.json`. Review reports before sharing them: URLs, paths, or findings can contain information about your site. Cookie values and URL query strings are omitted from reports.

### Set a timeout

```sh
python scanner.py https://your-authorized-site.example --timeout 5
```

The timeout is in seconds and defaults to 10.

### Use a severity threshold

```sh
python scanner.py https://your-authorized-site.example --fail-on medium
```

A completed scan normally returns exit code `0`, including when findings are present. With `--fail-on`, it returns `1` if at least one finding meets or exceeds the chosen severity (`high`, `medium`, or `low`). Input, network, and report-writing errors, or an incomplete requested TLS check, return `2`. This can be useful in scripts or CI. Always review findings in context before using them as a release gate.

Run `python scanner.py --help` to see all options. Options can be combined, for example:

```sh
python scanner.py https://your-authorized-site.example --timeout 5 --html report.html --fail-on high
```

## Try it locally

Start a basic web server in one terminal:

```sh
python -m http.server 8000 --bind 127.0.0.1
```

In another terminal, open the project folder and run:

```sh
python scanner.py http://127.0.0.1:8000 --html local-report.html
```

The basic server does not set most security headers, so the report should contain recommendations. Press `Ctrl+C` in the first terminal to stop the server.

Sample HTML and JSON reports are available in `examples/`. They use fictional response headers and do not come from a live scan.

## Run the tests

```sh
python -m unittest discover -s tests -v
```

## Scope and limitations

The scanner inspects the final response to one requested URL. It follows redirects only to the same hostname using HTTP or HTTPS. It does not crawl the website, scan other hosts, test authentication, or replace a security assessment. Findings reflect only the observed response and can vary by page, user, or server configuration. A successful HTTP response or an empty report does not guarantee that a site is secure.

For a more comprehensive methodology, consult the [OWASP Web Security Testing Guide](https://owasp.org/projects/web-security-testing-guide/) and the [OWASP Application Security Verification Standard](https://asvs.owasp.org/). Apply them according to your scope and authorization.

## Ideas for extending the project

- Compare reports over time to spot configuration changes.
- Add support for a list of explicitly authorized URLs.
- Add checks for more security headers and cookie configuration patterns.
