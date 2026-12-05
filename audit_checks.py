"""Optional, narrowly scoped TLS connection inspection.

The certificate is validated using Python's default trust store and hostname
verification. This checks one negotiated connection, not every supported TLS
version or cipher, certificate revocation, or an entire deployment.
"""

import math
import socket
import ssl
import time
from urllib.parse import urlsplit


def check_tls(url, timeout=10):
    """Inspect one direct TLS connection to an HTTPS URL's host and port.

    Return status ``ok``, ``partial``, ``skipped``, or ``error`` and a findings
    list. An error means the check could not be completed, not necessarily that
    the target is vulnerable. Never include a URL path, query, or cookie.
    """
    try:
        parts = urlsplit(url)
        port = parts.port
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise ValueError("URL must include an HTTP(S) scheme and hostname")
        if parts.username is not None or parts.password is not None:
            raise ValueError("URLs containing credentials are not supported")
    except ValueError as exc:
        raise ValueError(f"Invalid URL: {exc}") from exc
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Timeout must be a finite number greater than zero")

    if parts.scheme.lower() == "http":
        return {"status": "skipped", "reason": "The final URL uses HTTP; there is no TLS connection to inspect.", "findings": []}

    hostname = parts.hostname
    port = 443 if port is None else port
    result = {"status": "ok", "hostname": hostname, "port": port, "findings": []}
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=hostname) as connection:
                certificate = connection.getpeercert()
                result["version"] = connection.version()
                cipher = connection.cipher()
                result["cipher"] = cipher[0] if cipher else None
    except (OSError, ssl.SSLError) as exc:
        result.update(status="error", reason=f"TLS connection or certificate validation failed: {exc}")
        return result

    expiration = certificate.get("notAfter") if certificate else None
    if not expiration:
        result.update(status="partial", reason="The peer certificate expiry was unavailable.")
        return result
    result["certificate_expires"] = expiration
    try:
        seconds_remaining = ssl.cert_time_to_seconds(expiration) - time.time()
    except (ValueError, OverflowError):
        result.update(status="partial", reason="The peer certificate expiry could not be interpreted.")
        return result
    result["days_remaining"] = math.ceil(seconds_remaining / 86400)
    if seconds_remaining <= 30 * 86400:
        urgency = "high" if seconds_remaining <= 7 * 86400 else "medium"
        result["findings"].append({
            "severity": urgency,
            "title": "TLS certificate nearing expiration",
            "details": f"The validated certificate expires in approximately {max(result['days_remaining'], 0)} day(s).",
            "recommendation": "Renew the certificate before it expires and verify the renewal process.",
        })
    if result["version"] in ("TLSv1", "TLSv1.1"):
        result["findings"].append({
            "severity": "medium",
            "title": "Legacy TLS version negotiated",
            "details": f"This connection negotiated {result['version']}.",
            "recommendation": "Review the server's TLS configuration and prefer current protocol versions.",
        })
    return result
