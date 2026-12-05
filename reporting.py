"""Offline HTML reports for the passive web security scanner."""

from html import escape


_SEVERITIES = ("high", "medium", "low", "info", "other")


def severity_summary(result):
    """Count findings by severity without modifying the scan result."""
    counts = dict.fromkeys(_SEVERITIES, 0)
    for finding in result.get("findings", []):
        level = str(finding.get("severity", "")).lower()
        counts[level if level in counts else "other"] += 1
    return counts


def _text(value):
    return escape(str(value), quote=True)


def render_html(result):
    """Render one scan as a standalone report, escaping all dynamic content."""
    counts = severity_summary(result)
    findings = result.get("findings", [])
    count_cards = "".join(
        f'<div class="stat {level}"><span>{_text(level.title())}</span>'
        f'<strong>{counts[level]}</strong></div>'
        for level in _SEVERITIES if level != "other" or counts[level]
    )
    sections = []
    for index, finding in enumerate(findings, 1):
        severity = str(finding.get("severity", "other")).lower()
        css_class = severity if severity in _SEVERITIES else "other"
        sections.append(
            f'<article class="finding"><div class="finding-top">'
            f'<span class="tag {css_class}">{_text(severity.upper())}</span>'
            f'<span class="number">#{index:02d}</span></div>'
            f'<h3>{_text(finding.get("title", "Finding"))}</h3>'
            f'<p>{_text(finding.get("details", ""))}</p>'
            f'<div class="recommendation"><b>Recommendation</b>'
            f'<p>{_text(finding.get("recommendation", ""))}</p></div></article>'
        )
    finding_html = "\n".join(sections) or (
        '<div class="empty">No findings were reported by the checks performed. '
        'This does not establish that the site is secure.</div>'
    )
    url = _text(result.get("url", "Unknown"))
    final_url = _text(result.get("final_url", result.get("url", "Unknown")))
    status = _text(result.get("status", "Unknown"))
    total = len(findings)
    tls = result.get("tls")
    if tls is None:
        tls_details = '<p>TLS certificate inspection was not requested.</p>'
    else:
        tls_details = '<div class="meta">' + ''.join(
            f'<div><span class="label">{_text(label)}</span>{_text(tls[key])}</div>'
            for key, label in (("status", "TLS check"), ("reason", "Check detail"),
                               ("version", "Negotiated protocol"), ("cipher", "Negotiated cipher"),
                               ("certificate_expires", "Certificate expires"), ("days_remaining", "Days remaining"))
            if tls.get(key) is not None
        ) + '</div>'
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Web Security Scan Report</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#f4f7fb;color:#18243a;font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}}
header{{background:#101c36;color:white;padding:48px 24px 68px}}.wrap{{max-width:1060px;margin:auto}}
.eyebrow{{font-size:12px;font-weight:700;letter-spacing:.14em;color:#91baff;text-transform:uppercase}}
h1{{font-size:clamp(28px,5vw,40px);line-height:1.1;margin:10px 0}}header p{{color:#c5d2e7;margin:0;overflow-wrap:anywhere}}
main{{max-width:1060px;margin:-39px auto 0;padding:0 24px 48px}}.panel,.finding,.empty{{background:white;border:1px solid #e0e7f0;border-radius:14px;box-shadow:0 6px 25px #1d355710}}
.panel{{padding:22px;margin-bottom:24px}}.meta{{display:flex;flex-wrap:wrap;gap:24px;margin-bottom:20px}}.meta div{{min-width:140px;flex:1;overflow-wrap:anywhere}}
.label{{display:block;color:#65748b;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.06em}}.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:10px}}
.stat{{background:#f5f7fb;border-radius:10px;padding:12px 15px;display:flex;justify-content:space-between;align-items:center;text-transform:capitalize;color:#526176}}
.stat strong{{font-size:22px;color:#18243a}}.stat.high strong{{color:#bd3443}}.stat.medium strong{{color:#ad6600}}.stat.low strong{{color:#285db9}}
.heading{{display:flex;align-items:baseline;justify-content:space-between;gap:12px}}h2{{font-size:21px;margin:0 0 14px}}.muted{{color:#697990}}
.findings{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:14px}}.finding{{padding:20px;overflow-wrap:anywhere}}
.finding-top{{display:flex;justify-content:space-between;align-items:center}}.number{{color:#98a5b7;font-size:12px;font-weight:700}}.tag{{font-size:11px;letter-spacing:.06em;font-weight:800;border-radius:99px;padding:4px 9px;background:#eef1f5;color:#536176}}
.tag.high{{background:#fff0f0;color:#a62d3d}}.tag.medium{{background:#fff5df;color:#865200}}.tag.low{{background:#eaf1ff;color:#2859aa}}
h3{{font-size:17px;line-height:1.3;margin:13px 0 7px}}.finding p{{margin:0;color:#536176}}.recommendation{{margin-top:15px;padding-top:14px;border-top:1px solid #edf0f5}}
.recommendation b{{display:block;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:#526176;margin-bottom:4px}}.empty{{padding:20px;color:#536176}}
footer{{color:#6b7890;margin-top:25px;font-size:13px}}
@media print{{body{{background:white}}header{{padding:20px;color:#18243a;background:white}}header p,.eyebrow{{color:#526176}}main{{margin:0;padding:0}}.panel,.finding{{box-shadow:none;break-inside:avoid}}}}
</style></head><body><header><div class="wrap"><div class="eyebrow">Passive configuration review</div><h1>Web Security Scan Report</h1><p>{url}</p></div></header>
<main><section class="panel" aria-label="Scan summary"><div class="meta">
<div><span class="label">Final URL</span>{final_url}</div><div><span class="label">HTTP status</span>{status}</div><div><span class="label">Total findings</span>{total}</div></div>
<div class="stats">{count_cards}</div></section>
<section class="panel" aria-label="TLS inspection"><h2>TLS inspection</h2>{tls_details}<span class="muted">This examines one connection; it does not enumerate all server configurations.</span></section>
<div class="heading"><h2>Findings &amp; recommendations</h2><span class="muted">{total} total</span></div>
<section class="findings">{finding_html}</section>
<footer>This report reviews selected response configuration settings. It is not a complete security assessment; verify findings in the context of the application.</footer></main></body></html>'''
