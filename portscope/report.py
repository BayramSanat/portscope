"""Output formats: coloured terminal table, JSON, CSV and a standalone HTML report."""

import csv
import html
import io
import json
from dataclasses import asdict

from . import __version__
from .services import SEVERITY_ORDER

COLORS = {
    "critical": "\033[1;97;41m", "high": "\033[1;91m", "medium": "\033[93m",
    "low": "\033[96m", "info": "\033[90m",
    "bold": "\033[1m", "dim": "\033[2m", "green": "\033[92m", "reset": "\033[0m",
}


class Painter:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def __call__(self, text, style):
        if not self.enabled:
            return str(text)
        return f"{COLORS[style]}{text}{COLORS['reset']}"


def render_terminal(report, color=True, show_closed_hosts=False) -> str:
    c = Painter(color)
    out = []
    for host in report.hosts:
        if not host.open_ports and not show_closed_hosts:
            continue
        name = f" ({host.hostname})" if host.hostname and host.hostname != host.ip else ""
        stats = f"{len(host.open_ports)} open | {host.closed} closed | {host.filtered} filtered"
        out.append("")
        out.append(c(f"▸ {host.ip}{name}", "bold") + "  " + c(stats, "dim"))
        if not host.open_ports:
            out.append(c("  no open ports", "dim"))
            continue
        out.append(c(f"  {'PORT':<10}{'SERVICE':<15}DETAILS", "dim"))
        for p in host.open_ports:
            port = c(f"{str(p.port) + '/tcp':<10}", "green")
            out.append(f"  {port}{p.service:<15}{p.banner}")
            for f in p.findings:
                tag = c(f"[{f.severity.upper()}]", f.severity)
                out.append(f"  {'':<10}{'':<2}{tag} {f.message}")
    return "\n".join(out)


def render_summary(report, color=True) -> str:
    c = Painter(color)
    up = sum(1 for h in report.hosts if h.open_ports)
    opened = sum(len(h.open_ports) for h in report.hosts)
    counts = report.severity_counts()
    sev = "  ".join(c(f"{counts[s]} {s}", s) for s in SEVERITY_ORDER if counts[s])
    line = (f"Scanned {len(report.hosts)} host(s) × {report.ports_scanned} port(s) "
            f"in {report.duration:.2f}s - {up} host(s) with {opened} open port(s)")
    return "\n" + c(line, "bold") + (f"\nFindings: {sev}" if sev else "\nFindings: none")


def to_json(report) -> str:
    data = asdict(report)
    data["tool"] = f"portscope {__version__}"
    data["summary"] = report.severity_counts()
    return json.dumps(data, indent=2, ensure_ascii=False)


def to_csv(report) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ip", "hostname", "port", "service", "banner", "severity", "finding"])
    for host in report.hosts:
        for p in host.open_ports:
            rows = p.findings or [None]
            for f in rows:
                writer.writerow([host.ip, host.hostname, p.port, p.service, p.banner,
                                 f.severity if f else "", f.message if f else ""])
    return buf.getvalue()


def to_html(report) -> str:
    e = html.escape
    counts = report.severity_counts()
    up = sum(1 for h in report.hosts if h.open_ports)
    opened = sum(len(h.open_ports) for h in report.hosts)

    cards = "".join(
        f'<div class="card sev-{s}"><b>{counts[s]}</b><span>{s}</span></div>'
        for s in SEVERITY_ORDER
    )
    sections = []
    for host in report.hosts:
        if not host.open_ports:
            continue
        name = f' <small>{e(host.hostname)}</small>' if host.hostname and host.hostname != host.ip else ""
        rows = []
        for p in host.open_ports:
            badges = "".join(
                f'<li><span class="badge sev-{f.severity}">{f.severity}</span>{e(f.message)}</li>'
                for f in p.findings
            )
            tls = ""
            if p.tls:
                bits = [p.tls.get("version", ""), p.tls.get("cipher", "")]
                if p.tls.get("subject"):
                    bits.append("CN=" + p.tls["subject"])
                if "days_left" in p.tls:
                    bits.append(f"{p.tls['days_left']} days left")
                tls = f'<div class="tls">{e(" | ".join(b for b in bits if b))}</div>'
            rows.append(
                f"<tr><td class='port'>{p.port}/tcp</td><td>{e(p.service)}</td>"
                f"<td><code>{e(p.banner) or '-'}</code>{tls}"
                f"{'<ul>' + badges + '</ul>' if badges else ''}</td></tr>"
            )
        sections.append(
            f"<section><h2>{e(host.ip)}{name}</h2>"
            f"<p class='muted'>{len(host.open_ports)} open | {host.closed} closed | {host.filtered} filtered</p>"
            f"<table><thead><tr><th>Port</th><th>Service</th><th>Details &amp; findings</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></section>"
        )
    body = "".join(sections) or "<p class='muted'>No open ports found.</p>"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>portscope report - {e(report.started)}</title>
<style>
:root{{--bg:#0d1117;--panel:#161b22;--line:#30363d;--text:#e6edf3;--muted:#8b949e;--accent:#3fb950;
--critical:#ff4d4f;--high:#f85149;--medium:#d29922;--low:#58a6ff;--info:#8b949e}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);
font:15px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}}
main{{max-width:1100px;margin:0 auto;padding:40px 20px}}
h1{{margin:0;font-size:28px}}h1 span{{color:var(--accent)}}h2{{margin:0 0 4px;font-size:19px}}
h2 small{{color:var(--muted);font-weight:400}}.muted{{color:var(--muted);margin:0 0 12px}}
.cards{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:24px 0 32px}}
.card{{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--c);
border-radius:10px;padding:14px 16px}}.card b{{display:block;font-size:26px}}
.card span{{color:var(--muted);text-transform:capitalize}}
section{{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:20px;margin-bottom:20px}}
table{{width:100%;border-collapse:collapse}}th,td{{text-align:left;padding:10px 8px;
border-top:1px solid var(--line);vertical-align:top}}th{{color:var(--muted);font-weight:500;font-size:13px}}
.port{{color:var(--accent);font-family:ui-monospace,Consolas,monospace;white-space:nowrap}}
code{{font-family:ui-monospace,Consolas,monospace;font-size:13px;color:#c9d1d9;word-break:break-word}}
.tls{{color:var(--muted);font-size:12px;margin-top:4px}}
ul{{list-style:none;margin:8px 0 0;padding:0}}li{{margin:4px 0;font-size:14px}}
.badge{{display:inline-block;min-width:64px;text-align:center;border-radius:999px;padding:1px 8px;
margin-right:8px;font-size:11px;font-weight:700;text-transform:uppercase;color:#0d1117;background:var(--c)}}
.sev-critical{{--c:var(--critical)}}.sev-high{{--c:var(--high)}}.sev-medium{{--c:var(--medium)}}
.sev-low{{--c:var(--low)}}.sev-info{{--c:var(--info)}}
footer{{color:var(--muted);font-size:13px;margin-top:32px}}
@media(max-width:700px){{.cards{{grid-template-columns:repeat(2,1fr)}}}}
</style></head><body><main>
<h1><span>❯</span> portscope report</h1>
<p class="muted">{e(report.started)} | {len(report.hosts)} host(s) × {report.ports_scanned} port(s)
| {report.duration:.2f}s | {up} host(s) with {opened} open port(s)</p>
<div class="cards">{cards}</div>
{body}
<footer>Generated by portscope {__version__}. Only scan systems you own or are authorized to test.</footer>
</main></body></html>
"""


def write(report, path: str) -> None:
    lower = path.lower()
    if lower.endswith(".json"):
        content = to_json(report)
    elif lower.endswith(".csv"):
        content = to_csv(report)
    elif lower.endswith((".html", ".htm")):
        content = to_html(report)
    else:
        raise ValueError("output file must end with .json, .csv or .html")
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(content)
