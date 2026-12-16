"""One static, self-contained view of the current run. No raw event data."""

from html import escape

from .models import Severity
from .outputs import Reporter

RULES = {
    "NET-DHCP-001": "Unlisted DHCP server",
    "NET-DHCP-002": "Ambiguous DHCP reply",
    "NET-ICMP-001": "ICMP echo request burst",
    "NET-ASSET-001": "Device inventory mismatch",
    "NET-ARP-001": "MAC address change",
    "NET-ARP-002": "ARP reply burst",
    "NET-ARP-003": "MAC address mismatch",
    "NET-SCAN-001": "Multiple destination ports",
    "NET-SCAN-002": "Multiple destination hosts",
    "NET-DNS-001": "Long DNS label",
    "NET-DNS-002": "High DNS label entropy",
    "NET-DNS-003": "NXDOMAIN burst",
    "NET-DNS-004": "Possible DNS tunnel",
}


ROLES = {
    "printer": "printer",
    "laptop": "laptop",
    "server": "server",
    "workstation": "workstation",
    "router": "router",
    "sensor": "sensor",
}
BINDINGS = {
    "match": "IP and MAC addresses match",
    "conflict": "MAC address differs",
    "ip_only": "IP address only",
}
TIPS = {
    "NET-DHCP-001": "Check the server identifier against the list for this segment. The relay address may differ.",
    "NET-DHCP-002": "Check that the record is complete and contains exactly one valid server identifier.",
    "NET-ICMP-001": "Compare the timing with scheduled health checks and typical traffic levels.",
    "NET-ASSET-001": "Check for hardware changes or address reassignment. The role describes the expected device.",
}


def incident_cards(report: Reporter) -> str:
    cards = []
    groups = sorted(
        report.incidents.items.values(),
        key=lambda g: (-list(Severity).index(Severity(g.severity)), g.number),
    )
    for group in groups:
        parts = []
        if group.role in ROLES:
            parts.append(
                f"Expected device · {ROLES[group.role]} · {BINDINGS.get(group.binding or '', 'role from inventory')}"
            )
        if group.target_role in ROLES:
            parts.append("Target inferred from IP · " + ROLES[group.target_role])
        if group.message_type:
            parts.append("DHCP reply · " + group.message_type)
        if group.threshold:
            parts.append(f"Threshold · {group.threshold} requests in {group.seconds:g} s")
        first = group.first.replace("T", " ").removesuffix("Z")
        last = group.last.replace("T", " ").removesuffix("Z")
        time = first if last == first else first + " — " + last
        rid = group.rule
        notes = escape(" · ".join(parts))
        tip = TIPS.get(
            rid, "Use the group ID and event time to find the matching entries in the local log."
        )
        cards.append(f"""<article class="incident"><div class="line"><span class="badge {escape(group.severity)}">{escape(group.severity)}</span>
        <span>#{group.number:03d} · {escape(rid)}</span><b>× {group.hits}</b></div>
        <h3>{escape(RULES.get(rid, "Observation"))}</h3>
        <time>{escape(time)} UTC</time><div class="notes">{notes}</div>
        <p>{escape(tip)}</p></article>""")
    return "".join(cards) or "<p>No alerts were recorded during this run.</p>"


def render_dashboard(report: Reporter, *, synthetic: bool = False) -> str:
    total = report.counts.total()
    urgent = report.levels[Severity.HIGH] + report.levels[Severity.CRITICAL]

    def bar(label: str, count: int, level: str = "rule") -> str:
        width = 100 * count / max(1, total)
        return (
            f'<div class="row"><span>{escape(label)}</span><b>{count}</b>'
            f'<div class="track"><div class="{level}" style="width:{width:.2f}%">'
            "</div></div></div>"
        )

    levels = "".join(bar(s.value, report.levels[s], s.value) for s in reversed(list(Severity)))
    rules = "".join(
        bar(f"{rule} · {RULES.get(rule, rule)}", count)
        for rule, count in sorted(report.counts.items(), key=lambda item: (-item[1], item[0]))
    )
    title = "Synthetic demo" if synthetic else "Analysis summary"
    overflow = report.incidents.overflow
    more = (
        f"<p>Alerts outside the groups shown above · {overflow}. See the local JSONL log.</p>"
        if overflow
        else ""
    )
    rotated = sum(getattr(log, "rotations", 0) for log in (report.stream, report.siem))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetGuard · {title}</title>
<style>
*{{box-sizing:border-box}} body{{margin:0;background:#0b141f;color:#f0f6ff;
font:16px/1.5 system-ui,sans-serif}}main{{max-width:1100px;margin:auto;padding:5vw 4vw}}
header{{color:#63dfcd;letter-spacing:.15em;font-weight:700}}h1{{font-size:clamp(26px,4vw,40px)}}
.stats,.charts{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}}
.charts{{margin:20px 0;grid-template-columns:2fr 3fr;align-items:start}}
article,section{{border:1px solid #293d51;border-radius:16px;padding:20px;background:#121f2e}}
article,p{{color:#b4c6da}}strong{{display:block;font-size:32px;color:#fff}}
article:last-child strong{{color:#ffa375}}h2{{margin:0 0 18px;font-size:19px}}
.row{{display:grid;grid-template-columns:1fr auto;gap:7px;margin:16px 0;font-size:14px}}
.track{{grid-column:1/-1;background:#27384a;border-radius:5px;overflow:hidden}}
.track div{{height:8px;background:#5bd8c2}}.track .CRITICAL{{background:#ff617e}}
.track .HIGH{{background:#ffa375}}.track .MEDIUM{{background:#e2c565}}.track .LOW{{background:#76adff}}
@media(max-width:720px){{.stats{{grid-template-columns:1fr 1fr}}.charts{{grid-template-columns:1fr}}
section,article{{padding:14px}}article{{font-size:14px}}}}
.line{{display:flex;align-items:center;gap:10px;font-size:13px;flex-wrap:wrap}}
.line b{{margin-left:auto;color:white}}.badge{{font-weight:700;color:#9ebde1}}
.badge.HIGH,.badge.CRITICAL{{color:#ffac78}}.badge.MEDIUM{{color:#eed26b}}
.incidents{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,390px),1fr));gap:14px}}
.incident{{overflow-wrap:anywhere}}.incident h3{{color:white;margin:14px 0 4px;font-size:20px}}
.incident p{{margin:12px 0 0;padding-top:12px;border-top:1px solid #293d51}}
time,.meta{{font-size:13px;color:#a6bace;overflow-wrap:anywhere}}
.notes{{color:#70e1cc;margin-top:12px}}.meta{{margin-bottom:20px}}h2.review{{margin-top:30px}}
</style></head><body><main><header>NETGUARD / OFFLINE</header><h1>{title}</h1>
<div class="meta">Profile · {escape(report.profile)} · Log rotations · {rotated} · Run ID · {escape(report.run_id)}</div>
<div class="stats"><article>Processed<strong>{report.processed}</strong></article>
<article>Read errors<strong>{report.errors}</strong></article>
<article>Alerts<strong>{total}</strong></article>
<article>HIGH + CRITICAL<strong>{urgent}</strong></article></div>
<div class="charts"><section><h2>Alerts by severity</h2>{levels}</section>
<section><h2>Alerts by rule</h2>{rules or "No rules triggered"}</section></div>
<p>Each bar shows a share of all alerts in this run. One event can trigger several alerts.
Review high-severity alerts before drawing conclusions.</p>
<h2 class="review">Alert groups · {len(report.incidents.items)}</h2>
<p>Times are in UTC. Each group number matches the incident_id in the log for this run.
Verify roles inferred from IP addresses. This report omits addresses and packet contents.</p>
<div class="incidents">{incident_cards(report)}</div>{more}
</main></body></html>"""
