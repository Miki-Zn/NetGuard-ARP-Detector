"""One static, self-contained view of the current run. No raw event data."""

from html import escape

from .models import Severity
from .outputs import Reporter

RULES = {
    "NET-ARP-001": "Смена MAC-адреса",
    "NET-ARP-002": "Всплеск ответов ARP",
    "NET-ARP-003": "Несовпадение MAC",
    "NET-SCAN-001": "Много портов",
    "NET-SCAN-002": "Много узлов",
    "NET-DNS-001": "Длинная метка",
    "NET-DNS-002": "Высокая энтропия",
    "NET-DNS-003": "Всплеск NXDOMAIN",
    "NET-DNS-004": "Возможный DNS-туннель",
}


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
    title = "Синтетический пример" if synthetic else "Итоги анализа"
    return f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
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
</style></head><body><main><header>NETGUARD / OFFLINE</header><h1>{title}</h1>
<div class="stats"><article>Обработано<strong>{report.processed}</strong></article>
<article>Ошибки чтения<strong>{report.errors}</strong></article>
<article>Сигналы<strong>{total}</strong></article>
<article>HIGH + CRITICAL<strong>{urgent}</strong></article></div>
<div class="charts"><section><h2>По важности</h2>{levels}</section>
<section><h2>По правилам</h2>{rules or "Нет активных правил"}</section></div>
<p>Длина полосы — доля от всех сигналов за один запуск. Одно событие может вызвать
несколько сигналов. Высокая важность требует проверки, но не доказывает инцидент.</p>
</main></body></html>"""
