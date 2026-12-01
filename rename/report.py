"""report.html: the run in one self-contained page (no external files), light and dark."""
import os
import time
from html import escape

from funcs import duration
from log import mask
from model import NOCHANGE, RENAMED, WOULD

COLUMNS = ('IP', 'Domain', 'Type', 'Hostname', 'Object name', 'SIC DN', 'SIC', 'IKE certificate', 'Policy',
           'Policy install', 'Status', 'Message')


def cells(r):
    def arrow(a, b):
        return a if a == b or not b else f'{a} -> {b}'
    return (r.ip or r.lookup_name, r.domain or '(server)', r.kind, arrow(r.old_hostname, r.new_hostname),
            arrow(r.old_name or r.lookup_name, r.sic_name), arrow(r.old_sic_dn, r.new_sic_dn), r.sic_status,
            arrow(r.old_ike_dn, r.new_ike_dn), r.policy_package, r.policy_install, r.status, r.message)


def css_class(status):
    return 'ok' if status in (RENAMED, NOCHANGE, WOULD) else 'warn' if status == 'over limit' else 'bad'


def write_html(path, rows, mode, server, started, notes=()):
    """rows: [Row]; mode: 'preview' or 'apply'."""
    problems = [r for r in rows if r.problem]
    warns = [(r, w) for r in rows for w in r.warnings]
    body = []
    for r in rows:
        tds = ''.join(f'<td>{escape(mask(str(c)))}</td>' for c in cells(r))
        body.append(f'<tr class="{css_class(r.status)}">{tds}</tr>')
    counts = {}
    for r in rows:
        counts[r.status or '?'] = counts.get(r.status or '?', 0) + 1
    chips = ' '.join(f'<span class="chip {css_class(s)}">{escape(s)}: {n}</span>' for s, n in sorted(counts.items()))
    page = TEMPLATE.format(
        mode=('PREVIEW: nothing was changed' if mode == 'preview' else 'APPLY: changes were made'),
        server=escape(server or ''), stamp=time.strftime('%Y-%m-%d %H:%M', time.localtime(started)),
        took=duration(time.time() - started), chips=chips,
        head=''.join(f'<th>{c}</th>' for c in COLUMNS), body=''.join(body) or '<tr><td colspan="12">no rows</td></tr>',
        problems=''.join(f'<li><b>{escape(r.ip)}</b> {escape(r.old_name)}: {escape(mask(r.message))}</li>' for r in problems)
        or '<li>none</li>',
        warnings=''.join(f'<li><b>{escape(r.ip)}</b> {escape(r.old_name)}: {escape(mask(w))}</li>' for r, w in warns)
        or '<li>none</li>',
        notes=''.join(f'<p class="meta">{escape(mask(n))}</p>' for n in notes),
        outdir=escape(os.path.dirname(path)))
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(page)


TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>rename report</title>
<style>
:root {{ --bg:#f6f7f9; --panel:#fff; --text:#1d2330; --muted:#667085; --line:#e3e6eb; --head:#eef1f5;
  --ok:#067647; --warn:#b54708; --bad:#b42318; --badbg:#fde8e7; --warnbg:#fff4e5; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#12151b; --panel:#1a1e26; --text:#e4e7ec; --muted:#98a2b3;
  --line:#2b313c; --head:#222833; --ok:#47cd89; --warn:#fdb022; --bad:#f97066; --badbg:#3a1d1b; --warnbg:#2f2615; }} }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--text); font:13px/1.4 system-ui,"Segoe UI",Roboto,sans-serif; }}
header {{ padding:14px 16px 6px; }}
h1 {{ font-size:17px; margin:0 0 4px; }}
h2 {{ font-size:14px; margin:18px 16px 6px; }}
.meta {{ color:var(--muted); margin:2px 16px; }}
.chip {{ display:inline-block; padding:2px 8px; border-radius:10px; border:1px solid var(--line); margin-right:4px; }}
.chip.ok {{ color:var(--ok); }} .chip.warn {{ color:var(--warn); }} .chip.bad {{ color:var(--bad); }}
.wrap {{ padding:0 16px; overflow-x:auto; }}
table {{ border-collapse:collapse; background:var(--panel); width:100%; }}
th, td {{ text-align:left; padding:5px 8px; border:1px solid var(--line); vertical-align:top; }}
th {{ background:var(--head); white-space:nowrap; }}
tr.bad td {{ background:var(--badbg); }} tr.warn td {{ background:var(--warnbg); }}
ul {{ margin:4px 16px; padding-left:20px; }}
</style>
</head>
<body>
<header><h1>rename: {mode}</h1>
<div class="meta">{server}, started {stamp}, run time {took}</div>
<div class="meta">{chips}</div></header>
{notes}
<h2>Rows</h2>
<div class="wrap"><table><tr>{head}</tr>{body}</table></div>
<h2>Failures</h2><ul>{problems}</ul>
<h2>Warnings</h2><ul>{warnings}</ul>
<p class="meta">Files: {outdir}</p>
</body>
</html>
"""
