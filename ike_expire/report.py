"""The run's files: ike_expire.html (every certificate, a filter, links to the downloads),
ike_expire.csv (for Excel) and ike_expire.pdf (printable), all soonest expiry first."""
import csv
import html
import json

from certs import counts
from pdf import Pdf
from version import BUILD

HTML, CSV, PDF = 'ike_expire.html', 'ike_expire.csv', 'ike_expire.pdf'
COLUMNS = ('status', 'gateway', 'domain', 'cma', 'not_after', 'days_left', 'not_before', 'serial', 'subject')


def write_csv(path, rows):
    with open(path, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)


# ---------------------------------------------------------------- PDF

PDF_COLS = (                        # (key, title, characters, right-aligned)
    ('status', 'Status', 9, False), ('gateway', 'Gateway', 26, False), ('domain', 'Domain', 18, False),
    ('cma', 'CMA', 14, False), ('not_after', 'Expires', 16, False), ('days_left', 'Days', 6, True),
    ('not_before', 'Issued', 16, False), ('serial', 'Serial', 8, False), ('subject', 'Subject', 31, False),
)
PDF_COLORS = {'expired': (0.62, 0.05, 0.05), 'critical': (0.82, 0.13, 0.13),
              'expiring': (0.72, 0.43, 0.0), 'ok': (0.09, 0.45, 0.2)}
GREY = (0.42, 0.45, 0.5)


def fit(s, n):
    s = str(s)
    return s if len(s) <= n else s[:n - 1] + '…'


def wrap(text, n):
    """Lines of at most n characters, broken at spaces where possible."""
    lines, cur = [], ''
    for word in text.split(' '):
        while len(word) > n:
            if cur:
                lines.append(cur)
                cur = ''
            lines.append(word[:n])
            word = word[n:]
        if cur and len(cur) + 1 + len(word) > n:
            lines.append(cur)
            cur = word
        else:
            cur = f'{cur} {word}' if cur else word
    if cur:
        lines.append(cur)
    return lines


def write_pdf(path, rows, checked, failed, server, stamp, warn_days, alert_days):
    doc = Pdf(title=f'IKE Certificate Expiration - {server}')
    W, H, M = doc.width, doc.height, 36
    size, row_h = 7.5, 11
    cw = size * 0.6                     # Courier: every character 0.6 em wide
    c = counts(rows)

    def header(y):
        doc.rect(M, y - 3, W - 2 * M, row_h, (0.88, 0.9, 0.93))
        x = M + 3
        for key, title, n, right in PDF_COLS:
            doc.text(x + (n - len(title)) * cw if right else x, y, title, 'CB', size)
            x += (n + 2) * cw
        return y - row_h

    doc.page()
    y = H - M - 14
    doc.text(M, y, f'IKE Certificate Expiration - {server}', 'HB', 15)
    y -= 16
    doc.text(M, y, f'Generated {stamp}  |  Build {BUILD}  |  {len(rows)} valid IKE certificate(s) from {len(checked)} CA(s)  |  '
                   f'{c["expired"]} expired, {c["critical"]} within {warn_days} days, '
                   f'{c["expiring"]} within {alert_days} days', 'H', 9, GREY)
    if failed:
        for line in wrap('Not checked: ' + '; '.join(failed), 175)[:6]:
            y -= 12
            doc.text(M, y, line, 'H', 8, PDF_COLORS['critical'])
    y -= 22
    if not rows:
        doc.text(M, y, 'No valid IKE certificates found.', 'H', 10, GREY)
    else:
        y = header(y)
        for i, r in enumerate(rows):
            if y < M + 14:
                doc.page()
                y = header(H - M - 8)
            if i % 2:
                doc.rect(M, y - 3, W - 2 * M, row_h, (0.965, 0.97, 0.98))
            x = M + 3
            for key, _, n, right in PDF_COLS:
                v = fit(r[key], n)
                color = PDF_COLORS[r['status']] if key in ('status', 'days_left') else (0.1, 0.12, 0.16)
                font = 'CB' if key == 'status' else 'C'
                doc.text(x + (n - len(v)) * cw if right else x, y, v, font, size, color)
                x += (n + 2) * cw
            y -= row_h
    total = len(doc.pages)
    for i in range(total):              # footer on every page
        doc.goto(i)
        doc.line(M, M - 8, W - M, M - 8)
        doc.text(M, M - 20, f'ike_expire | {server} | {PDF}', 'H', 7.5, GREY)
        label = f'Page {i + 1} of {total}'
        doc.text(W - M - len(label) * 7.5 * 0.6, M - 20, label, 'C', 7.5, GREY)
    doc.save(path)


# ---------------------------------------------------------------- HTML

def write_html(path, rows, checked, failed, server, stamp, downloads, warn_days, alert_days):
    data = {'rows': rows, 'checked': checked, 'failed': failed, 'downloads': downloads,
            'alert': alert_days, 'warn': warn_days}
    blob = json.dumps(data, separators=(',', ':')).replace('</', '<\\/')
    page = (TEMPLATE.replace('__DATA__', blob)
            .replace('__SERVER__', html.escape(server or ''))
            .replace('__STAMP__', stamp)
            .replace('__BUILD__', BUILD))
    with open(path, 'w', encoding='utf-8') as f:
        f.write(page)


TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="darkreader-lock"><!-- own light/dark themes: keep Dark Reader from repainting -->
<title>IKE Certificate Expiration &middot; __SERVER__</title>
<script>
// theme before first paint: 'light' / 'dark' pin it, anything else follows the OS
try { const t = localStorage.getItem('ike_expire-theme');
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t; } catch (e) {}
</script>
<style>
:root { color-scheme: light dark; }
:root[data-theme="light"] { color-scheme: light; }
:root[data-theme="dark"] { color-scheme: dark; }
:root {
  --bg: #f6f7f9; --panel: #ffffff; --text: #1d2330; --muted: #667085; --line: #e3e6eb;
  --head: #eef1f5; --accent: #2f6fde; --chip: #eef1f5;
  --expired: #9f1239; --critical: #d92d20; --expiring: #b54708; --ok: #067647;
  --expired-bg: #fde7ec; --critical-bg: #fef0ef; --expiring-bg: #fff6e5;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg: #12151b; --panel: #1a1e26; --text: #e4e7ec; --muted: #98a2b3; --line: #2b313c;
    --head: #222833; --accent: #6c9cf0; --chip: #262c37;
    --expired: #fb7185; --critical: #f97066; --expiring: #fdb022; --ok: #47cd89;
    --expired-bg: #3b1520; --critical-bg: #3a1d1b; --expiring-bg: #36290f;
  }
}
:root[data-theme="dark"] {
  --bg: #12151b; --panel: #1a1e26; --text: #e4e7ec; --muted: #98a2b3; --line: #2b313c;
  --head: #222833; --accent: #6c9cf0; --chip: #262c37;
  --expired: #fb7185; --critical: #f97066; --expiring: #fdb022; --ok: #47cd89;
  --expired-bg: #3b1520; --critical-bg: #3a1d1b; --expiring-bg: #36290f;
}
* { box-sizing: border-box; }
/* header, tiles and filter bar stay put; only .wrap scrolls (both ways), so the column headers
   stick at its top and the title never covers a row */
body { margin: 0; background: var(--bg); color: var(--text); display: flex; flex-direction: column;
  height: 100vh; height: 100dvh; font: 13px/1.4 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
header, .stats, #fail { flex: none; }
header { padding: 16px 16px 10px; display: flex; flex-wrap: wrap; gap: 10px 16px; align-items: center; }
header h1 { font-size: 18px; margin: 0; font-weight: 650; }
header .meta { color: var(--muted); }
.dls { margin-left: auto; display: flex; gap: 8px; flex-wrap: wrap; }
.dl { display: inline-flex; align-items: center; gap: 6px; padding: 5px 12px; border-radius: 7px;
  border: 1px solid var(--line); background: var(--panel); color: var(--text); text-decoration: none; font-weight: 600; }
.dl:hover { border-color: var(--accent); }
#theme { display: inline-flex; flex: none; border: 1px solid var(--line); border-radius: 6px; overflow: hidden; margin: 0 0 0 auto; }
#theme button { font: inherit; background: var(--panel); color: var(--text); border: 0; border-radius: 0;
  padding: 5px 10px; cursor: pointer; }
#theme button + button { border-left: 1px solid var(--line); }
#theme button.on { background: var(--accent); color: #fff; }
.dls + #theme { margin-left: 0; }
.stats { display: flex; flex-wrap: wrap; gap: 8px; padding: 0 16px 12px; }
.stat { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 8px 14px; min-width: 120px;
  border-top: 3px solid var(--c, var(--line)); }
.stat b { display: block; font-size: 20px; font-variant-numeric: tabular-nums; color: var(--c, var(--text)); }
.stat span { color: var(--muted); font-size: 12px; }
.stat.expired { --c: var(--expired); } .stat.critical { --c: var(--critical); }
.stat.expiring { --c: var(--expiring); } .stat.ok { --c: var(--ok); }
.fail { margin: 0 16px 12px; padding: 10px 14px; border-radius: 10px; background: var(--critical-bg);
  color: var(--critical); border: 1px solid color-mix(in srgb, var(--critical) 30%, transparent); }
.fail ul { margin: 6px 0 0; padding-left: 20px; color: var(--text); }
.bar { flex: none; background: var(--bg); padding: 8px 16px;
  display: flex; flex-wrap: wrap; gap: 8px 14px; align-items: center; border-bottom: 1px solid var(--line); }
input[type=search] { font: inherit; color: var(--text); background: var(--panel); border: 1px solid var(--line);
  border-radius: 6px; padding: 5px 8px; flex: 1 1 240px; min-width: 0; }
label.chk { display: inline-flex; gap: 5px; align-items: center; color: var(--muted); }
.count { color: var(--muted); margin-left: auto; }
.wrap { flex: 1 1 auto; min-height: 0; padding: 0 16px 24px; overflow: auto; }
table { border-collapse: collapse; width: 100%; background: var(--panel); min-width: 900px; }
th, td { border-bottom: 1px solid var(--line); padding: 6px 9px; text-align: left; vertical-align: top; }
th { background: var(--head); position: sticky; top: 0; z-index: 2; font-weight: 600; font-size: 12px;
  white-space: nowrap; cursor: pointer; user-select: none; box-shadow: inset 0 -1px 0 var(--line); }
th.sorted::after { content: " \25B4"; color: var(--muted); }
th.sorted.desc::after { content: " \25BE"; }
td.n { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; font-weight: 600; }
td.d { white-space: nowrap; font-variant-numeric: tabular-nums; }
td.gw { font-weight: 600; }
td.sub { color: var(--muted); font-size: 12px; word-break: break-all; }
tr.expired td { background: var(--expired-bg); } tr.critical td { background: var(--critical-bg); }
tr.expiring td { background: var(--expiring-bg); }
.st { display: inline-block; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .03em;
  padding: 1px 7px; border-radius: 999px; color: var(--c); background: color-mix(in srgb, var(--c) 14%, transparent); }
.st.expired, td.n.expired { --c: var(--expired); color: var(--expired); }
.st.critical, td.n.critical { --c: var(--critical); color: var(--critical); }
.st.expiring, td.n.expiring { --c: var(--expiring); color: var(--expiring); }
.st.ok, td.n.ok { --c: var(--ok); color: var(--ok); }
.empty { padding: 30px; text-align: center; color: var(--muted); }
</style>
</head>
<body>
<header>
  <h1>IKE Certificate Expiration</h1>
  <span class="meta">__SERVER__ &middot; __STAMP__ &middot; Build __BUILD__</span>
  <span class="dls" id="dls"></span>
  <span class="seg" id="theme" role="group" aria-label="Theme">
    <button data-t="auto">Auto</button><button data-t="light">Light</button><button data-t="dark">Dark</button>
  </span>
</header>
<div class="stats" id="stats"></div>
<div id="fail"></div>
<div class="bar">
  <input type="search" id="q" placeholder="Filter: gateway, domain, CMA, subject, serial&hellip;">
  <label class="chk"><input type="checkbox" id="soon"> <span id="soonlbl">Not OK only</span></label>
  <span class="count" id="count"></span>
</div>
<div class="wrap"><table>
  <thead><tr id="head"></tr></thead>
  <tbody id="tb"></tbody>
</table><div class="empty" id="empty" hidden></div></div>
<script>
const DATA = __DATA__;
const $ = id => document.getElementById(id);
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c =>
  ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const COLS = [['status', 'Status'], ['gateway', 'Gateway'], ['domain', 'Domain'], ['cma', 'CMA'],
  ['not_after', 'Expires'], ['days_left', 'Days left'], ['not_before', 'Issued'], ['serial', 'Serial'],
  ['subject', 'Subject']];
const RANK = {expired: 0, critical: 1, expiring: 2, ok: 3};
let sortKey = 'days_left', sortDesc = false;

for (const f of DATA.downloads) {
  const a = document.createElement('a');
  a.className = 'dl'; a.href = f; a.setAttribute('download', f);
  a.textContent = '↓ ' + f.split('.').pop().toUpperCase();
  a.title = 'Download ' + f;
  $('dls').appendChild(a);
}
const n = {expired: 0, critical: 0, expiring: 0, ok: 0};
DATA.rows.forEach(r => n[r.status]++);
$('stats').innerHTML = [
  ['', DATA.rows.length, 'certificates from ' + DATA.checked.length + ' CA(s)'],
  ['expired', n.expired, 'expired'],
  ['critical', n.critical, 'within ' + DATA.warn + ' days'],
  ['expiring', n.expiring, 'within ' + DATA.alert + ' days'],
  ['ok', n.ok, 'OK (over ' + DATA.alert + ' days)'],
].map(([c, v, t]) => '<div class="stat ' + c + '"><b>' + v + '</b><span>' + esc(t) + '</span></div>').join('');
if (DATA.failed.length) {
  $('fail').innerHTML = '<div class="fail"><b>' + DATA.failed.length + ' not checked</b><ul>' +
    DATA.failed.map(f => '<li>' + esc(f) + '</li>').join('') + '</ul></div>';
}
$('soonlbl').textContent = 'Expired or within ' + DATA.alert + ' days only';
$('head').innerHTML = COLS.map(([k, t]) => '<th data-k="' + k + '">' + t + '</th>').join('');
document.querySelectorAll('#head th').forEach(th => th.onclick = () => {
  if (sortKey === th.dataset.k) sortDesc = !sortDesc; else { sortKey = th.dataset.k; sortDesc = false; }
  render();
});

function cmp(a, b) {
  let x = a[sortKey], y = b[sortKey];
  if (sortKey === 'status') { x = RANK[x]; y = RANK[y]; }
  const r = typeof x === 'number' ? x - y : String(x).localeCompare(String(y), undefined, {numeric: true, sensitivity: 'base'});
  return (sortDesc ? -r : r) || a.days_left - b.days_left;
}
function render() {
  const q = $('q').value.trim().toLowerCase();
  const soon = $('soon').checked;
  const rows = DATA.rows.filter(r => (!soon || r.status !== 'ok') &&
    (!q || [r.gateway, r.domain, r.cma, r.subject, r.serial, r.status, r.not_after].join(' ').toLowerCase().includes(q)));
  rows.sort(cmp);
  document.querySelectorAll('#head th').forEach(th => {
    th.classList.toggle('sorted', th.dataset.k === sortKey);
    th.classList.toggle('desc', th.dataset.k === sortKey && sortDesc);
  });
  $('tb').innerHTML = rows.map(r => {
    const left = r.days_left < 0 ? Math.abs(r.days_left) + ' d ago' : r.days_left;
    return '<tr class="' + r.status + '">' +
      '<td><span class="st ' + r.status + '">' + r.status + '</span></td>' +
      '<td class="gw">' + esc(r.gateway) + '</td><td>' + esc(r.domain) + '</td><td>' + esc(r.cma) + '</td>' +
      '<td class="d">' + esc(r.not_after) + '</td><td class="n ' + r.status + '">' + esc(left) + '</td>' +
      '<td class="d">' + esc(r.not_before) + '</td><td class="d">' + esc(r.serial) + '</td>' +
      '<td class="sub">' + esc(r.subject) + '</td></tr>';
  }).join('');
  $('empty').hidden = rows.length > 0;
  $('empty').textContent = DATA.rows.length ? 'No certificates match.' : 'No valid IKE certificates found.';
  $('count').textContent = rows.length + ' of ' + DATA.rows.length + ' certificates';
}
function setTheme(t) {
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
  else { t = 'auto'; delete document.documentElement.dataset.theme; }
  document.querySelectorAll('#theme button').forEach(b => {
    b.classList.toggle('on', b.dataset.t === t);
    b.setAttribute('aria-pressed', b.dataset.t === t);
  });
  return t;
}
setTheme(document.documentElement.dataset.theme);
document.querySelectorAll('#theme button').forEach(b => {
  b.onclick = () => { const t = setTheme(b.dataset.t); try { localStorage.setItem('ike_expire-theme', t); } catch (e) {} };
});
$('q').oninput = render;
$('soon').onchange = render;
render();
</script>
</body>
</html>
"""
