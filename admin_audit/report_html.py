"""HTML body of the summary email.

Mail clients (Outlook especially) ignore <style> blocks and modern CSS, so
everything is a table with inline styles.
"""
import re
from datetime import datetime
from html import escape

from config import delete_after, last_login_days
from funcs import ISO, LOGINS
from version import BUILD

FONT = "font-family:Segoe UI,Helvetica,Arial,sans-serif;"
INK, MUTED, LINE, BG = '#1f2937', '#6b7280', '#e5e7eb', '#f3f4f6'
TONES = {  # name -> (text, background)
    'red': ('#991b1b', '#fee2e2'),
    'amber': ('#92400e', '#fef3c7'),
    'green': ('#166534', '#dcfce7'),
    'grey': ('#374151', '#e5e7eb'),
    'blue': ('#1e40af', '#dbeafe'),
}


def _pill(text, tone):
    fg, bg = TONES[tone]
    return (f'<span style="display:inline-block;padding:2px 8px;border-radius:10px;'
            f'background:{bg};color:{fg};font-size:12px;font-weight:600;white-space:nowrap">'
            f'{escape(text)}</span>')


def _tile(label, value, tone):
    fg, bg = TONES[tone]
    return (f'<td width="20%" style="padding:4px"><table width="100%" cellpadding="0" '
            f'cellspacing="0" style="background:{bg};border-radius:6px"><tr><td align="center" '
            f'style="padding:12px 4px;{FONT}"><div style="font-size:24px;font-weight:700;'
            f'color:{fg}">{value}</div><div style="font-size:12px;color:{fg}">{escape(label)}'
            f'</div></td></tr></table></td>')


def _section(title, subtitle=''):
    sub = (f'<div style="font-size:12px;color:{MUTED};font-weight:400;margin-top:2px">'
           f'{escape(subtitle)}</div>' if subtitle else '')
    return (f'<tr><td style="padding:24px 24px 8px;{FONT}font-size:16px;font-weight:600;'
            f'color:{INK}">{escape(title)}{sub}</td></tr>')


def _table(headers, rows, empty):
    """rows are lists of already-escaped cell html."""
    if not rows:
        return (f'<tr><td style="padding:0 24px;{FONT}font-size:13px;color:{MUTED}">'
                f'{escape(empty)}</td></tr>')
    head = ''.join(f'<th align="left" style="padding:8px;border-bottom:2px solid {LINE};'
                   f'font-size:12px;color:{MUTED};font-weight:600;text-transform:uppercase">'
                   f'{escape(h)}</th>' for h in headers)
    body = ''.join(
        '<tr>' + ''.join(f'<td style="padding:8px;border-bottom:1px solid {LINE};'
                         f'font-size:13px;color:{INK};vertical-align:top">{c}</td>' for c in r)
        + '</tr>' for r in rows)
    return (f'<tr><td style="padding:0 24px"><table width="100%" cellpadding="0" '
            f'cellspacing="0" style="border-collapse:collapse;{FONT}"><tr>{head}</tr>{body}'
            f'</table></td></tr>')


def _strike(admin):
    if admin['status'] == 'deleted':
        return _pill('Deleted', 'red')
    text = f"{admin['strikes']} / {delete_after}"
    if admin['strikes'] >= delete_after:
        return _pill(f'{text} due', 'red')
    if admin['strikes']:
        return _pill(text, 'amber')
    return _pill('report only', 'grey')


def _when(stamp, now):
    """Last login cell: date and time, with how long ago underneath."""
    if not stamp:
        return f'<span style="color:{MUTED}">none in {last_login_days} days</span>'
    try:
        age = (datetime.strptime(now, ISO) - datetime.strptime(stamp, ISO)).days
    except ValueError:
        return escape(stamp)
    ago = 'today' if age < 1 else '1 day ago' if age == 1 else f'{age} days ago'
    return (f'<span style="white-space:nowrap">{escape(stamp[:10])} {escape(stamp[11:16])} UTC</span>'
            f'<div style="font-size:11px;color:{MUTED}">{ago}</div>')


def build_html(audit, page=False):
    """The summary report: the email body, or with page=True the admin_audit.html
    uploaded next to admins.csv (only the footer differs, and the page gets the
    Auto / Light / Dark switch, see themed_page)."""
    admins = audit.admins
    count = lambda status: sum(1 for a in admins.values() if a['status'] == status)
    muted = lambda text: f'<span style="color:{MUTED}">{escape(text)}</span>'

    inactive = [admins[n] for n in audit.inactive]
    inactive.sort(key=lambda a: (a['status'] != 'deleted', -a['strikes'], a['name'].lower()))
    name = lambda a: (f'<b>{escape(a["name"])}</b>'
                      + (f'<div style="font-size:11px;color:{MUTED}">{escape(a["note"])}</div>'
                         if a['note'] else ''))
    inactive_rows = [[
        name(a),
        _strike(a),
        _when(a['last_login'], audit.end),
        escape(a['email']) if a['email'] else muted('no email'),
        escape(a['created'][:10]) or muted('-'),
        escape(a['profile']) or muted('-'),
    ] for a in inactive]

    # most recent login first; 'new' (never logged in, inside the grace period) last
    active = [a for a in admins.values() if a['status'] in ('active', 'new')]
    active.sort(key=lambda a: a['last_login'], reverse=True)
    active_rows = [[
        name(a),
        _when(a['last_login'], audit.end) if a['status'] == 'active' else _pill('new', 'blue'),
        escape(a['client_ip']) or muted('-'),
        escape(a['email']) if a['email'] else muted('no email'),
        escape(a['profile']) or muted('-'),
    ] for a in active]

    deleted_rows = [[f'<b>{escape(n)}</b>', escape(e)] for n, e in sorted(audit.deleted.items())]
    notice_rows = [[f'<b>{escape(n)}</b>', escape(v)] for n, v in sorted(audit.notified.items())]
    failure_rows = [[f'<b>{escape(n)}</b>', f'<span style="color:{TONES["red"][0]}">{escape(r)}</span>']
                    for n, r in sorted(audit.failures.items())]
    # excluded = 'skipped': exclude_admins or skip_auth_methods in config.py, never audited
    excluded = sorted((a for a in admins.values() if a['status'] == 'skipped'),
                      key=lambda a: a['name'].lower())
    by_name = sum(1 for a in excluded if a['note'].startswith('exclude_admins'))
    excluded_rows = [[
        f'<b>{escape(a["name"])}</b>',
        escape(a['note']),
        escape(a['email']) if a['email'] else muted('no email'),
        escape(a['profile']) or muted('-'),
    ] for a in excluded]

    tiles = ''.join([
        _tile('Administrators', len(admins), 'blue'),
        _tile('Active', count('active') + count('new'), 'green'),
        _tile('Inactive', len(audit.inactive) - count('deleted'), 'amber'),
        _tile('Deleted', count('deleted'), 'red'),
        _tile('Failures', len(audit.failures), 'red' if audit.failures else 'grey'),
    ])

    rows = [
        # header
        f'<tr><td style="background:{INK};padding:20px 24px;{FONT}">'
        f'<div style="color:#ffffff;font-size:20px;font-weight:600">Administrator login audit</div>'
        f'<div style="color:#d1d5db;font-size:13px;margin-top:4px">{escape(audit.hostname)} '
        f'&middot; {escape(LOGINS)} logins {escape(audit.start[:10])} to {escape(audit.end[:10])} '
        f'({audit.days} days) &middot; log servers: '
        f'{escape(", ".join(audit.log_servers) or "all")}</div></td></tr>',
        # tiles
        f'<tr><td style="padding:16px 20px 0"><table width="100%" cellpadding="0" '
        f'cellspacing="0"><tr>{tiles}</tr></table></td></tr>',
        f'<tr><td style="padding:12px 24px 0;{FONT}font-size:13px;color:{MUTED}">'
        f'Enforcement: <b style="color:{INK}">{escape(audit.mode())}</b></td></tr>',
    ]
    if audit.log_incidents:
        unchecked = sum(1 for r in audit.failures.values() if 'audit logs incomplete' in r)
        fg, bg = TONES['red']
        rows.append(
            f'<tr><td style="padding:16px 24px 0"><table width="100%" cellpadding="0" '
            f'cellspacing="0" style="background:{bg};border-left:4px solid {fg};border-radius:4px">'
            f'<tr><td style="padding:12px 16px;{FONT}font-size:13px;color:{fg}">'
            f'<b>Audit logs incomplete.</b> '
            + '<br>'.join(escape(m) for m in sorted(audit.log_incidents)) +
            f'<br>{unchecked} administrator(s) with no login on the reachable log servers '
            f'could not be checked and were given no strike.</td></tr></table></td></tr>')
    if audit.deleted:
        rows += [_section('Deleted this run'),
                 _table(['Administrator', 'Email'], deleted_rows, '')]
    rows += [_section('Inactive administrators',
                      f'No {escape(LOGINS)} login in the last {audit.days} days. Deleted on strike '
                      f'{delete_after}. Last login is searched over the last {last_login_days} days.'),
             _table(['Administrator', 'Strikes', 'Last login', 'Email', 'Created', 'Profile'],
                    inactive_rows, 'None - every audited administrator has logged in.')]
    rows += [_section('Active administrators',
                      f'{escape(LOGINS)} login in the last {audit.days} days.'),
             _table(['Administrator', 'Last login', 'From', 'Email', 'Profile'],
                    active_rows, 'None.')]
    rows += [_section('Notices sent'),
             _table(['Administrator', 'Notice'], notice_rows, 'None.')]
    if audit.failures:
        rows += [_section('Failures', 'Audit query, deletion or email failed - check log.log.'),
                 _table(['Administrator', 'Reason'], failure_rows, '')]
    rows += [_section('Excluded administrators',
                      f'{len(excluded)} not audited, warned or deleted: {by_name} by '
                      f'exclude_admins, {len(excluded) - by_name} by skip_auth_methods (config.py).'),
             _table(['Administrator', 'Excluded by', 'Email', 'Profile'],
                    excluded_rows, 'None - every administrator was audited.')]
    rows.append(
        f'<tr><td style="padding:24px;{FONT}font-size:12px;color:{MUTED}">'
        + ('Full results for every administrator are in admins.csv / admins.json next to this page.'
           if page else
           'Full results for every administrator are in the attached archive (admins.csv).')
        + '</td></tr>')

    doc = _page(rows, 760)
    return themed_page(doc, 'admin_audit-theme', 760) if page else doc


def _page(rows, width):
    """A centred white card on a grey page; asks dark-mode clients not to recolour it."""
    return (f'<!doctype html><html><head><meta charset="utf-8">'
            f'<meta name="color-scheme" content="light only">'
            f'<meta name="supported-color-schemes" content="light"></head>'
            f'<body style="margin:0;padding:24px 0;background:{BG};color-scheme:light only">'
            f'<table width="100%" cellpadding="0" cellspacing="0"><tr><td align="center">'
            f'<table width="{width}" cellpadding="0" cellspacing="0" style="max-width:{width}px;'
            f'background:#ffffff;border:1px solid {LINE};border-radius:8px;overflow:hidden">'
            + ''.join(rows) +
            f'<tr><td align="right" style="padding:6px 24px 10px;{FONT}font-size:10px;'
            f'color:{MUTED}">Build: {BUILD}</td></tr>'
            '</table></td></tr></table></body></html>')


def _strike_meter(strikes):
    """One box per strike up to delete_after: filled boxes are notices so far."""
    cells = []
    for i in range(1, delete_after + 1):
        last = i == delete_after
        fg, bg = TONES['red' if last else 'amber']
        filled = i <= strikes
        cells.append(
            f'<td align="center" style="padding:0 3px"><table width="100%" cellpadding="0" '
            f'cellspacing="0" style="background:{fg if filled else bg};border-radius:4px">'
            f'<tr><td align="center" style="padding:8px 4px;{FONT}font-size:12px;'
            f'font-weight:600;color:{"#ffffff" if filled else fg}">'
            f'{"Deletion" if last else f"Notice {i}"}</td></tr></table></td>')
    return (f'<tr><td style="padding:20px 24px 0"><table width="100%" cellpadding="0" '
            f'cellspacing="0"><tr>{"".join(cells)}</tr></table></td></tr>')


def build_notice_html(audit, admin, deleted, outcome=''):
    """HTML body of the warning (deleted=False) or deletion notice to one administrator."""
    tone = 'red' if deleted else 'amber'
    fg, bg = TONES[tone]
    name = escape(admin['name'])
    if deleted:
        title = 'Your administrator account has been deleted'
        message = (f'The Check Point Management administrator account <b>{name}</b> was '
                   f'deleted. It had no {escape(LOGINS)} login in {delete_after} consecutive '
                   f'scheduled audits.')
        action = 'If you still need access, request a new account from the system administrators.'
    else:
        title = 'Your administrator account is inactive'
        message = (f'The Check Point Management administrator account <b>{name}</b> has no '
                   f'{escape(LOGINS)} login in the last {audit.days} days. This is notice '
                   f'<b>{admin["strikes"]} of {delete_after}</b>.')
        action = (f'{escape(outcome)}<br><br><b>To keep this account, log in ({escape(LOGINS)}) '
                  f'before the next scheduled audit</b> and reply to this email.')

    details = [
        ('Account', f'<b>{name}</b>'),
        ('Management server', escape(audit.hostname)),
        (f'Last {escape(LOGINS)} login', _when(admin['last_login'], audit.end)),
        ('Audit window', f'{escape(audit.start[:10])} to {escape(audit.end[:10])} '
                         f'({audit.days} days)'),
        ('Account created', escape(admin['created'][:10]) or 'unknown'),
        ('Permission profile', escape(admin['profile']) or 'unknown'),
    ]
    detail_rows = ''.join(
        f'<tr><td style="padding:8px 0;border-bottom:1px solid {LINE};font-size:13px;'
        f'color:{MUTED};width:42%;vertical-align:top">{label}</td>'
        f'<td style="padding:8px 0;border-bottom:1px solid {LINE};font-size:13px;'
        f'color:{INK};vertical-align:top">{value}</td></tr>' for label, value in details)

    rows = [
        f'<tr><td style="background:{fg};padding:20px 24px;{FONT}">'
        f'<div style="color:#ffffff;font-size:20px;font-weight:600">{title}</div>'
        f'<div style="color:{bg};font-size:13px;margin-top:4px">{escape(audit.hostname)} '
        f'&middot; Check Point Management</div></td></tr>',
    ]
    if not deleted:
        rows.append(_strike_meter(admin['strikes']))
    rows += [
        f'<tr><td style="padding:20px 24px 0;{FONT}font-size:14px;line-height:1.5;color:{INK}">'
        f'Hello,<br><br>{message}</td></tr>',
        f'<tr><td style="padding:16px 24px 0"><table width="100%" cellpadding="0" cellspacing="0" '
        f'style="background:{bg};border-left:4px solid {fg};border-radius:4px"><tr>'
        f'<td style="padding:12px 16px;{FONT}font-size:14px;line-height:1.5;color:{fg}">'
        f'{action}</td></tr></table></td></tr>',
        f'<tr><td style="padding:16px 24px 0"><table width="100%" cellpadding="0" cellspacing="0" '
        f'style="border-collapse:collapse;{FONT}">{detail_rows}</table></td></tr>',
        f'<tr><td style="padding:20px 24px;{FONT}font-size:12px;color:{MUTED}">'
        f'Automated message from the administrator login audit on {escape(audit.hostname)}.'
        f'</td></tr>',
    ]
    return _page(rows, 600)


# ---- the web page copy: Auto / Light / Dark switch (the mail keeps its fixed light colours) ----
# Every inline #hex colour becomes var(--<b|f><hex>, #hex): the light theme is the mail's own
# colours (the fallback), dark sets the variables below. b = a background, f = text / border.
DARK = {('b', '1f2937'): '222833',
        ('b', 'dbeafe'): '1f2c42',
        ('b', 'dcfce7'): '0f2e1f',
        ('b', 'e5e7eb'): '262c37',
        ('b', 'f3f4f6'): '12151b',
        ('b', 'fee2e2'): '3a1d1b',
        ('b', 'fef3c7'): '3a2a10',
        ('b', 'ffffff'): '1a1e26',
        ('f', '166534'): '86efac',
        ('f', '1e40af'): '93c5fd',
        ('f', '1f2937'): 'e4e7ec',
        ('f', '374151'): 'd1d5db',
        ('f', '6b7280'): '98a2b3',
        ('f', '92400e'): 'fcd34d',
        ('f', '991b1b'): 'fca5a5',
        ('f', 'd1d5db'): 'b0b8c6',
        ('f', 'e5e7eb'): '2b313c'}


def _themed_colours(style):
    def prop(m):
        kind = 'b' if m.group(2).strip().startswith('background') else 'f'

        def var(h):
            x = h.group(1).lower()
            x = ''.join(c * 2 for c in x) if len(x) == 3 else x
            return f'var(--{kind}{x},#{x})' if (kind, x) in DARK else h.group(0)
        return m.group(1) + m.group(2) + ':' + re.sub(r'#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b', var, m.group(3))
    return re.sub(r'(^|;)([^:;]+):([^;]*)', prop, style)


def themed_page(doc, key, width=None):
    """doc (a full html page with inline styles) with the Auto / Light / Dark switch above it,
    choice kept in localStorage <key>."""
    doc = re.sub(r'style="([^"]*)"', lambda m: 'style="' + _themed_colours(m.group(1)) + '"', doc)
    doc = re.sub(r'<meta name="(color-scheme|supported-color-schemes)"[^>]*>', '', doc)
    doc = doc.replace(';color-scheme:light only', '')
    dark = ' '.join(f'--{k}{x}: #{v};' for (k, x), v in sorted(DARK.items()))
    head = (
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="darkreader-lock">'
        '<script>try { const t = localStorage.getItem(\'' + key + '\');'
        ' if (t === \'light\' || t === \'dark\') document.documentElement.dataset.theme = t; } catch (e) {}</script>'
        '<style>:root { color-scheme: light; --page: #ffffff; --tline: #d0d5dd; --tpanel: #ffffff; --ttext: #1d2330;'
        ' --taccent: #2f6fde; }\n'
        '@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) { color-scheme: dark; --page: #12151b;'
        ' --tline: #2b313c; --tpanel: #1a1e26; --ttext: #e4e7ec; --taccent: #6c9cf0; ' + dark + ' } }\n'
        ':root[data-theme="dark"] { color-scheme: dark; --page: #12151b; --tline: #2b313c; --tpanel: #1a1e26;'
        ' --ttext: #e4e7ec; --taccent: #6c9cf0; ' + dark + ' }\n'
        'body { background: var(--page); }\n'
        '.themebar { display: flex; justify-content: flex-end; margin: 0 auto 8px; padding: 0 8px;'
        + (f' max-width: {width}px;' if width else '') + ' }\n'
        '#theme { display: inline-flex; border: 1px solid var(--tline); border-radius: 6px; overflow: hidden;'
        ' font: 13px system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }\n'
        '#theme button { font: inherit; background: var(--tpanel); color: var(--ttext); border: 0; padding: 5px 10px;'
        ' cursor: pointer; }\n'
        '#theme button + button { border-left: 1px solid var(--tline); }\n'
        '#theme button.on { background: var(--taccent); color: #fff; }</style>')
    bar = ('<div class="themebar"><span id="theme" role="group" aria-label="Theme"><button data-t="auto">Auto</button>'
           '<button data-t="light">Light</button><button data-t="dark">Dark</button></span></div>')
    script = (
        '<script>function setTheme(t) {'
        ' if (t === \'light\' || t === \'dark\') document.documentElement.dataset.theme = t;'
        ' else { t = \'auto\'; delete document.documentElement.dataset.theme; }'
        ' document.querySelectorAll(\'#theme button\').forEach(b => { b.classList.toggle(\'on\', b.dataset.t === t);'
        ' b.setAttribute(\'aria-pressed\', b.dataset.t === t); }); return t; }\n'
        'setTheme(document.documentElement.dataset.theme);\n'
        'document.querySelectorAll(\'#theme button\').forEach(b => { b.onclick = () => { const t = setTheme(b.dataset.t);'
        ' try { localStorage.setItem(\'' + key + '\', t); } catch (e) {} }; });</script>')
    doc = doc.replace('</head>', head + '</head>', 1)
    doc = re.sub(r'(<body[^>]*>)', lambda m: m.group(1) + bar, doc, count=1)
    return doc.replace('</body>', script + '</body>', 1)
