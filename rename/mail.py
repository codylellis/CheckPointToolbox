"""The run's mail: a summary of every row, with a zip of output/ attached.

Every run mails (-ne for none) to mail_to / mail_cc through mail_server (config.py, or config_local.py).
The zip holds every file of output/ (deflate: Office 365 blocks .xz). A message over mail_max_size, or over
the size the server advertises, goes out without the zip and says where the files are. Texts are masked:
no one-time password can reach the mail.
"""
import os
import smtplib
import time
from email.message import EmailMessage
from html import escape
from zipfile import ZIP_DEFLATED, ZipFile

from config import email_rows, mail_cc, mail_from, mail_max_size, mail_server, mail_timeout, mail_to
from funcs import duration
from log import logger, mask

ZIP_LEVEL = 9
COLUMNS = ('IP', 'Domain', 'Type', 'Object name', 'Hostname', 'SIC', 'Policy install', 'Status', 'Message')

FONT = "font-family:Segoe UI,Arial,Helvetica,sans-serif;font-size:13px;color:#222"
TH = ("text-align:left;padding:6px 10px;border:1px solid #cfd4da;"
      "background:#e9edf2;font-weight:bold;white-space:nowrap")
TD = "padding:5px 10px;border:1px solid #cfd4da;vertical-align:top"
H2 = "font-size:15px;margin:22px 0 8px 0;color:#1a3d6d"
MAIL_CHUNK = 1024 * 1024


def size_text(n):
    if n < 1024:
        return f'{n} B'
    if n < 1024 ** 2:
        return f'{n / 1024:.1f} KB'
    return f'{n / 1024 ** 2:.1f} MB'


def html_table(headers, rows):
    head = ''.join(f'<th style="{TH}">{escape(str(h))}</th>' for h in headers)
    body = []
    for i, row in enumerate(rows):
        shade = ';background:#f7f9fb' if i % 2 else ''
        cells = ''.join(f'<td style="{TD}{shade}">{escape(mask(v))}</td>' for v in row)
        body.append(f'<tr>{cells}</tr>')
    if not rows:
        body.append(f'<tr><td colspan="{len(headers)}" style="{TD};color:#777">none</td></tr>')
    return (f'<table cellspacing="0" cellpadding="0" style="border-collapse:collapse;{FONT}">'
            f'<tr>{head}</tr>{"".join(body)}</table>')


def text_table(headers, rows):
    rows = [[mask(v) for v in row] for row in rows]
    if not rows:
        return '  none\n'
    widths = [max(len(str(h)), *(len(r[c]) for r in rows)) for c, h in enumerate(headers)]
    line = lambda r: '  ' + '  '.join(v.ljust(w) for v, w in zip(r, widths)).rstrip() + '\n'
    return line([str(h) for h in headers]) + line(['-' * w for w in widths]) + ''.join(map(line, rows))


def arrow(a, b):
    return a if a == b or not b else f'{a} -> {b}'


def table_rows(rows):
    return [(r.ip or r.lookup_name, r.domain or '(server)', r.kind, arrow(r.old_name or r.lookup_name, r.sic_name),
             arrow(r.old_hostname, r.new_hostname), r.sic_status, r.policy_install, r.status, r.message) for r in rows]


def make_archive(outdir, files=None):
    """output/rename_<time>.zip with every file of output/ (or `files`); its path."""
    path = os.path.join(outdir, f'rename_{int(time.time())}.zip')
    names = files if files is not None else [os.path.join(outdir, n) for n in sorted(os.listdir(outdir))
                                              if os.path.isfile(os.path.join(outdir, n)) and not n.endswith('.zip')]
    with ZipFile(path, 'w', ZIP_DEFLATED, compresslevel=ZIP_LEVEL) as z:
        for f in names:
            z.write(f, arcname=os.path.basename(f))
    return path


class ProgressSMTP(smtplib.SMTP):
    """smtplib.SMTP that uploads a large message in MAIL_CHUNK pieces, each with its own timeout."""

    def send(self, s):
        if isinstance(s, str) or len(s) <= MAIL_CHUNK:
            return super().send(s)
        view = memoryview(s)
        for i in range(0, len(s), MAIL_CHUNK):
            super().send(view[i:i + MAIL_CHUNK])


class Mail:
    def __init__(self, subject, server_name, outdir, started, mode):
        self.subject, self.server_name, self.outdir, self.started, self.mode = \
            subject, server_name, outdir, started, mode

    def bodies(self, rows, attached, note=''):
        problems = [r for r in rows if r.problem]
        counts = {}
        for r in rows:
            counts[r.status or '?'] = counts.get(r.status or '?', 0) + 1
        started = time.strftime('%Y-%m-%d %H:%M', time.localtime(self.started))
        what = 'PREVIEW: nothing was changed.' if self.mode == 'preview' else 'APPLY: changes were made.'
        intro = (f'{what} {len(rows)} row(s) on {self.server_name or "this server"}, started {started}, run time '
                 f'{duration(time.time() - self.started)}: ' + ', '.join(f'{n} {s}' for s, n in sorted(counts.items())) + '.')
        where = [f'Attached: {attached} (report.html, summary.csv, changes.json, failures.json, gateway scripts '
                 f'with the one-time password redacted).' if attached else '', note,
                 f'Files on the server: {self.outdir}']
        where = [w for w in where if w]
        shown = table_rows(rows)[:email_rows]
        more = f'First {len(shown)} of {len(rows)} shown; every row is in the attachment.' if len(rows) > len(shown) else ''
        fails = [(r.ip, r.old_name, r.status, r.message) for r in problems]
        warns = [(r.ip, r.old_name, w) for r in rows for w in r.warnings]
        text = (f'{self.subject}\n{intro}\n' + ''.join(f'{w}\n' for w in where)
                + f'\n[Rows]\n{text_table(COLUMNS, shown)}' + (f'  {more}\n' if more else '')
                + f'\n[Failures]\n{text_table(("IP", "Object", "Status", "Message"), fails)}'
                + f'\n[Warnings]\n{text_table(("IP", "Object", "Warning"), warns)}')
        html = (f'<div style="{FONT}"><p style="font-size:16px;font-weight:bold;margin:0 0 4px 0;color:#1a3d6d">'
                f'{escape(self.subject)}</p><p style="margin:0 0 6px 0;color:#555">{escape(intro)}</p>'
                + ''.join(f'<p style="margin:0 0 6px 0;color:#555">{escape(w)}</p>' for w in where)
                + f'<p style="{H2}">Rows ({len(rows)})</p>' + html_table(COLUMNS, shown)
                + (f'<p style="margin:4px 0 0 0;color:#777">{escape(more)}</p>' if more else '')
                + f'<p style="{H2}">Failures ({len(fails)})</p>' + html_table(('IP', 'Object', 'Status', 'Message'), fails)
                + f'<p style="{H2}">Warnings ({len(warns)})</p>' + html_table(('IP', 'Object', 'Warning'), warns)
                + '</div>')
        return text, html

    def message(self, bodies):
        msg = EmailMessage()
        msg['Subject'] = self.subject
        msg['From'] = mail_from
        msg['To'] = ', '.join(mail_to)
        if mail_cc:
            msg['Cc'] = ', '.join(mail_cc)
        text, html = bodies
        msg.set_content(text)
        msg.add_alternative(html, subtype='html')
        return msg

    def send(self, rows, archive):
        name = os.path.basename(archive) if archive else ''
        msg = self.message(self.bodies(rows, name))
        if archive:
            with open(archive, 'rb') as f:
                msg.add_attachment(f.read(), maintype='application', subtype='zip', filename=name)
        logger.info('[mail] %r to=%s cc=%s via %s%s', self.subject, mail_to, mail_cc, mail_server,
                    f', {name} {size_text(os.path.getsize(archive))}' if archive else '')
        with ProgressSMTP(mail_server, timeout=mail_timeout) as server:
            server.ehlo()
            limit = str(server.esmtp_features.get('size', '')).strip()
            limit = min(int(limit), mail_max_size) if limit.isdigit() else mail_max_size
            if len(msg.as_bytes()) > limit:
                note = f'{name} is over the {size_text(limit)} mail limit and is not attached.'
                logger.warning('[mail] %s', note)
                msg = self.message(self.bodies(rows, '', note))
            refused = server.send_message(msg)
        if refused:
            logger.warning('[mail] recipients refused: %s', refused)
        logger.info('[mail] sent %r', self.subject)
