import smtplib
from email.message import EmailMessage
from html import escape
from pathlib import Path
from time import time
from zipfile import ZIP_DEFLATED, ZipFile

from config import fout, mail_cc, mail_from, mail_max_mb, mail_server, mail_timeout, mail_to
from funcs import State, logger
from version import BUILD

# Inline styles only: Outlook ignores <style> blocks, Thunderbird honours both.
FONT = "font-family:Segoe UI,Arial,Helvetica,sans-serif;font-size:13px;color:#222"
TH = ("text-align:left;padding:6px 10px;border:1px solid #cfd4da;"
      "background:#e9edf2;font-weight:bold;white-space:nowrap")
TD = "padding:5px 10px;border:1px solid #cfd4da;vertical-align:top"
TD_NUM = TD + ";text-align:right;white-space:nowrap"
H2 = "font-size:15px;margin:22px 0 8px 0;color:#1a3d6d"

TOP_ROWS = 20  # rows in the "Top <group_by>" / "Top records" section of the email

# The archive is a zip (deflate, level 9): Office 365 blocks .tgz attachments, and
# Windows opens a deflate zip without extra tools.
ZIP_LEVEL = 9


def size_text(n):
    """A byte count as '512 B', '14.2 KB' or '26.3 MB'."""
    if n < 1024:
        return f'{n} B'
    if n < 1024 ** 2:
        return f'{n / 1024:.1f} KB'
    return f'{n / 1024 ** 2:.1f} MB'


def html_table(headers, rows, numeric=()):
    """One bordered table; numeric names the right-aligned columns."""
    head = ''.join(f'<th style="{TH}">{escape(str(h))}</th>' for h in headers)
    body = []
    for i, row in enumerate(rows):
        shade = ';background:#f7f9fb' if i % 2 else ''
        cells = ''.join(
            f'<td style="{(TD_NUM if headers[c] in numeric else TD) + shade}">'
            f'{escape(str(v))}</td>'
            for c, v in enumerate(row))
        body.append(f'<tr>{cells}</tr>')
    if not rows:
        body.append(f'<tr><td colspan="{len(headers)}" style="{TD};color:#777">none</td></tr>')
    return (f'<table cellspacing="0" cellpadding="0" style="border-collapse:collapse;{FONT}">'
            f'<tr>{head}</tr>{"".join(body)}</table>')


def text_table(headers, rows):
    """Plain-text fallback: columns padded to the widest value."""
    rows = [[str(v) for v in row] for row in rows]
    if not rows:
        return '  none\n'
    widths = [max(len(str(h)), *(len(r[c]) for r in rows)) for c, h in enumerate(headers)]
    line = lambda r: '  ' + '  '.join(v.ljust(w) for v, w in zip(r, widths)).rstrip() + '\n'
    return line([str(h) for h in headers]) + line(['-' * w for w in widths]) + ''.join(map(line, rows))


class Mail(State):

    def _sections(self):
        """(title, headers, rows, numeric columns) for every report section."""
        if self.group_by:
            collect = [f for f in self.fields if f != self.group_by]
            top = sorted(self.groups.items(), key=lambda kv: (-kv[1]['logs'], kv[0]))[:TOP_ROWS]
            main = (f'Top {self.group_by} by logs', [self.group_by, 'hostname', 'logs'] + collect,
                    [[k, g['hostname'], f"{g['logs']:,}"] + [len(g['values'][c]) for c in collect]
                     for k, g in top],
                    ['logs'] + collect)
        else:
            top = sorted(self.rows.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_ROWS]
            main = ('Top records by logs', self.fields + ['logs'],
                    [list(row) + [f'{n:,}'] for row, n in top], ('logs',))
        return [
            ('Totals', ('Item', 'Value'),
             [(k, f'{v:,}' if isinstance(v, int) else v) for k, v in self.totals().items()],
             ('Value',)),
            main,
            ('Failures', ('Item', 'Reason'), sorted(self.failures.items()), ()),
        ]

    def _bodies(self, attached, skipped):
        """Return (plain text, html) versions of the report."""
        grouping = f'grouped by {self.group_by}' if self.group_by else 'not grouped'
        intro = (f'{self.title}: {len(self.inputs)} files, fields {", ".join(self.fields)}, '
                 f'{grouping}. Attached: {", ".join(attached) or "nothing"}.')
        if skipped:
            intro += (f' {skipped} was over {mail_max_mb} MB and was not attached; '
                      f'it is in {fout} on the server.')
        text = [f'{self.subject}\n{intro}\n']
        html = [f'<div style="{FONT}">',
                f'<p style="font-size:16px;font-weight:bold;margin:0 0 4px 0;color:#1a3d6d">'
                f'{escape(self.subject)}</p>',
                f'<p style="margin:0 0 6px 0;color:#555">{escape(intro)}</p>']
        for title, headers, rows, numeric in self._sections():
            text.append(f'[{title}]\n{text_table(headers, rows)}')
            html.append(f'<p style="{H2}">{escape(title)} ({len(rows)})</p>'
                        + html_table(headers, rows, numeric))
        text.append(f'Build: {BUILD}')
        html.append(f'<p style="margin:18px 0 0 0;color:#777;font-size:11px">Build: {BUILD}</p></div>')
        return '\n'.join(text), ''.join(html)

    def mailzip(self):
        """output/log_filter_<time>.zip (deflate) of the run's .csv / .json files."""
        archive = Path(fout) / f'log_filter_{int(time())}.zip'
        start = time()
        with ZipFile(archive, 'w', ZIP_DEFLATED, compresslevel=ZIP_LEVEL) as bundle:
            for t in sorted(Path(fout).glob('*')):
                if t.is_file() and t.suffix in ('.csv', '.json'):
                    logger.info('[mail] adding %s (%s) to %s', t, size_text(t.stat().st_size), archive.name)
                    bundle.write(t, arcname=t.name)
        logger.info('[mail] archive %s : %s in %.1fs', archive, size_text(archive.stat().st_size),
                    time() - start)
        return archive

    def ugotmail(self):
        logger.info('[mail] start: subject=%r from=%s to=%s cc=%s server=%s', self.subject,
                    mail_from, mail_to, mail_cc, mail_server)
        archive = self.mailzip()

        attachments, skipped = [], None
        if self.pdf and Path(self.pdf).is_file():
            attachments.append((Path(self.pdf), 'pdf'))
        else:
            logger.warning('[mail] no pdf to attach (%s)', self.pdf or 'pdf failed')
        if archive.stat().st_size <= mail_max_mb * 2**20:
            attachments.append((archive, 'zip'))
        else:
            skipped = archive.name
            logger.warning('[mail] %s is %s, over mail_max_mb=%s MB; not attached (kept in %s)',
                           archive.name, size_text(archive.stat().st_size), mail_max_mb, fout)

        msg = EmailMessage()
        msg['Subject'] = self.subject
        msg['From'] = mail_from
        msg['To'] = ', '.join(mail_to)
        if mail_cc:
            msg['Cc'] = ', '.join(mail_cc)
        text, html = self._bodies([p.name for p, _ in attachments], skipped)
        msg.set_content(text)                      # plain-text fallback
        msg.add_alternative(html, subtype='html')  # what Outlook / Thunderbird show
        for path, subtype in attachments:
            logger.info('[mail] attaching %s : %s', path, size_text(path.stat().st_size))
            msg.add_attachment(path.read_bytes(), maintype='application',
                               subtype=subtype, filename=path.name)
        size = len(msg.as_bytes())
        logger.info('[mail] message %s (body + %s attachment(s), base64)', size_text(size), len(attachments))

        # send_message delivers to every address in To and Cc
        step, start = 'connect', time()
        try:
            logger.info('[mail] connecting to %s:25 (timeout %ss)', mail_server, mail_timeout)
            with smtplib.SMTP(mail_server, timeout=mail_timeout) as server:
                step = 'ehlo'
                server.ehlo()
                advertised = str(server.esmtp_features.get('size', '')).strip()
                logger.info('[mail] connected in %.1fs, server SIZE limit %s', time() - start,
                            size_text(int(advertised)) if advertised.isdigit() and int(advertised)
                            else 'not advertised')
                step = 'send'
                refused = server.send_message(msg)
                step = 'quit'
        except Exception as e:
            logger.error('[mail] %r failed at %s after %.1fs : %s: %s', self.subject, step,
                         time() - start, type(e).__name__, e)
            raise
        if isinstance(refused, dict) and refused:
            logger.warning('[mail] recipients refused : %s', refused)
        logger.info('[mail] sent %r (%s, attached: %s) to=%s cc=%s via %s in %.1fs', self.subject,
                    size_text(size), ', '.join(p.name for p, _ in attachments) or 'nothing',
                    mail_to, mail_cc, mail_server, time() - start)
