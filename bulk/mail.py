import re
import smtplib
from datetime import datetime
from email.message import EmailMessage
from html import escape
from pathlib import Path
from time import time
from urllib.parse import urlsplit
from zipfile import ZIP_DEFLATED, ZipFile

from config import (email_lines, email_rows, mail_cc, mail_from, mail_max_size,
                    mail_server, mail_timeout, mail_to)
from funcs import State, duration, logger, nice_time
from pdf import PDF, write_pdf
from version import BUILD

# output/report.html: the web report, every gateway and every output line
# (the Summary mail's body is the same report, capped at email_rows /
# email_lines). It is in the zip and uploaded on its own; it is never
# attached (Outlook flags .html attachments).
REPORT = 'report.html'

# output/mail/: the pdf (attached to the Summary) and the zip of every output
# file (uploaded to nginx, never mailed), kept out of the zip
MAIL = 'mail'

# The archive is a zip (deflate, level 9): Windows opens a deflate zip
# without extra tools.
ZIP_LEVEL = 9

# each run sends one mail, '<subject> | Summary': the report, the pdf attached,
# and the link to the run on nginx (report.html, the pdf and the zip, upload.py)
SUMMARY = 'Summary'
SEP = ' | '
LINK = 'color:#2d6df6'   # links in the html body

# the small 'Build: <id>' line at the end of every html body (and its plain-text twin)
BUILD_STYLE = 'margin:14px 0 0 0;font-size:11px;color:#999'


def build_html():
    return f'<p style="{BUILD_STYLE}">Build: {escape(BUILD)}</p>'


def links(lead, urls, tail):
    """(plain text, html) of lead + the urls joined by ' and ' + tail. Plain text
    shows each url; the html links each one under the page's name (the last part
    of its path: bulk), followed by its host when the urls are on more than one
    host."""
    text = lead + ' and '.join(urls) + tail
    many = len({urlsplit(u).hostname for u in urls}) > 1

    def link(url):
        parts = urlsplit(url)
        name = parts.path.rstrip('/').rsplit('/', 1)[-1] or parts.hostname
        host = f' ({escape(parts.hostname)})' if many else ''
        return f'<a href="{escape(url)}" style="{LINK}">{escape(name)}</a>{host}'
    return text, escape(lead) + ' and '.join(link(u) for u in urls) + escape(tail)


# Inline styles only: Outlook ignores <style> blocks, Thunderbird honours both.
FONT = "font-family:Segoe UI,Arial,Helvetica,sans-serif;font-size:13px;color:#222"
TH = ("text-align:left;padding:6px 10px;border:1px solid #cfd4da;"
      "background:#e9edf2;font-weight:bold;white-space:nowrap")
TD = "padding:5px 10px;border:1px solid #cfd4da;vertical-align:top"
TD_NUM = TD + ";text-align:right;white-space:nowrap"
TD_PRE = TD + ";font-family:Consolas,Courier New,monospace;font-size:12px;white-space:pre-wrap"
H2 = "font-size:15px;margin:22px 0 8px 0;color:#1a3d6d"
STATUS_COLOURS = {'ok': '#1e7b34', 'file copied': '#1e7b34'}


def pre_html(text):
    """Command output for a table cell. Outlook and webmail drop
    white-space:pre-wrap, so each line ends in <br> and runs of spaces (and
    leading ones) are &nbsp;, keeping the columns lined up."""
    def spaces(m):
        return '&nbsp;' * len(m.group())
    return '<br>'.join(re.sub(r'^ +| {2,}', spaces, escape(line))
                       for line in str(text).split('\n'))


def output_lines(text):
    """Command output as shown in the report: lines as returned (tabs
    expanded, control characters blanked, trailing spaces trimmed), blank
    lines dropped."""
    text = re.sub(r'[^ -~\t\n]', ' ', text).expandtabs(8)
    return [line.rstrip() for line in text.splitlines() if line.strip()]


def html_table(headers, rows, numeric=(), pre=()):
    """One bordered table; numeric names the right-aligned columns, pre the
    ones shown as command output (monospace, line breaks and spacing kept)."""
    head = ''.join(f'<th style="{TH}">{escape(str(h))}</th>' for h in headers)
    body = []
    for i, row in enumerate(rows):
        shade = ';background:#f7f9fb' if i % 2 else ''
        cells = []
        for c, v in enumerate(row):
            style = TD_NUM if headers[c] in numeric else TD_PRE if headers[c] in pre else TD
            if headers[c] == 'Status':
                colour = STATUS_COLOURS.get(str(v).split(',')[0], '#b3261e')
                style += f';color:{colour};font-weight:bold'
            value = pre_html(v) if headers[c] in pre else escape(str(v))
            cells.append(f'<td style="{style + shade}">{value}</td>')
        body.append(f'<tr>{"".join(cells)}</tr>')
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


def size_text(n):
    """A byte count as '512 B', '14.2 KB' or '26.3 MB'."""
    if n < 1024:
        return f'{n} B'
    if n < 1024 ** 2:
        return f'{n / 1024:.1f} KB'
    return f'{n / 1024 ** 2:.1f} MB'


def short_reason(reason, gw):
    """A failure without the gateway IP it ends with ('... : Timeout : 10.1.1.1')."""
    return reason[:-len(f' : {gw}')] if reason.endswith(f' : {gw}') else reason


# The message goes to the server in pieces this big, each with its own
# mail_timeout: Python gives one sendall of the whole message a single
# timeout, which a 25 MB upload on a slow link cannot meet.
MAIL_CHUNK = 1024 * 1024


class ProgressSMTP(smtplib.SMTP):
    """smtplib.SMTP that uploads a large message in MAIL_CHUNK pieces and logs
    how far it got, so a slow upload can be told apart from a stuck one."""

    def send(self, s):
        if isinstance(s, str) or len(s) <= MAIL_CHUNK:
            return super().send(s)
        total, sent, start, report = len(s), 0, time(), 10
        view = memoryview(s)
        logger.info('[mail] uploading %s', size_text(total))
        while sent < total:
            super().send(view[sent:sent + MAIL_CHUNK])
            sent = min(sent + MAIL_CHUNK, total)
            percent = sent * 100 // total
            if percent >= report:
                took = max(time() - start, 0.001)
                logger.info('[mail] sent %s of %s (%s%%) in %s, %s/s', size_text(sent),
                            size_text(total), percent, duration(took), size_text(int(sent / took)))
                report = percent // 10 * 10 + 10
        logger.info('[mail] upload done; waiting for the server to accept the message')


class Mail(State):

    def _results(self):
        """(domain, gateway, status, output lines) for every gateway worked on."""
        results = []
        for domain, gws in self.inventory.items():
            for gw in gws:
                if gw in self.stdout:
                    status = 'ok'
                elif gw in self.failures:
                    status = short_reason(self.failures[gw], gw)
                elif self.mv is not None:
                    status = 'file copied, started' if self.exc else 'file copied'
                else:
                    status = 'not run'
                results.append((domain, gw, status, output_lines(self.stdout.get(gw, ''))))
        return results

    def _totals(self, results):
        done = sum(1 for r in results if r[2] == 'ok' or r[2].startswith('file copied'))
        totals = [(len(self.inventory), 'Domains'), (len(results), 'Gateways'),
                  (done, 'Succeeded'), (len(self.cprid), 'No output / CPRID (NULL BUF)'),
                  (len(self.failed), 'Other gateway failures')]
        discovery = sum(1 for k in self.failures if k.startswith('domain:'))
        if discovery:
            totals.append((discovery, 'Domain discovery failures'))
        return totals

    def _work(self):
        """What the run did, one line each."""
        work = []
        if self.command is not None:
            lines = self.command.strip().splitlines() or ['']
            more = f' (+{len(lines) - 1} more lines)' if len(lines) > 1 else ''
            work.append(f'Command: {lines[0]}{more}')
        if self.mv is not None:
            work.append(f'File: {self.mv} copied to {self.remote}'
                        + (', then started' if self.exc else ''))
        if self.invfiles:
            work.append(f'Inventory: {", ".join(self.invfiles)}')
        return work

    def _header(self, subject):
        """(plain text, html) of the subject, run time and what the run covered."""
        mode = 'SMS' if self.sms else 'MDM'
        intro = (f'Target {self.targetdomain} ({mode}), {len(self.inventory)} domains, '
                 f'started {nice_time(datetime.fromtimestamp(self.started))}.')
        lines = [f'Run time: {duration(time() - self.started)}', intro] + self._work()
        text = f'{subject}\n' + ''.join(f'{line}\n' for line in lines)
        html = (f'<p style="font-size:16px;font-weight:bold;margin:0 0 4px 0;color:#1a3d6d">'
                f'{escape(subject)}</p>'
                + ''.join(f'<p style="margin:0 0 4px 0;color:#555">{escape(line)}</p>'
                          for line in lines))
        return text, html

    def _where(self):
        """[(plain text, html)] of the Summary's lines saying where everything is:
        the attached pdf and report.html, then 'Files can be found at ...': the
        run's page on every upload target (self.upload_pages; the html link reads
        'bulk'), else this run's output folder on the management server and
        why the files are not on nginx."""
        lead = (f'Every gateway and every output line is in {PDF.name} (attached), where '
                f'each output is printed as returned, and in {REPORT} with the files.')
        pages = list(self.upload_pages or ())
        if pages:
            files = links('Files can be found at ', pages, '.')
        else:
            text = (f'Files can be found in {self.fout} on the management server '
                    f'({self.upload_note or "not uploaded"}).')
            files = (text, escape(text))
        return [(lead, escape(lead)), files]

    def _report(self, subject, capped, note=''):
        """(plain text, html) of the report. capped: tables stop at email_rows
        and each gateway's output at email_lines (the mail body); uncapped is
        report.html."""
        results = self._results()
        failures = sorted(self.failures.items())
        rows_cap = email_rows if capped else None
        lines_cap = email_lines if capped else None
        head_text, head_html = self._header(subject)
        notes = [(note, escape(note))] if note else []   # (plain text, html)
        if capped:
            notes += self._where()
        text = [head_text + ''.join(f'{t}\n' for t, _ in notes)]
        html = [f'<div style="{FONT}">', head_html,
                *(f'<p style="margin:0 0 6px 0;color:#555">{h}</p>' for _, h in notes)]

        def section(title, headers, rows, total, numeric=(), pre=(), text_rows=None):
            more = (f'First {len(rows)} of {total} shown; every row is in {REPORT}.'
                    if len(rows) < total else '')
            text.append(f'[{title}]\n{text_table(headers, text_rows or rows)}'
                        + (f'  {more}\n' if more else ''))
            html.append(f'<p style="{H2}">{escape(title)} ({total})</p>'
                        + html_table(headers, rows, numeric, pre)
                        + (f'<p style="margin:4px 0 0 0;color:#777">{escape(more)}</p>'
                           if more else ''))

        def output(lines):
            shown = lines[:lines_cap]
            if len(shown) < len(lines):
                shown.append(f'... {len(lines) - len(shown)} more lines in {REPORT}')
            return '\n'.join(shown)

        totals = self._totals(results)
        section('Totals', ('Count', 'Item'), totals, len(totals), numeric=('Count',))
        shown = results[:rows_cap]
        section('Results', ('Domain', 'Gateway', 'Status', 'Output'),
                [(d, gw, s, output(lines)) for d, gw, s, lines in shown], len(results),
                pre=('Output',),
                text_rows=[(d, gw, s, len(lines)) for d, gw, s, lines in shown])
        shown = failures[:rows_cap]
        section('Failures', ('Object', 'Reason'), shown, len(failures))

        # plain text: each gateway's output under its name
        text.append('[Output]\n' + (''.join(
            f'  {gw} ({d})\n' + ''.join(f'    {line}\n' for line in output(lines).splitlines())
            for d, gw, s, lines in results[:rows_cap] if lines) or '  none\n'))
        text.append(f'Build: {BUILD}\n')
        html.append(build_html())
        html.append('</div>')
        return '\n'.join(text), ''.join(html)

    def _tables(self):
        """The pdf's tables: (title, headers, rows of strings)."""
        results = self._results()
        run = [('Target', f'{self.targetdomain} ({"SMS" if self.sms else "MDM"})'),
               ('Started', nice_time(datetime.fromtimestamp(self.started))),
               ('Run time', duration(time() - self.started))]
        run += [tuple(line.split(': ', 1)) for line in self._work()]
        return [
            ('Run', ('Item', 'Value'), run),
            ('Totals', ('Count', 'Item'),
             [(str(n), item) for n, item in self._totals(results)]),
            ('Results', ('Domain', 'Gateway', 'Status', 'Lines'),
             [(d, gw, s, str(len(lines))) for d, gw, s, lines in results]),
            ('Failures', ('Object', 'Reason'), sorted(self.failures.items())),
        ]

    def _blocks(self):
        """The pdf's output section: (title, text lines) per gateway that
        answered, its output as returned (spacing kept, control characters
        blanked)."""
        return [(f'{gw}  ({d})', re.sub(r'[^ -~\t\n]', ' ', self.stdout[gw]).splitlines())
                for d, gw, s, lines in self._results() if gw in self.stdout]

    def reportfiles(self):
        """output/report.html and output/mail/bulk.pdf. A failure is
        logged; the mail goes without it."""
        try:
            _, html = self._report(self.subject, capped=False)
            Path(self.fout, REPORT).write_text(themed_page(
                '<!doctype html>\n<html><head><meta charset="utf-8">'
                f'<title>{escape(self.subject)}</title></head>'
                f'<body style="margin:16px">{html}</body></html>\n', 'bulk-theme'), encoding='utf-8')
            logger.info('[mail] wrote %s/%s', self.fout, REPORT)
        except Exception:
            logger.exception('[mail] %s', REPORT)
        try:
            write_pdf(self._tables(), Path(self.fout) / PDF,
                      f'{self.subject}   {datetime.now():%Y-%m-%d %H:%M}   build {BUILD}',
                      blocks=self._blocks())
        except Exception:
            logger.exception('[mail] %s', PDF)

    def mailzip(self):
        """output/mail/bulk_<time>.zip of every output file but mail/: uploaded with
        the report (the run's one-file download on /bulk/), never mailed."""
        out = Path(self.fout)
        archive = out / MAIL / f'bulk_{int(time())}.zip'
        archive.parent.mkdir(parents=True, exist_ok=True)
        with ZipFile(archive, 'w', ZIP_DEFLATED, compresslevel=ZIP_LEVEL) as bundle:
            for t in sorted(out.rglob('*')):
                if t.is_file() and t.relative_to(out).parts[0] != MAIL:
                    logger.info('[mail] adding %s', t)
                    bundle.write(t, arcname=t.relative_to(out).as_posix())
        logger.info('[mail] archive %s : %s', archive, size_text(archive.stat().st_size))
        self.archive = archive
        return archive

    def _message(self, subject, bodies):
        """An html mail with a plain-text fallback, to mail_to / mail_cc."""
        msg = EmailMessage()
        msg['Subject'] = subject
        msg['From'] = mail_from
        msg['To'] = ', '.join(mail_to)
        if mail_cc:
            msg['Cc'] = ', '.join(mail_cc)
        text, html = bodies
        msg.set_content(text)                      # plain-text fallback
        msg.add_alternative(html, subtype='html')  # what Outlook / Thunderbird show
        return msg

    def ugotmail(self):
        """One mail, the Summary: the report as the body, the pdf attached, and
        where report.html and the zip are (the run's page on nginx, see _where;
        run upload_results() first). Nothing else is mailed: the output files
        go to nginx."""
        pdf = Path(self.fout) / PDF
        summary = f'{self.subject}{SEP}{SUMMARY}'
        try:
            self._send(summary, lambda note: self._report(summary, capped=True, note=note),
                       [(pdf, 'pdf')] if pdf.is_file() else [])
        except Exception as e:
            raise RuntimeError(f'mail not sent: {summary!r}: {type(e).__name__}: {e}') from e

    def _send(self, subject, bodies, attachments):
        """Send one mail; bodies(note) gives its (text, html). A mail over
        mail_max_size or the server's advertised SIZE goes without its
        attachments, with a note saying where they are."""
        msg = self._message(subject, bodies(''))
        for path, subtype in attachments:
            logger.info('[mail] attaching %s : %s', path, size_text(path.stat().st_size))
            msg.add_attachment(path.read_bytes(), maintype='application',
                               subtype=subtype, filename=path.name)
        step, start = 'connect', time()
        try:
            with ProgressSMTP(mail_server, timeout=mail_timeout) as server:
                step = 'ehlo'
                server.ehlo()
                limit, source = mail_max_size, 'mail_max_size'
                advertised = str(server.esmtp_features.get('size', '')).strip()
                if advertised.isdigit() and 0 < int(advertised) < limit:
                    limit, source = int(advertised), f'{mail_server} SIZE'
                # base64 makes an attachment about a third bigger than the file
                size = len(msg.as_bytes())
                if attachments and size > limit:
                    names = ', '.join(f'{p.name} ({size_text(p.stat().st_size)})'
                                      for p, _ in attachments)
                    note = (f'Not attached: {names}. The mail would be {size_text(size)}, '
                            f'over the {size_text(limit)} limit ({source}). On the '
                            f'management server in {Path(self.fout) / MAIL}.')
                    logger.warning('[mail] %r : %s', subject, note)
                    msg = self._message(subject, bodies(note))
                    size = len(msg.as_bytes())
                logger.info('[mail] %r : message %s, to=%s cc=%s, server %s', subject,
                            size_text(size), mail_to, mail_cc, mail_server)
                # send_message delivers to every address in To and Cc
                step = 'send'
                refused = server.send_message(msg)
                step = 'quit'
        except Exception as e:
            logger.error('[mail] %r failed at %s after %s : %s: %s', subject, step,
                         duration(time() - start), type(e).__name__, e)
            raise
        if refused:
            logger.warning('[mail] recipients refused : %s', refused)
        logger.info('[mail] sent %r to=%s cc=%s via %s in %s', subject, mail_to, mail_cc,
                    mail_server, duration(time() - start))


# ---- the web page copy: Auto / Light / Dark switch (the mail keeps its fixed light colours) ----
# Every inline #hex colour becomes var(--<b|f><hex>, #hex): the light theme is the mail's own
# colours (the fallback), dark sets the variables below. b = a background, f = text / border.
DARK = {('b', 'e9edf2'): '222833',
        ('b', 'f7f9fb'): '161a21',
        ('f', '1a3d6d'): '9ec2f5',
        ('f', '1e7b34'): '47cd89',
        ('f', '222222'): 'e4e7ec',
        ('f', '555555'): '98a2b3',
        ('f', '777777'): '8a94a6',
        ('f', '999999'): '737d8f',
        ('f', 'b3261e'): 'f97066',
        ('f', 'cfd4da'): '2b313c'}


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
    the choice kept in localStorage under <key>."""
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
