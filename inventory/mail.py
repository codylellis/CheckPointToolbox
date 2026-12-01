import json
import smtplib
import socket
from datetime import datetime
from email.message import EmailMessage
from html import escape
from pathlib import Path
from time import time
from urllib.parse import urlsplit
from zipfile import ZIP_DEFLATED, ZipFile

from config import (email_rows, fout, mail_cc, mail_from, mail_max_size,
                    mail_server, mail_timeout, mail_to)
from funcs import State, atomic_write, duration, logger, nice_time
from gwinventory import INVENTORY_COLUMNS, THREAT_COLUMNS, gwinventory_order, threat_order
from management import FW_MGMT_SMS_TYPES, FW_MGMT_TYPES
from mgmtinventory import MGMT_INVENTORY_COLUMNS, mgmtinventory_order
from pdf import PDF
from upload import page_urls
from vpn import VPN_MAIL_COLUMNS, vpn_mail_rows

# output/mail/: what the mail is made of, enough for -r to send it again on
# its own: the pdf (attached to the Summary), MAIL_JSON (the data of the
# Summary's body) and the archive of every report (never mailed: it is
# uploaded with the rest of output/, the one-file download on the
# /inventory/ page)
MAIL = 'mail'
MAIL_JSON = 'mail.json'

# The archive is a zip (deflate, level 9): Windows opens a deflate zip without
# extra tools.
ZIP_LEVEL = 9

# each run sends one mail, '<subject> - Summary': the report tables, the pdf
# attached. The report files themselves go to nginx (upload.py), not in a mail.
SUMMARY = 'Summary'

# links in the html body
LINK = 'color:#2d6df6'

# Inline styles only: Outlook ignores <style> blocks, Thunderbird honours both.
FONT = "font-family:Segoe UI,Arial,Helvetica,sans-serif;font-size:13px;color:#222"
TH = ("text-align:left;padding:6px 10px;border:1px solid #cfd4da;"
      "background:#e9edf2;font-weight:bold;white-space:nowrap")
TD = "padding:5px 10px;border:1px solid #cfd4da;vertical-align:top"
TD_NUM = TD + ";text-align:right;white-space:nowrap"
H2 = "font-size:15px;margin:22px 0 8px 0;color:#1a3d6d"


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


def size_text(n):
    """A byte count as '512 B', '14.2 KB' or '26.3 MB'."""
    if n < 1024:
        return f'{n} B'
    if n < 1024 ** 2:
        return f'{n / 1024:.1f} KB'
    return f'{n / 1024 ** 2:.1f} MB'


# The message goes to the server in pieces this big, each with its own
# mail_timeout: Python gives one sendall of the whole message a single
# timeout, which a 30 MB upload on a slow link cannot meet.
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


# totals kept in total_object_count but left out of the mail's Totals table
MAIL_HIDDEN_TOTALS = ('Blackbox Main Gateways', 'Blackbox SMB Gateways',
                      'Gateways With An External Interface')

TOTALS_NOTE = ('These counts are of the objects defined in SmartConsole, without the '
               'out-of-the-box ones: Check Point\'s predefined objects and objects '
               'inherited from the Global domain are not counted.')


class Mail(State):

    def _sections(self):
        """(title, headers, rows, numeric columns, note under the table) for
        every report section."""
        sections = [
            ('Totals', ('Count', 'Object'),
             [(n, label) for label, n in self.counts.items()
              if label not in MAIL_HIDDEN_TOTALS], ('Count',), TOTALS_NOTE),
            ('Management Inventory', MGMT_INVENTORY_COLUMNS,
             [[r[c] for c in MGMT_INVENTORY_COLUMNS]
              for r in sorted(self.mgmtinventory_rows, key=mgmtinventory_order)], (),
             self._mgmt_note()),
            ('Gateway Inventory', INVENTORY_COLUMNS,
             [[r[c] for c in INVENTORY_COLUMNS]
              for r in sorted(self.gwinventory_rows, key=gwinventory_order)], (), ''),
            ('Threat Prevention (IPS / Anti-Virus / Anti-Bot)',
             [c.replace('_', ' ') for c in THREAT_COLUMNS],
             [[r.get(c, '') for c in THREAT_COLUMNS]
              for r in sorted(self.threat_rows, key=threat_order)], (),
             'IPS Last Update is when the domain\'s management server last updated IPS '
             '(show ips-status); IPS Version is the version on the gateway. Access Policy '
             'is from fw stat, Threat Policy from fw stat -b AMW.'),
            ('Failures', ('Object', 'Reason'), sorted(self.failures.items()), (), ''),
        ]
        if self.fwmgmt:
            # -g reads no gateway or management server: no empty inventory tables
            sections = [s for s in sections if s[0] in ('Totals', 'Failures')]
        # the VPN stage skipped (-nv, -g) or no community found: no empty table
        if any(self.vpn_communities.values()):
            sections.insert(-1, (
                'VPN Communities', VPN_MAIL_COLUMNS, vpn_mail_rows(self.vpn_communities), (),
                'Meshed and star communities of every domain; the gateways, their VPN domains '
                'and the shared secret status are in vpn/ (vpn_gateways, vpn_communities).'))
        return sections

    def _out(self):
        """The directory the mail files are written to and read from: the staging
        directory during a run (self.outdir), this module's fout otherwise."""
        return Path(self.outdir) if self.outdir else Path(fout)

    def _shown(self, path):
        """path as it will be called once staging is swapped into output/ (for the
        log: the staging directory's name never appears)."""
        if not self.outdir:
            return path
        try:
            return Path(fout) / Path(path).relative_to(self.outdir)
        except ValueError:
            return path

    @staticmethod
    def _mgmt_note():
        """The note under the Management Inventory table (not in a -g mail)."""
        return ('Every MDM / MLM / SmartEvent / log server in management.json, read over '
                'CPRID. domain-ip is where cprid_util runs from: the MDS for the MDS level '
                "and Global, the domain's CMA for a server defined in a domain.")

    def _header(self, subject):
        """(plain text, html) of the subject, run time and what the run covered."""
        mode = 'SMS' if self.sms else 'MDM'
        target = f'Target {self.targetdomain} ({mode}), {len(self.domainlist)} domains'
        if self.fwmgmt:
            kept = FW_MGMT_SMS_TYPES if self.sms else FW_MGMT_TYPES
            target += (f', firewall / management only (-g: gateways and {" / ".join(kept)} '
                       'servers, CPRID port tested, nothing read from them; only the files '
                       '-g writes were replaced, the others are the last full run\'s)')
        if self.resend:
            took = self.run_time
            finished = (nice_time(datetime.fromtimestamp(self.run_finished))
                        if self.run_finished else 'unknown')
            intro = f'{target}, finished {finished}, resent {nice_time(datetime.now())}.'
        else:
            took = duration(time() - self.started)
            intro = f'{target}, started {nice_time(datetime.fromtimestamp(self.started))}.'
        text = f'{subject}\nRun time: {took}\nBuild: {self.build}\n{intro}\n'
        html = (f'<p style="font-size:16px;font-weight:bold;margin:0 0 4px 0;color:#1a3d6d">'
                f'{escape(subject)}</p>'
                f'<p style="margin:0 0 4px 0">Run time: <b>{took}</b></p>'
                f'<p style="margin:0 0 4px 0;color:#777;font-size:11px">'
                f'Build: {escape(str(self.build))}</p>'
                f'<p style="margin:0 0 6px 0;color:#555">{escape(intro)}</p>')
        return text, html

    def _where(self, archive=''):
        """(plain text, html) of the 'Files can be found at ...' line: the nginx
        page of every upload target when this run uploaded the files (the html
        link reads 'inventory'), else output/ on this server, why the
        files are not on nginx and archive, the zip's name ('' when there is none)."""
        local = f'{fout} on {socket.gethostname()}'
        zipped = f'; all of them in one zip: {MAIL}/{archive}' if archive else ''
        pages = page_urls()
        if self.resend:
            # nothing is uploaded by -r: nginx has whatever the last full run sent
            if pages:
                return self._links('Files can be found at ', pages,
                                   f' (the last full run\'s upload) and in {local}.')
            return self._links(f'Files can be found in {local}{zipped}.', [], '')
        if self.upload and 'upload' not in self.failures:
            return self._links('Files can be found at ', pages, '.')
        why = ('the upload to nginx failed, see Failures' if self.upload
               else f'not uploaded: {self.upload_note or "off"}')
        return self._links(f'Files can be found in {local} ({why}){zipped}.', [], '')

    @staticmethod
    def _links(lead, urls, tail):
        """(plain text, html) of lead + the urls joined by ' and ' + tail. Plain
        text shows each url; the html links each one under the page's name (the
        last part of its path: inventory), followed by its host when
        the urls are on more than one host."""
        text = lead + ' and '.join(urls) + tail
        many = len({urlsplit(u).hostname for u in urls}) > 1

        def link(url):
            parts = urlsplit(url)
            name = parts.path.rstrip('/').rsplit('/', 1)[-1] or parts.hostname
            host = f' ({escape(parts.hostname)})' if many else ''
            return f'<a href="{escape(url)}" style="{LINK}">{escape(name)}</a>{host}'
        html = escape(lead) + ' and '.join(link(u) for u in urls) + escape(tail)
        return text, html

    def _bodies(self, archive='', pdf=''):
        """Return (plain text, html) versions of the Summary mail; archive is the
        zip's name, pdf the name of the attached pdf ('' when there is none)."""
        head_text, head_html = self._header(f'{self.subject} - {SUMMARY}')
        where_text, where_html = self._where(archive)
        lines = ([(f'Attached: {pdf}, the reports as tables.',
                   escape(f'Attached: {pdf}, the reports as tables.'))] if pdf else [])
        lines.append((where_text, where_html))
        text = [head_text + ''.join(f'{t}\n' for t, _ in lines)]
        html = [f'<div style="{FONT}">', head_html,
                *(f'<p style="margin:0 0 6px 0;color:#555">{h}</p>' for _, h in lines)]
        for title, headers, rows, numeric, note in self._sections():
            shown = rows[:email_rows]
            more = (f'First {len(shown)} of {len(rows)} shown; every row is in the report files.'
                    if len(rows) > len(shown) else '')
            text.append(f'[{title}]\n{text_table(headers, shown)}'
                        + ''.join(f'  {line}\n' for line in (more, note) if line))
            html.append(f'<p style="{H2}">{escape(title)} ({len(rows)})</p>'
                        + html_table(headers, shown, numeric)
                        + ''.join(f'<p style="margin:4px 0 0 0;color:#777">{escape(line)}</p>'
                                  for line in (more, note) if line))
        html.append('</div>')
        return '\n'.join(text), ''.join(html)

    def mailfiles(self):
        """output/mail/ (see MAIL), written after every other output file;
        return the archive."""
        out = self._out()
        folder = out / MAIL
        folder.mkdir(parents=True, exist_ok=True)
        archive = folder / f'inventory_{int(time())}.zip'
        # every report folder (the pdf goes with the Summary); uploaded with output/
        with ZipFile(archive, 'w', ZIP_DEFLATED, compresslevel=ZIP_LEVEL) as bundle:
            for t in sorted(out.rglob('*')):
                if t.is_file() and t.relative_to(out).parts[0] != MAIL:
                    logger.info('[mail] adding %s', self._shown(t))
                    bundle.write(t, arcname=t.relative_to(out).as_posix())
        logger.info('[mail] archive %s : %s', self._shown(archive),
                    size_text(archive.stat().st_size))
        atomic_write(folder / MAIL_JSON, json.dumps({
            'build': self.build,
            'archive': archive.name,
            'started': datetime.fromtimestamp(self.started).isoformat(timespec='seconds'),
            'finished': datetime.now().isoformat(timespec='seconds'),
            'target': self.targetdomain, 'mode': 'SMS' if self.sms else 'MDM',
            'scope': 'fw-mgmt' if self.fwmgmt else 'all',
            'domains': self.domainlist,
            'counts': self.counts,
            'management_inventory': self.mgmtinventory_rows,
            'gateway_inventory': self.gwinventory_rows,
            'threat': self.threat_rows,
            'vpn_communities': self.vpn_communities,
            'failures': self.failures}, indent=4))
        logger.info('[mail] wrote %s', self._shown(folder / MAIL_JSON))
        return archive

    def remail(self):
        """Mail the last run's Summary again from output/mail/ alone (mail.json and
        the pdf), discovering, rewriting and uploading nothing."""
        folder = self._out() / MAIL
        path = folder / MAIL_JSON
        if not path.is_file():
            raise RuntimeError(f'nothing to resend: {path} is missing (run the inventory first)')
        run = json.loads(path.read_text(encoding='utf-8'))
        # the zip is only named in the body; a resend works without it
        archive = folder / run['archive'] if run.get('archive') else None
        if archive is not None and not archive.is_file():
            archive = None
        # the build of the run that made the data; an older run has none
        self.build = run.get('build') or 'unknown (run before build ids)'
        self.targetdomain = run.get('target', '')
        self.sms = run.get('mode') == 'SMS'
        self.fwmgmt = run.get('scope') == 'fw-mgmt'
        self.domainlist = run.get('domains', [])
        stamp = lambda key: datetime.fromisoformat(run[key]).timestamp() if run.get(key) else None
        started, self.run_finished = stamp('started'), stamp('finished')
        self.run_time = (duration(self.run_finished - started)
                         if started and self.run_finished else 'unknown')
        self.counts = run.get('counts', {})
        self.mgmtinventory_rows = run.get('management_inventory', [])
        self.gwinventory_rows = run.get('gateway_inventory', [])
        self.threat_rows = run.get('threat', [])
        self.vpn_communities = run.get('vpn_communities', {})
        self.failures = run.get('failures', {})
        logger.info('[mail] resending the run that finished %s (%s gateways, %s failures)',
                    run.get('finished', 'unknown'), len(self.gwinventory_rows),
                    len(self.failures))
        self.ugotmail(archive)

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

    def ugotmail(self, archive=None):
        """One mail, the Summary: the report tables, the pdf attached, and where
        the report files are (the nginx pages, see _where). archive (mailfiles'
        zip) is only named, never attached. A run whose pdf failed sends the
        Summary without it."""
        pdf = self._out() / PDF
        pdf = pdf if pdf.is_file() else None
        summary = self._message(f'{self.subject} - {SUMMARY}',
                                self._bodies(archive.name if archive else '',
                                             pdf.name if pdf else ''))
        if pdf:
            logger.info('[mail] attaching %s : %s', pdf, size_text(pdf.stat().st_size))
            summary.add_attachment(pdf.read_bytes(), maintype='application',
                                   subtype='pdf', filename=pdf.name)
        try:
            self._send(summary)
        except Exception as e:
            raise RuntimeError(f'mail not sent: {summary["Subject"]!r}: '
                               f'{type(e).__name__}: {e}') from e

    def _send(self, msg):
        """Send one message, unless it is over mail_max_size or the size
        limit the server advertises (the limit is only logged then)."""
        # base64 makes an attachment about a third bigger than the file
        size = len(msg.as_bytes())
        logger.info('[mail] %r : message %s, to=%s cc=%s, server %s (timeout %ss per step)',
                    msg['Subject'], size_text(size), mail_to, mail_cc, mail_server,
                    mail_timeout)
        step, start = 'size check', time()
        try:
            if size > mail_max_size:
                raise RuntimeError(f'the message is {size_text(size)}; mail_max_size is '
                                   f'{size_text(mail_max_size)}')
            step = 'connect'
            with ProgressSMTP(mail_server, timeout=mail_timeout) as server:
                logger.info('[mail] connected to %s in %s', mail_server, duration(time() - start))
                step = 'ehlo'
                server.ehlo()
                step = 'size check'
                # 'SIZE 36700160': the largest message the server takes
                limit = str(server.esmtp_features.get('size', '')).strip()
                limit = int(limit) if limit.isdigit() else 0
                if limit and size > limit:
                    raise RuntimeError(f'the message is {size_text(size)}; {mail_server} '
                                       f'takes at most {size_text(limit)}')
                # send_message delivers to every address in To and Cc
                step = 'send'
                refused = server.send_message(msg)
                step = 'quit'
        except Exception as e:
            logger.error('[mail] %r failed at %s after %s : %s: %s', msg['Subject'], step,
                         duration(time() - start), type(e).__name__, e)
            raise
        if refused:
            logger.warning('[mail] recipients refused : %s', refused)
        logger.info('[mail] sent %r to=%s cc=%s via %s in %s', msg['Subject'], mail_to,
                    mail_cc, mail_server, duration(time() - start))
