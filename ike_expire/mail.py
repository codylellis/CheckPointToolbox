"""The run's mail: the certificates that are expired or expire soon, then every valid IKE certificate.

Every run mails (-ne for none) to mail_to / mail_cc through mail_server
(config.py, or config_local.py), with ike_expire.csv / .pdf attached
(mail_attach) and a link to the web page (page_url, see page_link). The subject carries the
number of certificates that need attention: 'IKE Expire (2 expiring/expired)'.
"""
import os
import smtplib
from email.message import EmailMessage
from html import escape

from certs import counts
from config import mail_attach, mail_cc, mail_from, mail_server, mail_timeout, mail_to, page_url
from log import logger
from version import BUILD

FONT = "font-family:Segoe UI,Arial,Helvetica,sans-serif;font-size:13px;color:#222"
TH = ("text-align:left;padding:6px 10px;border:1px solid #cfd4da;"
      "background:#e9edf2;font-weight:bold;white-space:nowrap")
TD = "padding:5px 10px;border:1px solid #cfd4da;vertical-align:top"
H2 = "font-size:15px;margin:22px 0 8px 0;color:#1a3d6d"
COLORS = {'expired': '#9f1239', 'critical': '#d92d20', 'expiring': '#b54708', 'ok': '#067647'}
MIME = {'.csv': ('text', 'csv'), '.pdf': ('application', 'pdf')}


def page_link(server):
    """page_url for this server: {server} replaced, or '#<server>' appended; '' for no link."""
    if not page_url:
        return ''
    return page_url.replace('{server}', server) if '{server}' in page_url else f'{page_url}#{server}'


def left_text(r):
    return f'EXPIRED ({abs(r["days_left"])} d ago)' if r['days_left'] < 0 else f'{r["days_left"]} days'


def html_table(rows):
    head = ''.join(f'<th style="{TH}">{h}</th>' for h in
                   ('Status', 'Gateway', 'Domain', 'CMA', 'Expires', 'Days left'))
    body = []
    for i, r in enumerate(rows):
        shade = ';background:#f7f9fb' if i % 2 else ''
        color = COLORS[r['status']]
        body.append(
            f'<tr><td style="{TD}{shade};color:{color};font-weight:bold">{r["status"]}</td>'
            f'<td style="{TD}{shade};font-weight:bold">{escape(r["gateway"])}</td>'
            f'<td style="{TD}{shade}">{escape(r["domain"])}</td><td style="{TD}{shade}">{escape(r["cma"])}</td>'
            f'<td style="{TD}{shade};white-space:nowrap">{r["not_after"]}</td>'
            f'<td style="{TD}{shade};text-align:right;white-space:nowrap;color:{color};font-weight:bold">'
            f'{left_text(r)}</td></tr>')
    return f'<table style="border-collapse:collapse">{"<tr>" + head + "</tr>"}{"".join(body)}</table>'


def text_table(rows):
    out = [f'{"Status":<9} {"Gateway":<30} {"Domain":<20} {"Expires":<17} {"Days left":>18}', '-' * 98]
    out += [f'{r["status"]:<9} {r["gateway"]:<30} {(r["domain"] or r["cma"]):<20} {r["not_after"]:<17} '
            f'{left_text(r):>18}' for r in rows]
    return '\n'.join(out)


class Mail:

    def __init__(self, subject, server, warn_days, alert_days):
        self.subject, self.server = subject, server
        self.warn_days, self.alert_days = warn_days, alert_days

    def build(self, rows, checked, failed, attachments=()):
        c = counts(rows)
        bad = [r for r in rows if r['status'] != 'ok']
        msg = EmailMessage()
        msg['From'] = mail_from
        msg['To'] = ', '.join(mail_to)
        if mail_cc:
            msg['Cc'] = ', '.join(mail_cc)
        msg['Subject'] = f'{self.subject} ({len(bad)} expiring/expired)'
        link = page_link(self.server)
        lead = (f'{len(bad)} IKE certificate(s) on {self.server} are expired or expire within '
                f'{self.alert_days} days ({c["expired"]} expired, {c["critical"]} within {self.warn_days} days).')
        facts = f'{len(rows)} valid IKE certificate(s) from {len(checked)} CA(s): {", ".join(checked) or "none"}.'

        text = [lead, facts]
        if failed:
            text.append('NOT checked: ' + '; '.join(failed))
        if link:
            text.append(f'Web page: {link}')
        if bad:
            text += ['', 'Expired / expiring:', text_table(bad)]
        text += ['', f'All valid IKE certificates ({len(rows)}):', text_table(rows) if rows else 'none']
        text += ['', f'Build: {BUILD}']
        msg.set_content('\n'.join(text) + '\n')

        parts = [f'<p style="margin:0 0 6px 0"><b>{escape(lead)}</b></p>',
                 f'<p style="margin:0;color:#555">{escape(facts)}</p>']
        if failed:
            parts.append('<p style="margin:10px 0 0 0;color:#d92d20"><b>NOT checked:</b> '
                         + escape('; '.join(failed)) + '</p>')
        if link:
            parts.append(f'<p style="margin:10px 0 0 0"><a href="{escape(link)}">Open the IKE certificate page</a></p>')
        if bad:
            parts += [f'<h2 style="{H2}">Expired / expiring ({len(bad)})</h2>', html_table(bad)]
        parts += [f'<h2 style="{H2}">All valid IKE certificates ({len(rows)})</h2>',
                  html_table(rows) if rows else '<p>none</p>']
        parts.append(f'<p style="margin:18px 0 0 0;color:#999;font-size:11px">Build: {BUILD}</p>')
        msg.add_alternative(f'<html><body style="{FONT}">{"".join(parts)}</body></html>', subtype='html')

        for path in attachments if mail_attach else ():
            maintype, subtype = MIME.get(os.path.splitext(path)[1], ('application', 'octet-stream'))
            with open(path, 'rb') as f:
                msg.add_attachment(f.read(), maintype=maintype, subtype=subtype,
                                   filename=os.path.basename(path))
        return msg

    def send(self, rows, checked, failed, attachments=()):
        msg = self.build(rows, checked, failed, attachments)
        logger.info('[mail] %r to=%s cc=%s via %s', msg['Subject'], mail_to, mail_cc, mail_server)
        with smtplib.SMTP(mail_server, timeout=mail_timeout) as s:
            s.send_message(msg, from_addr=mail_from, to_addrs=list(mail_to) + list(mail_cc))
        logger.info('[mail] sent %r', msg['Subject'])
