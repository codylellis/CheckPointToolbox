import smtplib
import tarfile
from email.message import EmailMessage
from glob import glob
from pathlib import Path
from textwrap import dedent
from time import time

from config import (delete_after, last_login_days, deleted_subject, fout, mail_cc, mail_from, mail_server,
                    mail_to, warn_subject)
from funcs import LOGINS, State, logger
from version import BUILD
from report_html import build_html, build_notice_html


# shown when no login was found in the last last_login_days
NONE = f'none in {last_login_days} days'


def _table(rows):
    """Plain-text table of inactive administrators for the summary body."""
    if not rows:
        return '  (none)\n'
    lines = [f"  {'Administrator':30} {'Strikes':8} {'Last login':21} {'Email':35} Created"]
    for a in rows:
        strikes = f"{a['strikes']}/{delete_after}"
        lines.append(f"  {a['name']:30} {strikes:8} {a['last_login'] or NONE:21} "
                     f"{a['email'] or '(no email)':35} {a['created'][:10] or '-'}")
    return '\n'.join(lines) + '\n'


def _login(admin):
    stamp = admin['last_login']
    return f'{stamp[:10]} {stamp[11:16]} UTC' if stamp else NONE


def _lines(items):
    return ''.join(f'  {k}: {v}\n' for k, v in sorted(items.items())) or '  (none)\n'


class Mail(State):

    @staticmethod
    def _send(msg):
        # send_message delivers to every address in To and Cc
        with smtplib.SMTP(mail_server, timeout=30) as server:
            server.send_message(msg)

    # summary report to the system administrators (mail_to / mail_cc), results attached
    def ugotmail(self):
        fn = f'admin_audit_{int(time())}.tgz'
        tarf = Path(fout) / fn
        with tarfile.open(tarf, 'w:gz') as tar:
            for t in glob(f'{fout}/*.csv') + glob(f'{fout}/*.json'):
                logger.info('[mail] adding %s', t)
                tar.add(t, arcname=Path(t).name)

        rows = [self.admins[n] for n in self.inactive]
        counts = {}
        for a in self.admins.values():
            counts[a['status']] = counts.get(a['status'], 0) + 1

        msg = EmailMessage()
        msg['Subject'] = self.subject
        msg['From'] = mail_from
        msg['To'] = ', '.join(mail_to)
        if mail_cc:
            msg['Cc'] = ', '.join(mail_cc)
        # plain text for clients that will not render the html version
        msg.set_content(
            f'Management server: {self.hostname}\n'
            f'Window: {self.start} -> {self.end} ({self.days} days, {LOGINS} logins)\n'
            f'Log servers: {", ".join(self.log_servers) or "all"}\n'
            f'Enforcement: {self.mode()}\n'
            + (f"AUDIT LOGS INCOMPLETE: {'; '.join(sorted(self.log_incidents))}\n"
               if self.log_incidents else '')
            + f'Administrators: {len(self.admins)}  '
            + '  '.join(f'{k}: {v}' for k, v in sorted(counts.items())) + '\n\n'
            f'[Inactive - no {LOGINS} login in the last {self.days} days]\n'
            f'{_table(rows)}\n'
            f'[Active - last {LOGINS} login]\n'
            + (''.join(f"  {a['name']:30} {a['last_login'] or 'new, never'}\n"
                       for a in sorted(self.admins.values(), key=lambda a: a['name'])
                       if a['status'] in ('active', 'new')) or '  (none)\n') + '\n'
            '[Deleted this run]\n'
            f'{_lines(self.deleted)}\n'
            '[User notices sent]\n'
            f'{_lines(self.notified)}\n'
            '[Failures - audit query, deletion or user notice]\n'
            f'{_lines(self.failures)}\n'
            '[Excluded - not audited (exclude_admins / skip_auth_methods)]\n'
            + _lines({n: a['note'] for n, a in self.admins.items() if a['status'] == 'skipped'})
            + f'\nBuild: {BUILD}\n')
        msg.add_alternative(build_html(self), subtype='html')
        msg.add_attachment(tarf.read_bytes(), maintype='application',
                           subtype='gzip', filename=fn)
        self._send(msg)
        logger.info('[mail] sent %r to=%s cc=%s via %s', self.subject, mail_to, mail_cc, mail_server)

    def mode(self):
        if self.delete:
            return f'warn and delete on strike {delete_after}'
        if self.notify:
            return f'warn only (strike {delete_after} is reported, not deleted)'
        return 'report only (no strikes counted)'

    def _notice(self, name, subject, body, html):
        """Email one administrator at its own address only. True when sent."""
        admin = self.admins[name]
        msg = EmailMessage()
        msg['Subject'] = f'{subject} | {name}'
        msg['From'] = mail_from
        msg['To'] = admin['email']
        msg.set_content(f'{body.rstrip()}\n\nBuild: {BUILD}\n')  # plain text for clients that will not render html
        msg.add_alternative(html, subtype='html')
        try:
            self._send(msg)
        except Exception as e:
            logger.exception('[notice] %s', name)
            self.failures[name] = f'[notice] : {admin["email"]} : {e}'
            return False
        logger.info('[notice] %r sent to %s (%s)', subject, name, admin['email'])
        return True

    def warn_user(self, name):
        admin = self.admins[name]
        left = delete_after - admin['strikes']
        if left == 1:
            outcome = (f'If there is still no {LOGINS} login, the account will be\n'
                       'deleted at the next scheduled audit.')
        elif left > 1:
            outcome = (f'If there is still no {LOGINS} login, the account will be\n'
                       f'deleted {left} scheduled audits from now.')
        else:
            outcome = 'The account is due for deletion by the system administrators.'
        body = dedent(f'''\
            Hello,

            The Check Point Management administrator account "{name}" on
            {self.hostname} has no {LOGINS} login in the last {self.days} days
            ({self.start[:10]} to {self.end[:10]}).

            Last {LOGINS} login: {_login(admin)}

            This is notice {admin['strikes']} of {delete_after}.
            ''') + outcome + dedent(f'''

            If you still need this account, log in ({LOGINS}) before the
            next scheduled audit and reply to this email.

            Account created: {admin['created'][:10] or 'unknown'}
            Permission profile: {admin['profile'] or 'unknown'}
            ''')
        html = build_notice_html(self, admin, deleted=False, outcome=outcome.replace('\n', ' '))
        return self._notice(name, warn_subject, body, html)

    def deleted_user(self, name):
        admin = self.admins[name]
        body = dedent(f'''\
            Hello,

            The Check Point Management administrator account "{name}" on
            {self.hostname} has been deleted. It had no {LOGINS} login in
            {delete_after} consecutive scheduled audits ({self.days}-day window,
            latest {self.start[:10]} to {self.end[:10]}).

            Last {LOGINS} login: {_login(admin)}

            If you still need access, request a new account from the system administrators.

            Account created: {admin['created'][:10] or 'unknown'}
            Permission profile: {admin['profile'] or 'unknown'}
            ''')
        return self._notice(name, deleted_subject, body,
                            build_notice_html(self, admin, deleted=True))
