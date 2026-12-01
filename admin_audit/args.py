import argparse
from argparse import RawTextHelpFormatter
from textwrap import dedent
from time import time

from config import (cwd, delete_after, deletedlog, exclude_admins, fout, inactive_days, logfile,
                    log_servers,
                    login_products, mail_cc, mail_from, mail_server, mail_subject, mail_to,
                    min_strike_gap_hours, skip_auth_methods, statefile, upload_token, upload_url)
from funcs import LOGINS, State, logger, setup_logger
from version import BUILD


class Arguments(State):

    def args(self):
        parser = argparse.ArgumentParser(add_help=False,
            formatter_class=RawTextHelpFormatter,
            prog='python3 admin_audit.py',
            description=f'Warn, then delete, administrators with no {LOGINS} login in N days',
            epilog=dedent(f'''\
            [How]
            One API session for the run (System Data domain on MDM, which
            sees the administrators and the audit logs of every domain).
            show administrators; the email field on each administrator is
            where its notices are sent
            show logs, type audit, filtered by administrator:
              administrator:"<name>" AND operation:"Log In"
              AND product: {' / '.join(login_products)}
            on every log server, or only those given with -l.
            After a timeout, retry in shorter slices, newest first. Each step
            halves the timed-out span, capped at 180 days per slice. An empty
            slice advances the search back toward the original start date.
            Gaia OS logins (SSH, Expert Shell, Console, Web UI) do not count.

            [Status]
            active   - {LOGINS} login inside the window
            inactive - no {LOGINS} login inside the window
            new      - never logged in, created < new_admin_grace_days ago (no strike)
            skipped  - exclude_admins {exclude_admins} or authentication {skip_auth_methods}
            error    - audit query failed, see failures.json (no strike)
            deleted  - removed this run

            [Email]
            Every run mails the summary report to the system administrators
            (mail_to / mail_cc, SMTP server mail_server in config.py). -ne for none.
            A failed summary mail is logged ([mail] NOT sent), does not stop the
            upload and makes the exit code 2.
            With -n / -x the warning and deletion notices are mailed to the
            administrators themselves too, so -ne cannot be combined with them.

            [Enforcement]
            Opt-in: without -n / -x a run is a report only (no strikes counted).
            Each -n run an administrator is inactive is a strike (at most one
            per {min_strike_gap_hours}h). Strikes 1-{delete_after - 1} email a warning; strike {delete_after} deletes
            the account (-x only) and emails a deletion notice. Notices go only
            to the administrator's own email address; the system administrators
            (mail_to / mail_cc) get the summary. A {LOGINS} login resets to 0.
            A strike is not counted if its warning email fails to send.
            Administrators with no email address still collect strikes; they
            appear in the summary only.

            [Upload]
            With upload_url set in config.py, every run PUTs admin_audit.html
            (the summary report as a page), admins.csv, the .json files and
            summary.json to <upload_url><host name>/ (nginx WebDAV, bearer token
            upload_token) and deletes the files there that it did not write.
            People read them at /admin_audit/. -nu for none. A failed upload
            makes the exit code 2; the files, mail and enforcement are not affected.
            upload_url: {upload_url or '(empty: no upload)'}

            [Notes]
            The result is only as good as the indexed audit logs: if the log
            server keeps less than N days, older logins are not found.

            [Scope]
            Check Point Software - MDM or SMS (run on the server, expert mode)

            [Paths]
            Log: {logfile}
            Output: {fout}
              admins.csv / admins.json - every administrator, status, strikes
              inactive.json            - inactive administrators
              deleted.json             - deleted this run
              notified.json            - user notices sent this run
              failures.json            - audit / delete / email failures
              admin_audit.html         - the summary report as a page (uploaded)
              summary.json             - what /admin_audit/ shows (uploaded last)
            State: {statefile}
            Deletions: {deletedlog}

            [Examples]

            Multi-Domain, last {inactive_days} days
            ./admin_audit.py

            Search one log server only (name or IP)
            ./admin_audit.py -l MLM1

            SMS, last 90 days
            ./admin_audit.py -s -D 90

            Every run mails the summary and uploads the reports
            (recipients and SMTP server are set in config.py)
            ./admin_audit.py

            No mail (still uploaded)
            ./admin_audit.py -ne

            No mail, no upload
            ./admin_audit.py -ne -nu

            Count strikes and warn, never delete (first scheduled runs)
            ./admin_audit.py -n

            Scheduled job: warn, delete on strike {delete_after}
            (cron needs no CP.sh prefix and no output redirect: with no terminal
            the run writes only to the log)
            0 0 * * 6 {cwd}/admin_audit.py -x
            Read-only daily audit, no mail (still uploaded):
            0 0 * * * {cwd}/admin_audit.py -ne
            (the copies on the server must have LF line endings:
            cd {cwd}; dos2unix *.py; chmod +x admin_audit.py)

            Quick test run, nothing mailed, nothing uploaded
            ./admin_audit.py -D 0.01 -ne -nu
            ''')
        )
        ###main###
        parser.add_argument('-s', '--sms', action='store_true',
            help='Run on an SMS (not MDM)')
        parser.add_argument('-D', '--days', type=float, default=inactive_days,
            help=f'Inactive after this many days without a login (default: {inactive_days});\n'
                 'fractions are for lab tests only, e.g. 0.01 = ~15 minutes')
        parser.add_argument('-l', '--log-servers', default=','.join(log_servers),
            help='Comma-separated log server names or IPs for show logs to search\n'
                 f'(default: {", ".join(log_servers) or "all log servers"})')
        ###email###
        parser.add_argument('-ne', '--no-email', action='store_true',
            help='Send no summary mail (the reports are still written and uploaded); not with -n / -x')
        parser.add_argument('-n', '--notify', action='store_true',
            help='Count a strike for each inactive administrator and email a warning')
        parser.add_argument('-x', '--delete', action='store_true',
            help=f'Also delete administrators on strike {delete_after} and email them (implies -n)')
        parser.add_argument('-sub', '--subject', default=mail_subject,
            help=f'Summary email subject line (default: "{mail_subject}")')
        ###upload###
        parser.add_argument('-nu', '--no-upload', action='store_true',
            help='Upload nothing to nginx (upload_url in config.py)')
        ###general###
        parser.add_argument('-d', '--debug', action='store_true', help='Enable Debugging')
        parser.add_argument('-V', '--version', action='version', version=f'admin_audit build {BUILD}',
            help='Print the build ID and exit')
        parser.add_argument('-h', '--help', action='help', default=argparse.SUPPRESS, help='')
        a = parser.parse_args()

        self.debug = a.debug
        setup_logger(self.debug, truncate=False)

        def banner():
            logger.info('mode=%s days=%s log_servers=%s email=%s notify=%s delete=%s upload=%s',
                        'SMS' if a.sms else 'MDM', a.days, a.log_servers or 'all',
                        'off (-ne)' if a.no_email else 'on', a.notify, a.delete,
                        'off (-nu)' if a.no_upload else upload_url or 'off (upload_url is empty)')
        banner()   # a usage error below is appended to the log with this line

        self.sms = a.sms
        if a.days <= 0:
            parser.error('--days must be more than 0')
        # whole days print as "60", not "60.0". float() because argparse does not
        # apply type= to the config default, and int.is_integer() needs Python 3.12
        days = float(a.days)
        self.days = int(days) if days.is_integer() else days

        # names are turned into IPs after login (Checkpoint.resolve_log_servers)
        self.log_servers = [s.strip() for s in a.log_servers.split(',') if s.strip()]

        # email: every run mails the summary unless -ne
        # -x implies -n: enforcement is opt-in and its notices are mail, so -ne cannot be combined
        self.delete = a.delete
        self.notify = a.notify or self.delete
        self.email = not a.no_email
        self.subject = a.subject
        if a.no_email and self.notify:
            parser.error('-ne cannot be combined with -n / -x: a strike only counts when its warning mail is sent')
        if self.email and not (mail_to and mail_server and mail_from):
            parser.error('set mail_to, mail_from and mail_server in config.py; every run mails its summary (-ne for none)')
        if self.email and not all(isinstance(m, list) for m in (mail_to, mail_cc)):
            parser.error('mail_to and mail_cc in config.py must be lists of addresses')

        # upload
        self.no_upload = a.no_upload
        self.upload_on = bool(upload_url) and not a.no_upload
        if self.upload_on and not upload_token:
            parser.error('set upload_token in config.py for upload_url (-nu for no upload)')

        # the command line is good and the run starts: only now is the log replaced; the
        # lines logged so far are logged again so the fresh log starts with this run's
        # start line
        setup_logger(self.debug, truncate=True)
        logger.info('Start Time: %s build=%s', getattr(self, 'started', time()), BUILD)
        banner()

        print(f'Monitor progress in separate session\n# tail -F {logfile}')
