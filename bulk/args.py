import argparse
from argparse import RawTextHelpFormatter
from ipaddress import ip_address
from pathlib import Path
from textwrap import dedent

import config
from config import cwd, invf, mail_cc, mail_server, mail_subject, mail_to
from funcs import State, logfile, logger, restart_quiet_log
from runs import DEFAULT_CALLER, Run, RunDirError, runs_root
from version import BUILD


class Arguments(State):

    def args(self):
        parser = argparse.ArgumentParser(add_help=False,
            formatter_class=RawTextHelpFormatter,
            prog='python3 bulk.py',
            description='Run a command, or copy and start a file, on every gateway over CPRID',
            epilog=dedent(f'''\
            [Performance]
            3 minutes to run 'uptime' on 300+ gateways

            [Notes]
            CPRID (NULL BUF) troubleshooting sk174346

            [Scope]
            Check Point Software - MDM or SMS
            Protocol - CPRID
            TCP Port - 18208

            [Paths]
            Every run has its own folder, so runs never share a log or output:
            {runs_root()}/<caller>_<YYYYmmdd-HHMMSS>_<pid>/
              run.log        - this run's log
              index.log      - (in {runs_root()}) one line per finished run
              running        - marker while the run is alive
              output/
              stdout.json    - Command Output
              inventory.json - Responsive Gateways (only when the list was built)
              failures.json  - Connectivity / Output Failures
              report.html    - Web report: totals, every gateway's status
                               and output, failures
              mail/bulk.pdf          - The report: tables, then each
                                          gateway's output on its own page
              mail/bulk_<time>.zip   - Every file above (uploaded, never mailed)

            [Email]
            Every run sends one mail to mail_to / mail_cc via mail_server (config.py):
              '{mail_subject} | Summary' - the report as the body, the pdf attached,
                                          and the link to the run on nginx (report.html
                                          and the zip; see [Upload]), or where they are
                                          on this server when nothing was uploaded
            The output files are never mailed. A mail over mail_max_size (25 MB) or
            the server's SIZE goes without the pdf; it stays in <run folder>/output/mail/.
            -ne sends nothing; the report, pdf and zip are still written.

            [Upload]
            With upload_url set in config.py, a run with -c / -f PUTs report.html,
            the pdf, the zip and summary.json (last) to
            <upload_url><host name>/<run folder>/ (nginx WebDAV, bearer token
            upload_token; upload_mirrors get the same), then deletes the run folders
            there older than upload_keep_days ({getattr(config, 'upload_keep_days', 7)}),
            before the mail. People read them at /bulk/. -nu for none. -mv / -g runs and runs
            started by another tool (--caller / --run-dir) upload nothing. A failed
            upload makes the exit code 2. -sub <label> names the run there (the page
            shows it; the nginx folder and downloads carry it).
            upload_url: {getattr(config, 'upload_url', '') or '(empty: no upload)'}

            [Inventory]
            The targets come from {invf} (domain IP -> [IP], built with -g
            or when it is missing), or from the files given with -i, merged in
            order (an IP in two of them is worked on once). A domain key is the
            CMA IP cprid_util runs from (mdsenv <ip>); the MDS's own IP means the
            MDS level (no mdsenv), which is how to target the MDS / MLM /
            SmartEvent servers themselves.

            [Cron]
            Nothing goes to stdout / stderr when stdout is not a terminal: the banner,
            usage errors, tracebacks and warnings go to {logfile} (emptied
            per run). The Check Point environment is set up inside the tool, so
            the job needs no wrapper, no redirect and no working directory:
            */15 * * * * {cwd}/bulk.py -m all -mv /path/collect.sh -rm /tmp/collect.sh -ex -ne
            (-mv runs upload nothing; a cron job with -c adds -nu unless its results
            belong on /bulk/)

            [Build]
            {BUILD} (-V)

            [Examples]

            Multi-Domain (all domains)
            ./bulk.py -m all -c 'uptime'

            No mail, nothing uploaded
            ./bulk.py -m all -c 'uptime' -ne -nu

            Label the uploaded run so it is easy to find on /bulk/
            ./bulk.py -m all -c 'cpinfo -y all' -sub 'pre-upgrade hotfix check'

            Gateways and management servers (two inventory files, merged)
            ./bulk.py -m all -i inventory.json inventory_mgmt.json -c 'uptime'

            Multi-Domain (specific domains)
            ./bulk.py -m 192.168.1.1,192.168.1.2 -c 'uptime'

            SMS or Standalone w/ list of commands to run
            ./bulk.py -s -m 192.168.1.1 -f /tmp/commands.txt

            Move file
            ./bulk.py -m all -mv /tmp/script.sh -rm /tmp/script.sh

            Move and Execute script (runs in the background, no output)
            ./bulk.py -m all -mv /tmp/script.sh -rm /tmp/script.sh -ex

            Called by another tool: name it, or hand over the run folder
            ./bulk.py -m all -c 'uptime' --caller my_tool
            ./bulk.py -m all -c 'uptime' --run-dir /tmp/my_run
            ''')
        )
        ###main###
        parser.add_argument('-m', '--mgmt', required=True,
            help='"all" for every domain, one Domain/SMS IP, or a comma-separated list of Domain IPs')
        parser.add_argument('-s', '--sms', action='store_true',
            help='Target is an SMS (not MDM); "-m" must be the SMS IP')
        ###move/execute file/command###
        parser.add_argument('-c', '--command', help='Single Command to run')
        parser.add_argument('-f', '--file', help='Full path to a file of commands, one per line')
        parser.add_argument('-mv', '--move', help='Move Local File to Gateways, specify full path to file')
        parser.add_argument('-rm', '--remote', help='Remote File Location')
        parser.add_argument('-ex', '--execute', action='store_true', help='Execute the moved file')
        ###email###
        parser.add_argument('-ne', '--no-email', action='store_true',
            help='Send no mail (report.html, the pdf and the zip are still written)')
        # removed: every run mails, with mail_subject (config.py) as the subject.
        # Declared (hidden) so it fails clearly instead of argparse reading '-e' as '-ex'.
        parser.add_argument('-e', '--email', action='store_true', help=argparse.SUPPRESS)
        ###upload label###
        parser.add_argument('-sub', '--subject', metavar='LABEL',
            help='Label for the upload, so the run can be told apart on /bulk/: shown on\n'
                 'the page and added to the run folder and download names there\n'
                 '(the mail subject stays mail_subject)')
        ###upload###
        parser.add_argument('-nu', '--no-upload', action='store_true',
            help='Upload nothing to nginx (upload_url in config.py; by default a run with '
                 '-c / -f uploads its results)')
        ###general###
        # append: '-i a.json -i b.json' reads both, same as '-i a.json b.json'
        parser.add_argument('-i', '--inventory', nargs='+', action='append', metavar='FILE',
            help=f'Inventory files (domain -> [IP], like inventory.json) to read the targets '
                 f'from, after one -i or each with its own; default {invf}')
        parser.add_argument('-g', '--generate', action='store_true', help='Generate dynamic inventory')
        parser.add_argument('--caller', metavar='NAME',
            help=f'Who runs this (default {DEFAULT_CALLER}): the first part of the run folder '
                 f'name, [A-Za-z0-9_-] only')
        parser.add_argument('--run-dir', metavar='DIR',
            help=f'Use this folder for run.log and output/ instead of a new one under '
                 f'{runs_root()}. The caller owns it: nothing is pruned, nothing written outside it')
        parser.add_argument('-d', '--debug', action='store_true', help='Enable Debugging')
        parser.add_argument('-V', '--version', action='version', version=f'bulk build {BUILD}',
            help='Print the build ID and exit')
        parser.add_argument('-h', '--help', action='help', default=argparse.SUPPRESS, help='')
        a = parser.parse_args(self.argv)

        if a.email:
            parser.error('-e was removed: every run mails (unless -ne), with '
                         'mail_subject from config.py as the subject')
        self.label = (a.subject or '').strip()

        self.debug = a.debug
        # log lines are held until the run folder exists (it is made last, after every
        # check, so a usage error leaves nothing behind)
        notes = [('Build: %s', BUILD)]
        notes.append(('target=%s mode=%s generate=%s command=%s file=%s move=%s execute=%s email=%s',
                      a.mgmt, 'SMS' if a.sms else 'MDM', a.generate,
                      a.command is not None, a.file is not None,
                      a.move is not None, a.execute, not a.no_email))
        notes.append(('upload=%s', 'off (-nu)' if a.no_upload else
                      getattr(config, 'upload_url', '') or 'off (upload_url is empty)'))

        # target
        self.sms = a.sms
        self.targetdomain = a.mgmt
        targets = [t.strip() for t in a.mgmt.split(',')]
        if self.sms and (targets == ['all'] or len(targets) != 1):
            parser.error('-s requires exactly one SMS IP address in -m')
        if targets != ['all']:
            try:
                for value in targets:
                    ip_address(value)
            except ValueError as exc:
                parser.error(f'invalid target IP address: {exc}')

        # inventory: the -i files as they are, or the cached file unless -g
        # asks for a rebuild
        self.invfiles = [f for group in a.inventory or [] for f in group]
        if self.invfiles:
            if a.generate:
                parser.error(f'-g rebuilds {invf} from the management API; drop -i')
            missing = [f for f in self.invfiles if not Path(f).is_file()]
            if missing:
                parser.error(f'inventory file not found: {", ".join(missing)}')
            notes.append(('[args] using inventory %s', self.invfiles))
            self.generate = False
        elif Path(invf).exists() and not a.generate:
            notes.append(('[args] using existing inventory %s (use -g to rebuild)', invf))
            self.generate = False
        else:
            if Path(invf).exists():
                # kept so a -m <ip> rebuild can merge into it (see writefiles)
                notes.append(('[args] regenerating inventory, %s will be refreshed', invf))
            else:
                notes.append(('[args] %s not found, generating inventory', invf))
            self.generate = True

        # work
        self.command = a.command
        if a.file:
            try:
                self.command = Path(a.file).read_text(encoding='utf-8')
            except OSError as exc:
                parser.error(f'cannot read command file: {exc}')

        # -mv is used as '-mv -rm' or '-mv -rm -ex', never with a command
        self.exc = a.execute
        if a.move is not None:
            if a.remote is None:
                parser.error('--remote is required when --move is used')
            if self.command is not None:
                parser.error('--move cannot be combined with --command / --file')
            if not Path(a.move).is_file():
                parser.error(f'local file does not exist: {a.move}')
            self.mv = a.move
            self.remote = a.remote
        if self.exc and self.mv is None:
            parser.error('--execute requires --move and --remote')

        if self.command is None and self.mv is None and not a.generate:
            parser.error('specify --command, --file, --move, or --generate')

        # email: every run mails its report (unless -ne), so refuse to start without a mail setup
        self.subject = mail_subject
        self.email = not a.no_email
        if self.email:
            if not (mail_to and mail_server):
                parser.error('set mail_to and mail_server in config.py '
                             '(every run mails its report; -ne for none)')
            if not all(isinstance(m, list) for m in (mail_to, mail_cc)):
                parser.error('mail_to and mail_cc in config.py must be lists of addresses')

        # upload: a run with -c / -f uploads its results (unless -nu)
        self.no_upload = a.no_upload
        self.upload_on = bool(getattr(config, 'upload_url', '')) and not a.no_upload
        if self.upload_on and not getattr(config, 'upload_token', ''):
            parser.error('set upload_token in config.py for upload_url (-nu for no upload)')

        # every check passed: the run starts. A quiet run (cron) replaces log.log only now, so
        # a usage error (above) is appended to the log of a run that is still going; then
        # make the run folder, its log and output/ (Bulk.execute closes them)
        restart_quiet_log()
        try:
            self.runctx = Run(a.caller or self.caller or DEFAULT_CALLER,
                              a.run_dir or self.run_dir, self.debug).start()
        except RunDirError as exc:
            parser.error(str(exc))
        self.fout = self.runctx.output
        self.runid = self.runctx.run_id
        for note in notes:
            logger.info(*note)

        print(f'Run folder: {self.runctx.path}')
        print('Monitor progress in separate session')
        print(f'# tail -F {self.runctx.log_path}')
