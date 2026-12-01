#!/usr/bin/python3

import socket
import sys
from threading import Lock
from time import time

from args import Arguments
from checkpoint import Checkpoint
from config import mail_subject
from funcs import is_interactive, logger, quiet_output, setup_logger
from report import Report
from upload import Upload
from version import BUILD

# -h / -V print what was asked for even when stdout is not a terminal. The log is replaced
# by args() once the command line is good; a bad command line, -h and -V only append to it.
INFO_FLAGS = {'-h', '--help', '-V', '--version'}


class Audit(Arguments, Checkpoint, Report, Upload):

    def __init__(self):
        # set by args()
        self.debug = False
        self.sms = False
        self.days = 0
        self.log_servers = []
        self.log_server_ips = []  # set by resolve_log_servers()
        self.email = True        # every run mails the summary unless -ne
        self.mailed = True       # set False by writefiles() when the summary mail failed
        self.notify = False
        self.delete = False
        self.subject = mail_subject
        self.no_upload = False
        self.upload_on = False   # upload_url set and no -nu

        # set by upload_results(): False when the upload was tried and failed
        self.uploaded = True
        self.started = time()

        # set by window()
        self.start = ''
        self.end = ''
        self.grace_start = ''
        self.history_start = ''

        # set by login()
        self.sid = ''
        self.api_port = '443'

        # results (shared by worker threads; each key is written once)
        self.admins = {}     # name -> record (see Checkpoint.administrators)
        self.failures = {}   # name -> reason (audit query / deletion / user notice)
        self.inactive = []   # set by writefiles()
        self.notified = {}   # name -> notice sent
        self.deleted = {}    # name -> email address
        self.log_incidents = set()  # log servers show logs could not search
        self.hostname = socket.gethostname()

        # progress of the per-administrator checks
        self.total = 0
        self.processed = 0
        self.progress_lock = Lock()

    def run(self):
        self.args()
        self.createdir()
        self.cleanup()
        self.window()
        self.login()
        try:
            self.resolve_log_servers()
            self.administrators()
            if not self.admins:
                raise RuntimeError('no administrators found')
            names = self.to_audit()
            self.total = len(names)
            logger.info('[audit] %s administrators found: %s to check, %s skipped',
                        len(self.admins), self.total, len(self.admins) - self.total)
            self.audit_logins(names)
            self.writefiles()
        finally:
            self.logout()
        # after the mail, so a slow or failed upload never holds up the summary / notices
        self.upload_results()   # logged to log.log
        self.summary()


def main():
    start = time()
    logger.info('Start Time: %s build=%s', start, BUILD)
    try:
        audit = Audit()
        audit.started = start   # args() logs the start line again into the fresh log
        audit.run()
        counts = {}
        for a in audit.admins.values():
            counts[a['status']] = counts.get(a['status'], 0) + 1
        logger.info('[complete] admins=%s processed=%s/%s %s notified=%s failures=%s uploaded=%s',
                    len(audit.admins), audit.processed, audit.total,
                    ' '.join(f'{k}={v}' for k, v in sorted(counts.items())),
                    len(audit.notified), len(audit.failures),
                    audit.uploaded if audit.upload_on else 'off')
        return 2 if audit.failures or not audit.uploaded or not audit.mailed else 0
    except SystemExit:
        raise  # argparse --help / usage errors
    except Exception:
        logger.exception('[main]')
        return 1
    finally:
        logger.info('Total Run Time : %.1f seconds', time() - start)


def cli():
    """The command line entry: from cron (stdout not a terminal) nothing is written
    to stdout / stderr, it all goes to log.log; from a terminal the banner and
    argparse's own output stay on screen. The exit code is main()'s."""
    info = bool(INFO_FLAGS & set(sys.argv[1:]))
    setup_logger(truncate=False)   # append first: argparse may reject the command line
    if not is_interactive():
        quiet_output(info_request=info)
    return main()


if __name__ == '__main__':
    raise SystemExit(cli())
