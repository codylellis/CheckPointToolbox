#!/usr/bin/python3

import json
import os
import sys
from threading import Lock
from time import time

from args import Arguments
from checkpoint import Checkpoint
from config import invf, mail_subject
from funcs import is_interactive, logger, quiet_output, setup_quiet_log
from output import Output

# -h / -V print what the operator asked for, even from cron; they also keep log.log
INFO_FLAGS = {'-h', '--help', '-V', '--version'}
# Set (to 1) by a tool that starts bulk with its output piped: that caller reads bulk's
# stdout / stderr for the error text, so nothing is redirected into log.log.
CALLER_ENV = 'BULK_NO_QUIET'


class Bulk(Arguments, Checkpoint, Output):

    def __init__(self, argv=None, caller=None, run_dir=None):
        # library use: argv (default sys.argv[1:]); caller / run_dir are the
        # defaults for --caller / --run-dir
        self.argv = argv
        self.caller = caller
        self.run_dir = run_dir
        self.runctx = None

        # set by args()
        self.debug = False
        self.sms = False
        self.targetdomain = None
        self.generate = None
        self.command = None
        self.mv = None
        self.remote = None
        self.exc = False
        self.invfiles = []
        self.mdsip = ''
        self.subject = mail_subject
        self.email = True  # False with -ne
        self.no_upload = False
        self.label = ''         # -sub: names the uploaded run
        self.upload_on = False  # upload_url set and no -nu
        self.uploaded = True    # False when the upload was tried and failed
        self.archive = None

        # results (shared by worker threads; each key is written once)
        self.started = time()
        self.gwcount = 0
        self.gwcount_lock = Lock()
        self.domainlist = []
        self.inventory = {}  # domain -> [gateway ip]
        self.allgws = {}     # inventory before sanitization
        self.failures = {}   # gateway ip -> reason (connectivity / CPRID)
        self.stdout = {}     # gateway ip -> command output
        self.devtype = {}    # gateway ip -> OS name
        self.gwscount = {}   # single gateways
        self.clcount = {}    # cluster members
        self.smbcount = {}   # SMB / embedded appliances
        self.vscount = []    # VSX members
        self.cprid = {}      # set by writefiles()
        self.failed = {}

    def run(self):
        self.args()
        self.createdir()
        self.cleanup()
        self.targets()
        self.writefiles()

    def read_inventory(self, files):
        """Every file's domain -> [IP], merged in order. An IP listed again (in
        another domain or file) is worked on once, under the first."""
        merged, seen = {}, set()
        for path in files:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if not isinstance(data, dict) or not all(
                    isinstance(gws, list) for gws in data.values()):
                raise ValueError(f'{path} must map each domain to a list of gateways')
            for domain, gws in data.items():
                kept = merged.setdefault(domain, [])
                for gw in gws:
                    if gw in seen:
                        logger.warning('[targets] %s (%s in %s) is listed already; skipped',
                                       gw, domain, path)
                        continue
                    seen.add(gw)
                    kept.append(gw)
            logger.info('[targets] %s : %s domains, %s IPs', path, len(data),
                        sum(len(gws) for gws in data.values()))
        return merged

    def targets(self):
        if not self.generate:
            files = self.invfiles or [invf]
            self.inventory = self.read_inventory(files)

            # the files hold every domain; keep only the ones -m asked for
            if self.targetdomain != 'all':
                self.domains()
                missing = [d for d in self.domainlist if d not in self.inventory]
                if missing and self.invfiles:
                    raise RuntimeError(f'{missing} not in {self.invfiles}')
                if missing:
                    logger.info('[targets] %s not in %s, generating inventory for %s',
                                missing, invf, self.domainlist)
                    self.generate = True
                else:
                    self.inventory = {d: self.inventory[d] for d in self.domainlist}

        if self.generate:
            # dynamically generate list of gateways and domains
            self.inventory = {}
            self.domains()
            self.mp(self.gateways, self.domainlist)
            logger.info('[targets] Gateway List Complete\n%s', self.inventory)

        if not self.inventory:
            raise RuntimeError('inventory contains no gateways')

        # record all gateways, before sanitization
        self.allgws = dict(self.inventory)

        # execute commands across devices
        if not self.sms:
            self.mdsip = self.mds_ip()
        work = [(domain, gw) for domain, gws in self.inventory.items() for gw in gws]
        logger.info('[targets] %s gateways\n%s', len(work), work)
        if self.command is not None or self.mv is not None:
            self.smp(self.output, work)


def _exit_code(exc):
    code = exc.code
    return 0 if code is None else code if isinstance(code, int) else 2


def execute(argv=None, caller=None, run_dir=None):
    """Run bulk once; return (exit code, run folder or None).

    The library entry point. argv is the argument list (default sys.argv[1:]), caller the
    run name (default 'bulk') and run_dir a folder the caller owns for run.log and
    output/ (default: a new folder under runs_root). --caller / --run-dir in argv win.
    argparse errors and --help still raise SystemExit, after the run is closed.
    """
    start = time()
    bulk = Bulk(argv, caller, run_dir)
    code = 1
    try:
        bulk.run()
        uploaded = getattr(bulk, 'uploaded', True)
        logger.info('[complete] gateways=%s failures=%s outputs=%s uploaded=%s',
                    bulk.gwcount, len(bulk.failures), len(bulk.stdout),
                    uploaded if getattr(bulk, 'upload_on', False) else 'off')
        code = 2 if bulk.failures or not uploaded else 0
    except SystemExit as exc:
        code = _exit_code(exc)
        raise  # argparse --help / usage errors
    except Exception:
        logger.exception('[main]')
        code = 1
    finally:
        logger.info('Total Run Time : %.1f seconds', time() - start)
        run = getattr(bulk, 'runctx', None)
        if run is not None:
            run.finish(code)
    return code, (run.path if run is not None else None)


def main(argv=None, caller=None, run_dir=None):
    """The exit code of execute(): 0 clean, 2 gateway failures or a failed upload, 1 crashed."""
    return execute(argv, caller, run_dir)[0]


def cli():
    """The command line entry: from cron (stdout not a terminal) nothing is written to
    stdout / stderr, it all goes to log.log (emptied per run, once
    the arguments are parsed: args() does it, so a usage error is appended); from a
    terminal the banner and argparse's own output stay on screen, and so they do when a
    calling tool says so (BULK_NO_QUIET=1: it reads the pipe, and no log.log is
    written). The exit code is main()'s (argparse usage errors: 2)."""
    flags = set(sys.argv[1:])
    quiet = not is_interactive() and os.environ.get(CALLER_ENV) != '1'
    if quiet:
        info = bool(INFO_FLAGS & flags)
        setup_quiet_log(debug=bool({'-d', '--debug'} & flags), truncate=False)
        quiet_output(info_request=info)
    try:
        return main()
    finally:
        if quiet:
            for stream in (sys.stdout, sys.stderr):
                stream.flush()


if __name__ == '__main__':
    raise SystemExit(cli())
