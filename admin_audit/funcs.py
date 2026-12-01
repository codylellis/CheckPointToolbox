import logging
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from glob import glob
from pathlib import Path
from threading import Lock, local
from time import monotonic
from typing import Dict, List, Optional, Set
from uuid import uuid4

from config import cmd_timeout, fout, logfile, login_products, workers

# One shared logger for every module: `from funcs import logger`.
logger = logging.getLogger('admin_audit')

cpprofile = 'source /etc/profile.d/CP.sh'

# the logins that count, for messages: e.g. "SmartConsole or API"
LOGINS = ' or '.join({'WEB_API': 'API'}.get(p, p) for p in login_products)

# UTC timestamps, as the audit log API takes and returns them
ISO = '%Y-%m-%dT%H:%M:%SZ'

# Per-thread tag so every log line from one unit of work (one administrator)
# carries the same id, even when threads interleave: grep it to follow one admin.
_tag = local()


def new_tag():
    """Start a new log tag for the current thread and return it."""
    _tag.id = uuid4().hex[:8]
    return _tag.id


class TagFilter(logging.Filter):
    def filter(self, record):
        record.tag = getattr(_tag, 'id', 'main')
        return True


def setup_logger(debug=False, truncate=True):
    """Attach the file handler once; later calls only adjust the level.
    truncate starts log.log fresh: call it once the run is really starting (arguments
    parsed). truncate=False keeps what the log holds: cli() attaches that way before the
    command line is read, so a bad flag, -h or -V never wipes the log of a run that is
    still going (a usage error is appended to it).
    The handler always appends, so a second descriptor on the same file (quiet_output's
    stdout / stderr) never overwrites it."""
    logger.setLevel(logging.DEBUG if debug else logging.INFO)
    logger.propagate = False
    if truncate:
        open(logfile, 'w').close()
    if not logger.handlers:
        handler = logging.FileHandler(logfile, mode='a', encoding='utf-8')
        handler.addFilter(TagFilter())
        handler.setFormatter(logging.Formatter(
            '[%(asctime)s| %(levelname)s| %(tag)s] %(message)s'))
        logger.addHandler(handler)
    return logger


def is_interactive():
    """True when stdout is a terminal. cron, a pipe or a redirect is not: such a run
    writes nothing to stdout / stderr (cron mails whatever it prints)."""
    try:
        return bool(sys.stdout and sys.stdout.isatty())
    except (AttributeError, ValueError):
        return False


class LogStream:
    """A text stream that sends every completed line to the logger: sys.stdout /
    sys.stderr of a run nobody watches (banner, argparse usage errors, tracebacks, a
    stray print) end up in log.log instead of a cron mail."""
    encoding = 'utf-8'
    errors = 'replace'

    def __init__(self, log, level, tag):
        self._log, self._level, self._tag = log, level, tag
        self._buffer = ''
        self._lock = Lock()
        self._busy = local()

    def write(self, text):
        if isinstance(text, bytes):
            text = text.decode('utf-8', 'replace')
        if getattr(self._busy, 'on', False):
            return len(text)   # the logger failing to write must not feed itself
        self._busy.on = True
        try:
            with self._lock:
                *lines, self._buffer = (self._buffer + text).split('\n')
            for line in lines:
                if line.strip():
                    self._log.log(self._level, '%s %s', self._tag, line.rstrip())
        finally:
            self._busy.on = False
        return len(text)

    def flush(self):
        """Log what is left of an unfinished line."""
        with self._lock:
            rest, self._buffer = self._buffer, ''
        if rest.strip() and not getattr(self._busy, 'on', False):
            self._log.log(self._level, '%s %s', self._tag, rest.rstrip())

    def isatty(self):
        return False

    def writable(self):
        return True


def log_uncaught(exc_type, exc, tb):
    """sys.excepthook of a quiet run: the traceback goes to the log as one record."""
    logger.critical('[uncaught]', exc_info=(exc_type, exc, tb))


def quiet_output(info_request=False):
    """Make a run nobody watches write nothing to stdout / stderr; it all goes to
    log.log (setup_logger must have run): sys.stderr and sys.stdout (the banner,
    argparse usage errors) as log lines, uncaught exceptions through log_uncaught,
    warnings through the logging module, and file descriptors 1 / 2 pointed at the
    log for anything below Python (a library, a child that inherits them; runcmd's
    own children are piped and logged by runcmd). info_request (-h / -V): the user
    asked for that text, so stdout stays as it is."""
    sys.stderr = LogStream(logger, logging.ERROR, '[stderr]')
    if not info_request:
        sys.stdout = LogStream(logger, logging.INFO, '[stdout]')
    sys.excepthook = log_uncaught
    logging.captureWarnings(True)
    warnings_log = logging.getLogger('py.warnings')
    warnings_log.propagate = False
    for handler in logger.handlers:
        if handler not in warnings_log.handlers:
            warnings_log.addHandler(handler)
    try:
        fd = os.open(logfile, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    except OSError:
        return
    try:
        for target in ((2,) if info_request else (1, 2)):
            os.dup2(fd, target)
    finally:
        os.close(fd)


class CommandError(RuntimeError):
    """A shell command finished with a non-zero exit code."""

    def __init__(self, cmd, returncode, stdout='', stderr=''):
        super().__init__(f'exit code {returncode}: {stderr.strip() or stdout.strip() or "no output"}')
        self.cmd = cmd
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class State:
    """Attributes every mixin shares; Audit.__init__ assigns the real values.

    Declared here (no values, so no runtime effect) so editors and type
    checkers know they exist on self inside each mixin.
    """
    # set by Arguments.args()
    debug: bool
    sms: bool
    days: int
    log_servers: List[str]
    log_server_ips: List[str]
    email: bool
    mailed: bool
    notify: bool
    delete: bool
    subject: str
    no_upload: bool
    upload_on: bool
    # set by Upload.upload_results()
    uploaded: bool
    started: float
    # set by Checkpoint.window()
    start: str
    end: str
    grace_start: str
    history_start: str
    # set by Checkpoint.login()
    sid: str
    api_port: str
    # results
    admins: Dict[str, dict]
    failures: Dict[str, str]
    inactive: List[str]
    notified: Dict[str, str]
    deleted: Dict[str, str]
    log_incidents: Set[str]
    total: int
    processed: int
    progress_lock: Lock
    hostname: Optional[str]


class Funcs(State):

    def runcmd(self, cmd, timeout=cmd_timeout, check=True, secret=None):
        """Run cmd inside the Check Point shell environment and return stdout.

        The command is handed straight to bash, so nothing (and no credentials)
        is ever written to disk; secret (the API session id) is masked in the
        log. Raises CommandError on a non-zero exit when check is True and lets
        subprocess.TimeoutExpired propagate.
        """
        script = f'{cpprofile}\n{cmd}\n'
        shown = cmd.replace(secret, '***') if secret else cmd
        logger.debug('[runcmd]\n%s', shown)
        began = monotonic()
        try:
            r = subprocess.run(['/bin/bash', '-c', script],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               universal_newlines=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            logger.info('[runcmd] timed out after %ss', timeout)
            raise
        logger.info('[runcmd] rc=%s bytes=%s secs=%.1f', r.returncode, len(r.stdout),
                    monotonic() - began)
        logger.debug('[runcmd] STDOUT\n%s\nSTDERR\n%s', r.stdout, r.stderr)
        if r.returncode == 0 and r.stderr.strip():
            # a child's stderr is piped, never the terminal's: keep it in the log
            text = r.stderr.strip()
            logger.warning('[runcmd] stderr of %r: %s', shown,
                           text.replace(secret, '***') if secret else text)
        if r.returncode != 0:
            log = logger.error if check else logger.debug
            log('[runcmd] exit code %s for %r: %s',
                r.returncode, shown, r.stderr.strip())
            if check:
                raise CommandError(cmd, r.returncode, r.stdout, r.stderr)
        return r.stdout

    # setup directories
    def createdir(self):
        Path(fout).mkdir(parents=True, exist_ok=True)
        logger.debug('[createdir] ready: %s', fout)

    # remove results from the previous run
    def cleanup(self):
        for name in glob(f'{fout}/*'):
            p = Path(name)
            if p.is_file() or p.is_symlink():
                p.unlink()
            else:
                logger.warning('[cleanup] skipped non-file path: %s', p)

    def mp(self, func, arguments, max_workers=workers):
        """Run func(arg) for every item in arguments on a small thread pool.

        The work is I/O bound (waiting on mgmt_cli), so threads are enough;
        every call shares the run's one API session.
        """
        arguments = list(arguments)
        if not arguments:
            return
        with ThreadPoolExecutor(max_workers=max(1, min(len(arguments), max_workers))) as pool:
            list(pool.map(func, arguments))  # consume so exceptions surface
