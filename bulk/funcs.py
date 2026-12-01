import logging
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Lock, local
from typing import Dict, List, Optional
from uuid import uuid4

from config import cmd_timeout, cwd

# One shared logger for every module: `from funcs import logger`.
logger = logging.getLogger('bulk')

cpprofile = 'source /etc/profile.d/CP.sh'

# What a run nobody watches (cron: stdout is no terminal) writes instead of stdout /
# stderr: next to the code, so it never depends on the current directory. Emptied once
# such a run's arguments are parsed (a usage error is appended), so a job every 15
# minutes never grows it.
logfile = os.path.join(cwd, 'log.log')

# Per-thread session id so every log line from one unit of work (one gateway,
# one domain) carries the same tag: grep the id to follow that work end to end.
# _session.run is the id of the run the thread works for (see attach_log).
_session = local()


def clean_lines(text):
    """Split command output into tidy lines.

    Tabs and runs of whitespace collapse to one space, non-printable
    characters are dropped, each line is trimmed, and blank lines are removed.
    """
    lines = []
    for line in text.splitlines():
        line = re.sub(r'[^ -~]', ' ', line)   # tabs, control chars, ANSI
        line = re.sub(r' {2,}', ' ', line).strip()
        if line:
            lines.append(line)
    return lines


def duration(seconds):
    """seconds as '01h 02m 03s'."""
    minutes, secs = divmod(int(round(seconds)), 60)
    hours, minutes = divmod(minutes, 60)
    return f'{hours:02d}h {minutes:02d}m {secs:02d}s'


def nice_time(when):
    """A datetime as 'Oct 20, 2026 10:47 AM' (no leading zeros, on any platform)."""
    hour = when.hour % 12 or 12
    return (f"{when:%b} {when.day}, {when.year} {hour}:{when.minute:02d} "
            f"{'AM' if when.hour < 12 else 'PM'}")


def new_session():
    """Start a new session id for the current thread and return it."""
    _session.id = uuid4().hex[:8]
    return _session.id


class SessionFilter(logging.Filter):
    def filter(self, record):
        record.session = getattr(_session, 'id', 'main')
        return True


class RunFilter(logging.Filter):
    """Pass only the records of one run: the thread that logs belongs to run_id.

    All runs in a process share the one 'bulk' logger (every module logs through
    it), each with its own FileHandler and this filter, so concurrent runs from threads
    of the same process never write into each other's run.log.
    """

    def __init__(self, run_id):
        super().__init__()
        self.run_id = run_id

    def filter(self, record):
        return getattr(_session, 'run', None) == self.run_id


def bind_run(run_id):
    """Mark the current thread as working for run_id (None: for no run)."""
    _session.run = run_id


def _bind_worker(run_id):
    bind_run(run_id)


def attach_log(path, run_id, debug=False):
    """Add a FileHandler for this run's log; return it for detach_log()."""
    logger.setLevel(logging.DEBUG)   # each handler applies the run's own level
    logger.propagate = False
    handler = logging.FileHandler(path, mode='a', encoding='utf-8')
    handler.setLevel(logging.DEBUG if debug else logging.INFO)
    handler.addFilter(RunFilter(run_id))
    handler.addFilter(SessionFilter())
    handler.setFormatter(logging.Formatter(
        '[%(asctime)s| %(levelname)s| %(session)s] %(message)s'))
    logger.addHandler(handler)
    return handler


def detach_log(handler):
    """Remove and close a handler from attach_log."""
    logger.removeHandler(handler)
    handler.close()


def setup_quiet_log(debug=False, truncate=True):
    """Attach the handler that copies every record of a quiet run into log.log (the
    per-run run.log stays as it is). Once; later calls only adjust the level.
    truncate starts log.log fresh. cli() attaches with truncate=False before the command
    line is read (a bad flag, -h or -V must not wipe the log of a run that is still going;
    a usage error is appended), and args() calls restart_quiet_log() once the command line
    is good. The handler always appends, so a second descriptor on the same file
    (quiet_output's stdout / stderr) never overwrites it."""
    logger.setLevel(logging.DEBUG)   # each handler applies its own level
    logger.propagate = False
    if truncate:
        open(logfile, 'w').close()
    if not any(getattr(h, '_quiet_log', False) for h in logger.handlers):
        handler = logging.FileHandler(logfile, mode='a', encoding='utf-8')
        handler._quiet_log = True
        handler.setLevel(logging.DEBUG if debug else logging.INFO)
        handler.addFilter(SessionFilter())
        handler.setFormatter(logging.Formatter(
            '[%(asctime)s| %(levelname)s| %(session)s] %(message)s'))
        logger.addHandler(handler)


def restart_quiet_log():
    """Start log.log fresh: the command line is good and the run is about to start. Does
    nothing unless setup_quiet_log attached the handler (a terminal run, a run started by
    another tool, library use)."""
    if any(getattr(h, '_quiet_log', False) for h in logger.handlers):
        open(logfile, 'w').close()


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
    log.log (setup_quiet_log must have run): sys.stderr and sys.stdout (the banner,
    argparse usage errors) as log lines, uncaught exceptions through log_uncaught,
    warnings through the logging module, and file descriptors 1 / 2 pointed at the
    log for anything below Python (a library, a child that inherits them; runcmd's
    own children are piped, background()'s go to /dev/null). info_request (-h / -V):
    the user asked for that text, so stdout stays as it is."""
    sys.stderr = LogStream(logger, logging.ERROR, '[stderr]')
    if not info_request:
        sys.stdout = LogStream(logger, logging.INFO, '[stdout]')
    sys.excepthook = log_uncaught
    logging.captureWarnings(True)
    warnings_log = logging.getLogger('py.warnings')
    warnings_log.propagate = False
    for handler in logger.handlers:
        if getattr(handler, '_quiet_log', False) and handler not in warnings_log.handlers:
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
        super().__init__(f'exit code {returncode}: {stderr.strip() or "no stderr"}')
        self.cmd = cmd
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class State:
    """Attributes every mixin shares; Bulk.__init__ assigns the real values.

    Declared here so editors and type checkers know they exist on self inside
    each mixin. fout and runid have class-level defaults (no run yet).
    """
    fout = None   # this run's output folder (<run folder>/output)
    runid = None  # this run's id, bound to the worker threads for the log filter
    argv = None   # library use: the argument list instead of sys.argv
    caller = None   # library use: default for --caller
    run_dir = None  # library use: default for --run-dir
    runctx = None   # the runs.Run of this run, set by args()
    # set by Arguments.args() / Bulk
    debug: bool
    sms: bool
    targetdomain: Optional[str]
    generate: Optional[bool]
    command: Optional[str]
    mv: Optional[str]
    remote: Optional[str]
    exc: bool
    subject: str
    invfiles: List[str]   # -i; empty: invf from config.py
    mdsip: str            # this MDS's own IP: the MDS level in an inventory, no mdsenv
    # results
    started: float
    gwcount: int
    gwcount_lock: Lock
    domainlist: List[str]
    inventory: Dict[str, List[str]]
    allgws: Dict[str, List[str]]
    failures: Dict[str, str]
    stdout: Dict[str, str]
    devtype: Dict[str, str]
    gwscount: Dict[str, str]
    clcount: Dict[str, str]
    smbcount: Dict[str, str]
    vscount: List[str]
    cprid: Dict[str, str]
    failed: Dict[str, str]
    archive = None   # output/mail/bulk_<time>.zip, set by Mail.mailzip()
    # upload (set by Arguments.args() / Upload.upload_results())
    no_upload = False   # -nu
    label = ''          # -sub: names the uploaded run
    upload_on = False   # upload_url set and no -nu
    uploaded = True     # False only when the upload was tried and failed
    upload_pages = ()   # the /bulk/ page of this run on every target, once uploaded
    upload_note = ''    # why nothing was uploaded ('off (-nu)', ...), '' when it was


class Funcs(State):

    @staticmethod
    def _script(cmd):
        return f'{cpprofile}\n{cmd}\n'

    def runcmd(self, cmd, timeout=cmd_timeout, check=True):
        """Run cmd inside the Check Point shell environment and return stdout.

        The command is handed straight to bash, so nothing (and no credentials)
        is ever written to disk. Raises CommandError on a non-zero exit when
        check is True and lets subprocess.TimeoutExpired propagate.
        """
        script = self._script(cmd)
        logger.debug('[runcmd]\n%s', script)
        r = subprocess.run(['/bin/bash', '-c', script],
                           capture_output=True, text=True, timeout=timeout)
        logger.info('[runcmd] rc=%s lines=%s bytes=%s',
                    r.returncode, len(r.stdout.splitlines()), len(r.stdout))
        logger.debug('[runcmd] STDOUT\n%s\nSTDERR\n%s', r.stdout, r.stderr)
        if r.returncode == 0 and r.stderr.strip():
            # a child's stderr is piped, never the terminal's: keep what it said
            # a short single line: the program only (the command line can carry a
            # password, a session id or a whole script) and the first 200 characters
            words = cmd.split(None, 1)
            logger.warning('[runcmd] stderr of %s: %s', words[0] if words else '?',
                           ' '.join(r.stderr.split())[:200])
        if r.returncode != 0:
            log = logger.error if check else logger.debug
            log('[runcmd] exit code %s for %r: %s',
                r.returncode, cmd, r.stderr.strip())
            if check:
                raise CommandError(cmd, r.returncode, r.stdout, r.stderr)
        return r.stdout

    def background(self, cmd):
        """Start cmd detached from this process and return immediately."""
        logger.debug('[background]\n%s', cmd)
        subprocess.Popen(['/bin/bash', '-c', self._script(cmd)],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, close_fds=True,
                         start_new_session=True)

    # setup directories
    def createdir(self):
        Path(self.fout).mkdir(parents=True, exist_ok=True)
        logger.debug('[createdir] ready: %s', self.fout)

    # empty the output folder (only matters for a caller-supplied run_dir that
    # already holds results; a new run folder is empty)
    def cleanup(self):
        for p in sorted(Path(self.fout).rglob('*'), reverse=True):
            if p.is_file() or p.is_symlink():
                p.unlink()
            elif p.is_dir() and not any(p.iterdir()):
                p.rmdir()

    ### concurrency ###
    # The work is I/O bound (waiting on mgmt_cli / cprid_util), so threads
    # give more parallelism than a process pool with far less overhead.
    @staticmethod
    def _workers(count):
        return min(count, 32, max(4, (os.cpu_count() or 1) * 4))

    def smp(self, func, arguments):
        """Run func(*args) for every tuple in arguments."""
        arguments = list(arguments)
        if not arguments:
            return
        with ThreadPoolExecutor(max_workers=self._workers(len(arguments)),
                              initializer=_bind_worker, initargs=(self.runid,)) as pool:
            futures = [pool.submit(func, *args) for args in arguments]
            for f in futures:
                f.result()  # re-raise worker exceptions

    def mp(self, func, arguments):
        """Run func(arg) for every item in arguments."""
        arguments = list(arguments)
        if not arguments:
            return
        with ThreadPoolExecutor(max_workers=self._workers(len(arguments)),
                              initializer=_bind_worker, initargs=(self.runid,)) as pool:
            list(pool.map(func, arguments))  # consume so exceptions surface
