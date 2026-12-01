import json
import logging
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from threading import BoundedSemaphore, Lock, local
from time import sleep, time
from typing import Any, Dict, List, Optional
from uuid import uuid4

from config import (cmd_timeout, fout, logfile, mail_subject, max_workers, show_attempts,
                    show_concurrency, show_retry_delay)
from version import BUILD

# One shared logger for every module: `from funcs import logger`.
logger = logging.getLogger('inventory')

cpprofile = 'source /etc/profile.d/CP.sh'

# Where a real run's per-section timing summary goes: next to log.log, outside
# output/ so it is never zipped, uploaded or turned into the pdf.
timingfile = str(Path(logfile).with_name('timing.txt'))

# The timed sections of a run, in order: (key, label). A section a run never
# reached is 'not run', one it left out on purpose 'skipped (<why>)'.
TIMED_SECTIONS = (
    ('setup', 'args / setup'),
    ('targets_domains', 'targets: domains'),
    ('targets_gateways', 'targets: gateways (per-domain discovery)'),
    ('targets_connectivity', 'targets: connectivity test'),
    ('management', 'management servers'),
    ('mgmt_connectivity', 'management: connectivity test'),
    ('mgmtinventory', 'management inventory'),
    ('gwinventory', 'gateway inventory'),
    ('groups', 'groups'),
    ('objects', 'objects'),
    ('vpn', 'VPN communities'),
    ('write_files', 'write: output files'),
    ('write_pdf', 'write: pdf'),
    ('write_mail', 'write: mail files (zip)'),
    ('write_swap', 'write: swap staging into output/'),
    ('write_upload', 'write: upload'),
    ('write_mailsend', 'write: mail send'),
)

# Every Management API 'show' call in the run, from any thread or stage, holds
# one of these slots while mgmt_cli runs: never more than show_concurrency at
# once against the management server, however many domains / group lookups
# are being worked on.
show_slots = BoundedSemaphore(max(1, show_concurrency))

# what a failed show says when the API was only slow or busy: worth another try
RETRYABLE = re.compile(r'time[ -]?out|timed out|too many requests|server is busy', re.I)

# Per-thread session id so every log line from one unit of work (one domain,
# one gateway) carries the same tag: grep the id to follow that work end to end.
_session = local()


def duration(seconds):
    """seconds as '01h 02m 03s'."""
    minutes, secs = divmod(int(round(seconds)), 60)
    hours, minutes = divmod(minutes, 60)
    return f'{hours:02d}h {minutes:02d}m {secs:02d}s'


def seconds_text(seconds):
    """duration() plus the seconds with one decimal for a short span:
    '00h 00m 03s (2.7s)'."""
    text = duration(seconds)
    return f'{text} ({seconds:.1f}s)' if seconds < 60 else text


def timing_text(build, command, scope, started, finished, timings, status=None):
    """The timing summary as a list of lines: build, command line, scope, start /
    finish, one aligned line per TIMED_SECTIONS entry (timings: key -> (seconds,
    note); seconds None is a skipped section) and the total."""
    labels = dict(TIMED_SECTIONS)
    width = max(len(label) for label in labels.values())
    lines = [f'Build:    {build}',
             f'Command:  {command}',
             f'Scope:    {scope}',
             f'Started:  {nice_time(datetime.fromtimestamp(started))}',
             f'Finished: {nice_time(datetime.fromtimestamp(finished))}']
    if status is not None:
        lines.append(f'Exit:     {status}')
    lines.append('')
    for key, label in TIMED_SECTIONS:
        if key not in timings:
            shown = 'not run'
        else:
            seconds, note = timings[key]
            shown = f'skipped ({note})' if seconds is None else seconds_text(seconds)
        lines.append(f'{label.ljust(width)}  {shown}')
    lines += ['', f'{"total".ljust(width)}  {seconds_text(finished - started)}']
    return lines


def nice_time(when):
    """A datetime as 'Oct 20, 2026 10:47 AM' (no leading zeros, on any platform)."""
    hour = when.hour % 12 or 12
    return (f"{when:%b} {when.day}, {when.year} {hour}:{when.minute:02d} "
            f"{'AM' if when.hour < 12 else 'PM'}")


def new_session():
    """Start a new session id for the current thread and return it."""
    _session.id = uuid4().hex[:8]
    return _session.id


def redact(cmd):
    """Hide mgmt_cli credentials and session IDs before logging a command."""
    return re.sub(
        r"(\s(?:-p|--password|--api-key|api-key|--session-id)\s+)(?:'[^']*'|\S+)",
        r'\1***', cmd)


class SessionFilter(logging.Filter):
    def filter(self, record):
        record.session = getattr(_session, 'id', 'main')
        return True


def setup_logger(debug=False, truncate=True):
    """Attach the file handler once; later calls only adjust the level.
    truncate starts log.log fresh: call it once the run is really starting (arguments
    parsed). truncate=False keeps what the log holds: cli() attaches that way before the
    command line is read, so a bad flag, -h, -V or a resend never wipes the log of a run
    that is still going (a usage error is appended to it).
    The handler always appends, so a second descriptor on the same file (quiet_output's
    stdout / stderr) never overwrites it."""
    logger.setLevel(logging.DEBUG if debug else logging.INFO)
    logger.propagate = False
    if truncate:
        open(logfile, 'w').close()
    if not logger.handlers:
        handler = logging.FileHandler(logfile, mode='a', encoding='utf-8')
        handler.addFilter(SessionFilter())
        handler.setFormatter(logging.Formatter(
            '[%(asctime)s| %(levelname)s| %(session)s] %(message)s'))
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


def atomic_write(path, text):
    """Replace path with text in one step, so a reader (an exporter, the
    Prometheus file_sd watcher) never sees a half-written file."""
    path = Path(path)
    tmp = path.with_name(f'.{path.name}.tmp')
    tmp.write_text(text, encoding='utf-8')
    os.replace(tmp, path)


def cmd_detail(stdout, stderr, limit=500):
    """What a failing command said. mgmt_cli reports API errors as JSON on
    stdout and exits non-zero with an empty stderr, so stdout is often the
    only account of what went wrong."""
    return (stderr.strip() or stdout.strip() or 'no output')[:limit]


def api_verb(words):
    """The mgmt_cli command ('show', 'login', ...) in words: the first word that
    is neither an option ('-r', '--session-id', ...) nor an option's value."""
    words = [str(w) for w in words]
    i = 0
    while i < len(words) and words[i].startswith('-'):
        i += 2
    return words[i] if i < len(words) else ''


def retryable(error):
    """True when a failed mgmt_cli call timed out (the subprocess, or the API
    saying so) or the API reported it was busy: the call may work next time."""
    return isinstance(error, subprocess.TimeoutExpired) or bool(RETRYABLE.search(str(error)))


def run_bash(argv, timeout):
    """subprocess.run(argv) with captured text output, in its own process
    group: on a timeout the whole group is killed, so a mgmt_cli that bash
    started is not left running (and loading the API) after the call gave up."""
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, start_new_session=True) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            proc.communicate()
            raise
    return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


def old_dir(final):
    """output.old beside output: where the previous tree waits during the swap."""
    final = Path(final)
    return final.with_name(final.name + '.old')


def recover_swap(final):
    """Undo a swap a crash cut in half: output.old with no output is the
    previous run, put it back; with an output beside it, it is just leftover."""
    old = old_dir(final)
    if not old.exists():
        return
    if Path(final).exists():
        shutil.rmtree(old)
    else:
        logger.warning('[cleanup] %s missing, restoring %s', final, old)
        os.rename(old, final)


def swap_dirs(staging, final):
    """Make the staging tree the output: final -> final.old, staging -> final, then
    final.old removed. If the second rename fails the first is undone, so final is
    never left missing. The new tree replaces the old one entirely (no stale files)."""
    staging, final = Path(staging), Path(final)
    old = old_dir(final)
    if old.exists():
        shutil.rmtree(old)
    had_old = final.exists()
    if had_old:
        os.rename(final, old)
    try:
        os.rename(staging, final)
    except Exception:
        if had_old:
            os.rename(old, final)
        raise
    if had_old:
        try:
            shutil.rmtree(old)
        except OSError as e:
            # the new output is in place; a leftover output.old is removed next run
            logger.warning('[report] could not remove %s: %s', old, e)


def merge_dirs(staging, final, owned):
    """A -g run into the output, which keeps the rest of the last full run: every file
    of staging replaces its copy in final (os.replace: a reader never sees half a file),
    a file of final that owned(rel) claims and staging does not have is removed (the run
    would have written it: it is stale), every other file of final stays. Folders left
    empty go, staging is removed. No final yet: staging becomes it. Return the files
    written, as 'folder/file'."""
    staging, final = Path(staging), Path(final)
    written = sorted(p.relative_to(staging).as_posix() for p in staging.rglob('*') if p.is_file())
    if not final.exists():
        os.rename(staging, final)
        return written
    for rel in written:
        dst = final / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        os.replace(staging / rel, dst)
    keep = set(written)
    for path in sorted(final.rglob('*')):
        rel = path.relative_to(final).as_posix()
        if path.is_file() and rel not in keep and owned(rel):
            path.unlink()
            logger.info('[report] removed %s (not written by this -g run)', path)
    for path in sorted((p for p in final.rglob('*') if p.is_dir()), key=lambda p: -len(p.parts)):
        if not any(path.iterdir()):
            path.rmdir()
    shutil.rmtree(staging)
    return written


class CommandError(RuntimeError):
    """A shell command finished with a non-zero exit code."""

    def __init__(self, cmd, returncode, stdout='', stderr=''):
        super().__init__(f'exit code {returncode}: {cmd_detail(stdout, stderr)}')
        self.cmd = cmd
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class State:
    """Attributes every mixin shares, declared and initialised in one place.

    Generator (and the test harnesses) call State.__init__ to get fresh,
    empty result containers; the annotations let editors and type checkers
    see them on self inside each mixin.
    """
    # set by Arguments.args()
    debug: bool
    sms: bool
    targetdomain: Optional[str]
    email: bool                       # send the report by mail (every run unless -ne)
    subject: str                      # mail subject (-sub)
    resend: bool                      # mail the last run's output again, nothing else (-r)
    fwmgmt: bool                      # firewall / management only: no objects, groups,
                                      # interoperable, externally managed, gateway or
                                      # management inventory (-g)
    novpn: bool                       # skip the VPN communities (-nv)
    run_time: str                     # set by a resend: the last run's run time
    run_finished: Optional[float]     # set by a resend: when the last run finished
    # results
    record_lock: Lock                 # guards the check-then-add in Checkpoint._record
    domainlist: List[str]
    inventory: Dict[str, List[str]]   # domain -> [gateway ip] that answered on the CPRID port
    allgws: Dict[str, List[str]]      # domain -> [gateway ip] before the connectivity test
    failures: Dict[str, str]          # gateway ip (or 'domain:<ip>') -> reason
    devtype: Dict[str, str]           # gateway ip -> OS name
    gwobjects: Dict[str, Dict[str, str]]  # gateway ip -> {'name'} of its object
    gw2domain: Dict[str, str]         # gateway ip -> first domain it was found in
    blackboxmain: Dict[str, str]      # gateway ip -> object name (Gaia and VSX)
    blackboxsmb: Dict[str, str]       # gateway ip -> object name (Gaia Embedded)
    fwfeed: Dict[str, Dict[str, str]] # firewall object name -> {ip: interface} (network feed)
    clustervips: Dict[str, Dict[str, str]]  # domain -> {cluster name: VIP}
    # cluster member ip -> {'cluster': cluster name, 'vips': {interface: IPv4 VIP}}
    clustermembers: Dict[str, Dict[str, Any]]
    gwscount: List[str]               # single gateways
    clcount: List[str]                # cluster members
    smbcount: List[str]               # SMB / embedded appliances
    vscount: List[str]                # VSX members
    topology: List[List[str]]         # [object name, interface, ip, mask]
    # domain -> {object name: {'ipv4-address': ip}}
    extmanaged: Dict[str, Dict[str, Dict[str, Any]]]   # externally managed gateways
    interop: Dict[str, Dict[str, Dict[str, Any]]]      # interoperable devices
    interop_topology: List[List[str]]         # [device name, interface, ip, mask]
    # domain ('System Data' for the MDS level) -> {server name: {'ipv4-address': ip, 'type': ...}}
    management: Dict[str, Dict[str, Dict[str, Any]]]   # MDM / MLM / CMA / CLM / SmartEvent ...
    groupresult: Dict[str, Dict[str, Dict[str, Any]]]  # domain -> group -> {object/range: IP value}
    groups_unsupported: Dict[str, List[str]]           # domain -> skipped member descriptions
    objects_lock: Lock                        # guards objects
    objects: List[Dict[str, Any]]             # one record per host / network / service (objects.py)
    vpn_lock: Lock                            # guards the vpn_* results
    vpn_raw: Dict[str, Dict[str, Dict[str, Any]]]  # domain -> type -> 'show vpn-communities-*' answer
    vpn_communities: Dict[str, Dict[str, Dict[str, Any]]]  # domain -> community -> settings
    # domain -> community -> gateway -> role, ip, VPN domain resolved (see vpn.py)
    vpn_gateways: Dict[str, Dict[str, Dict[str, Dict[str, Any]]]]
    gwinventory_lock: Lock                    # guards gwinventory_rows
    gwinventory_rows: List[Dict[str, str]]    # one row per gateway (see gwinventory.py)
    external: Dict[str, Dict[str, str]]       # gateway ip -> {name, ip, interface} toward the internet
    threat_rows: List[Dict[str, str]]         # one IPS / AV / AB row per gateway read
    # management servers (see mgmtinventory.py): cprid context -> [server ip]
    allmgmt: Dict[str, List[str]]             # every one listed
    inventory_mgmt: Dict[str, List[str]]      # the ones that answered on the CPRID port
    mgmt_work: Optional[List[Any]]            # [(cprid context, row)] tested; None: not yet
    written: List[str]                        # 'folder/file' this run put in output/ (-g)
    mgmtinventory_rows: List[Dict[str, str]]  # one row per management server
    counts: Dict[str, int]                    # count.txt totals (set by writefiles)
    started: float                            # time() the run began, for the run time
    build: str                                # version.BUILD (a resend: the run it mails)
    # the directory the writers use during a run: the staging dir beside output/,
    # None when they write to the module's fout (tests, standalone use)
    outdir: Optional[str]
    timings: Dict[str, Any]                   # TIMED_SECTIONS key -> (seconds or None, note)

    def __init__(self):
        self.debug = False
        self.sms = False
        self.targetdomain = None
        self.email = False
        self.subject = mail_subject
        self.resend = False
        self.upload = False         # upload output/ to nginx at the end (upload.py)
        self.upload_note = ''       # why not, for the log
        self.fwmgmt = False
        self.novpn = False
        self.run_time = ''
        self.run_finished = None
        # shared by worker threads; each key is written once
        self.record_lock = Lock()
        self.domainlist = []
        self.inventory = {}
        self.allgws = {}
        self.failures = {}
        self.devtype = {}
        self.gwobjects = {}
        self.gw2domain = {}
        self.blackboxmain = {}
        self.blackboxsmb = {}
        self.fwfeed = {}
        self.clustervips = {}
        self.clustermembers = {}
        self.gwscount = []
        self.clcount = []
        self.smbcount = []
        self.vscount = []
        self.topology = []
        self.extmanaged = {}
        self.interop = {}
        self.interop_topology = []
        self.management = {}
        self.groupresult = {}
        self.groups_unsupported = {}
        self.objects_lock = Lock()
        self.objects = []
        self.vpn_lock = Lock()
        self.vpn_raw = {}
        self.vpn_communities = {}
        self.vpn_gateways = {}
        self.gwinventory_lock = Lock()
        self.gwinventory_rows = []
        self.external = {}
        self.threat_rows = []
        self.allmgmt = {}
        self.inventory_mgmt = {}
        self.mgmt_work = None
        self.written = []
        self.mgmtinventory_rows = []
        self.counts = {}
        self.started = time()
        self.build = BUILD
        self.outdir = None
        self.timings = {}

    @contextmanager
    def section(self, key):
        """Time the block as TIMED_SECTIONS[key]. The elapsed time is recorded even
        when the block raises, and the exception goes on unchanged. A block that
        calls skip(key, ...) itself is listed as skipped, not timed."""
        begin = time()
        try:
            yield
        finally:
            entry = self.timings.get(key, (0.0, ''))
            if entry[0] is not None:   # a block that skipped itself stays skipped
                self.timings[key] = (entry[0] + time() - begin, '')

    def skip(self, key, why):
        """Record TIMED_SECTIONS[key] as left out, and why."""
        self.timings[key] = (None, why)


class Funcs(State):

    @staticmethod
    def _script(cmd):
        return f'{cpprofile}\n{cmd}\n'

    def runcmd(self, cmd, timeout=cmd_timeout, check=True, sensitive_output=False,
               secrets=()):
        """Run cmd inside the Check Point shell environment and return stdout.

        The command is handed straight to bash, so nothing is written to disk.
        Raises CommandError on a non-zero exit when check is True and lets
        subprocess.TimeoutExpired propagate (the command and anything it
        started are killed first). Every string in secrets is masked wherever
        the command is logged.
        """
        script = self._script(cmd)

        def hide(text):
            text = redact(text)
            for secret in secrets:
                if secret:
                    text = text.replace(secret, '***')
            return text

        logger.debug('[runcmd]\n%s', hide(script))
        try:
            r = run_bash(['/bin/bash', '-c', script], timeout)
        except subprocess.TimeoutExpired:
            # the exception would carry the whole script, secrets included,
            # into the log and failures.json: name the redacted command instead
            logger.warning('[runcmd] timed out after %ss: %r', timeout, hide(cmd))
            raise subprocess.TimeoutExpired(hide(cmd), timeout) from None
        logger.info('[runcmd] rc=%s lines=%s bytes=%s',
                    r.returncode, len(r.stdout.splitlines()), len(r.stdout))
        logged_stdout = '[redacted]' if sensitive_output else r.stdout
        logger.debug('[runcmd] STDOUT\n%s\nSTDERR\n%s', logged_stdout, r.stderr)
        if r.returncode == 0 and r.stderr.strip() and not sensitive_output:
            # a child's stderr never reaches the terminal (it is piped); keep it in the log
            logger.warning('[runcmd] stderr of %r: %s', hide(cmd), hide(r.stderr.strip()[:500]))
        if r.returncode != 0:
            log = logger.error if check else logger.debug
            log('[runcmd] exit code %s for %r: %s',
                r.returncode, hide(cmd), hide(cmd_detail(r.stdout, r.stderr)))
            if check:
                raise CommandError(hide(cmd), r.returncode, r.stdout, r.stderr)
        return r.stdout

    ### management api ###
    def _mgmt_json(self, *words, timeout=cmd_timeout, sensitive_output=False):
        """Run 'mgmt_cli <words> --format json' and return the decoded JSON.

        A 'show' call waits for one of the show_concurrency slots, and one that
        times out (or finds the API busy) is tried again, show_attempts times
        in all, show_retry_delay * attempt seconds apart (outside the slot);
        the last failure is raised. Other calls (login, logout) run once.
        """
        cmd = 'mgmt_cli ' + ' '.join(shlex.quote(str(w)) for w in words) + ' --format json'
        if api_verb(words) != 'show':
            return self._mgmt_call(cmd, timeout, sensitive_output)
        attempts = max(1, show_attempts)
        for attempt in range(1, attempts + 1):
            try:
                with show_slots:
                    return self._mgmt_call(cmd, timeout, sensitive_output)
            except Exception as e:
                if attempt == attempts or not retryable(e):
                    if attempt > 1:
                        logger.error('[mgmt_cli] %r failed after %s attempts: %s',
                                     redact(cmd), attempt, e)
                    raise
                wait = show_retry_delay * attempt
                logger.warning('[mgmt_cli] attempt %s/%s of %r failed (%s); retrying in %ss',
                               attempt, attempts, redact(cmd), e, wait)
            sleep(wait)

    def _mgmt_call(self, cmd, timeout, sensitive_output):
        """One mgmt_cli run: decoded JSON, or RuntimeError on an API error."""
        payload = json.loads(self.runcmd(
            cmd, timeout=timeout, sensitive_output=sensitive_output))
        if isinstance(payload, dict) and payload.get('code'):
            raise RuntimeError(
                f"Management API error {payload['code']}: {payload.get('message', '')}")
        return payload

    def _mgmt_cli(self, domain, *words, session=None, sensitive_output=False):
        """Run a read-only mgmt_cli call in one domain and return the decoded JSON.

        Without a session every call logs in with -r true; session is the
        (sid, port) of an open domain session (see Unused._login).
        sensitive_output keeps the answer out of the debug log (it may hold secrets).
        """
        extra = {'sensitive_output': True} if sensitive_output else {}
        if session:
            sid, port = session
            return self._mgmt_json('--session-id', sid, '--port', port, *words, **extra)
        return self._mgmt_json('-r', 'true', '-d', domain, *words, **extra)

    def _list_objects(self, domain, object_type, *extra, session=None, limit=500,
                      sensitive_output=False):
        """Return every object from a paginated 'show <object_type>' call;
        extra words (e.g. 'details-level', 'full') follow limit/offset, and
        limit is the page size. sensitive_output keeps the answers out of the
        debug log (they may hold secrets)."""
        objects, offset = [], 0
        sensitive = {'sensitive_output': True} if sensitive_output else {}
        while True:
            payload = self._mgmt_cli(domain, 'show', object_type,
                                     'limit', limit, 'offset', offset, *extra,
                                     session=session, **sensitive)
            page = payload.get('objects')
            if not isinstance(page, list):
                raise ValueError(f'show {object_type} returned no object list')
            objects.extend(page)
            total = payload.get('total', len(objects))
            if not page or len(objects) >= total:
                return objects
            offset += len(page)

    # The run writes into a staging directory beside output/ and swaps it in when
    # the write phase is done (swap_dirs), so output/ keeps the previous run's
    # files until then, and a run that dies leaves them as they were.
    @staticmethod
    def staging_dir():
        """The staging directory: output.staging beside output/."""
        return f'{fout}.staging'

    def cleanup(self):
        """Start of a run: remove what an unfinished run left behind (the staging
        directory, a half-swapped output.old); output/ itself is not touched."""
        recover_swap(Path(fout))
        staging = Path(self.staging_dir())
        if staging.exists():
            logger.info('[cleanup] removing the unfinished staging directory of an earlier '
                        'run; the previous outputs in %s were kept', fout)
            shutil.rmtree(staging)

    def createdir(self):
        """An empty staging directory; the writers use it through self.outdir."""
        staging = Path(self.staging_dir())
        staging.mkdir(parents=True, exist_ok=True)
        self.outdir = str(staging)
        logger.debug('[createdir] ready: %s (swapped into %s when the run has written)',
                     staging, fout)

    ### concurrency ###
    # The work is I/O bound (waiting on mgmt_cli or a TCP connect), so threads
    # give more parallelism than a process pool with far less overhead, and
    # plain dicts/lists can be shared without multiprocessing.Manager.
    @staticmethod
    def _workers(count):
        return max(1, min(count, max_workers))

    def smp(self, func, arguments):
        """Run func(*args) for every tuple in arguments."""
        arguments = list(arguments)
        if not arguments:
            return
        with ThreadPoolExecutor(max_workers=self._workers(len(arguments))) as pool:
            futures = [pool.submit(func, *args) for args in arguments]
            for f in futures:
                f.result()  # re-raise worker exceptions

    def mp(self, func, arguments):
        """Run func(arg) for every item in arguments."""
        arguments = list(arguments)
        if not arguments:
            return
        with ThreadPoolExecutor(max_workers=self._workers(len(arguments))) as pool:
            list(pool.map(func, arguments))  # consume so exceptions surface
