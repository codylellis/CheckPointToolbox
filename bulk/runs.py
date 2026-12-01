"""One folder per run, so runs that overlap (cron, other projects, threads) never share a
log file or an output folder.

    <runs_root>/<caller>_<YYYYmmdd-HHMMSS>_<pid>/
        run.log     this run's log
        output/     everything the run writes (reports, json, csv, mail/)
        running     marker (pid, start time) while the run is alive

<runs_root>/index.log gets one line per finished run. A caller can own the folder instead
(run_dir): then nothing is pruned and nothing is written outside it.

Python 3.7, standard library only.
"""
import os
import random
import re
import shutil
import time

import config
from funcs import attach_log, bind_run, detach_log, logger

DEFAULT_CALLER = 'bulk'
MARKER = 'running'
LOGNAME = 'run.log'
OUTNAME = 'output'
INDEXNAME = 'index.log'

# <caller>_<YYYYmmdd-HHMMSS>_<pid> and, after a name collision, _<4 hex>.
# Pruning only ever touches folders that match this.
RUN_RE = re.compile(r'^[A-Za-z0-9_-]+_\d{8}-\d{6}_\d+(?:_[0-9a-f]{4})?$')
_DAY = 86400


def sanitize_caller(caller):
    """caller reduced to [A-Za-z0-9_-] (anything else becomes '_'); never empty."""
    name = re.sub(r'[^A-Za-z0-9_-]', '_', str(caller if caller is not None else '')).strip('_-')
    return name[:40] or DEFAULT_CALLER


def runs_root():
    return getattr(config, 'runs_root', os.path.join(config.cwd, 'runs'))


def result_name(code):
    return {0: 'ok', 2: 'partial', 1: 'error'}.get(code, 'exit')


def prune(root, retention_days, stale_marker_days, now=None):
    """Delete run folders under root last modified more than retention_days ago.

    Only folders named like a run folder are considered. One holding a `running` marker
    is kept unless the marker is older than stale_marker_days (a crashed run). Every
    delete is on its own try/except: another process may be pruning the same folder, and
    on Windows a file may be open. 0 / None disables pruning. Returns the folders removed.
    """
    removed = []
    if not retention_days or retention_days <= 0:
        return removed
    now = time.time() if now is None else now
    try:
        names = os.listdir(root)
    except OSError:
        return removed
    for name in names:
        path = os.path.join(root, name)
        try:
            if not RUN_RE.match(name) or os.path.islink(path) or not os.path.isdir(path):
                continue
            if now - os.path.getmtime(path) <= retention_days * _DAY:
                continue
            marker = os.path.join(path, MARKER)
            if os.path.exists(marker):
                stale = stale_marker_days if stale_marker_days else 0
                if now - os.path.getmtime(marker) <= stale * _DAY:
                    continue
            shutil.rmtree(path)
            removed.append(path)
        except Exception as exc:
            logger.debug('[runs] could not prune %s: %s', path, exc)
    return removed


class RunDirError(Exception):
    """A caller-supplied run_dir that bulk must not use."""


def check_run_dir(path):
    """Refuse a run_dir whose output/ holds files that are not a previous bulk run's.

    Funcs.cleanup empties <run_dir>/output, so a wrong --run-dir (/, ~, any folder with an
    output/ subfolder) must never get that far. An empty or missing output/ is fine; a
    non-empty one only when run.log or index.log in the folder was written by bulk.
    Call it before anything is written into the folder. Raises RunDirError.
    """
    out = os.path.join(path, OUTNAME)
    if os.path.islink(out):
        raise RunDirError('refusing --run-dir %s: output is a symlink' % path)
    if not os.path.isdir(out):
        if os.path.lexists(out):
            raise RunDirError('refusing --run-dir %s: output exists and is not a folder' % path)
        return
    try:
        if not os.listdir(out):
            return
    except OSError as exc:
        raise RunDirError('cannot read %s: %s' % (out, exc))
    if (_is_bulk_file(os.path.join(path, LOGNAME), '[run] caller=')
            or _is_bulk_file(os.path.join(path, INDEXNAME), ' caller=')):
        return
    raise RunDirError(
        'refusing --run-dir %s: %s is not empty and the folder is not a previous bulk run '
        '(no run.log / index.log from bulk). Nothing was deleted; use an empty or new '
        'folder' % (path, out))


def _is_bulk_file(path, needle):
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            return needle in f.read(4096)
    except OSError:
        return False


class Run:
    """The lifecycle of one run: start() before the work, finish() in a finally."""

    def __init__(self, caller=None, run_dir=None, debug=False, root=None):
        self.caller = sanitize_caller(caller if caller else DEFAULT_CALLER)
        self.owned = run_dir is not None           # the caller owns the folder
        self.root = root or runs_root()
        self.path = os.path.abspath(run_dir) if self.owned else None
        self.debug = debug
        self.started = time.time()
        self.pid = os.getpid()
        self.run_id = '%s-%s-%s' % (self.pid, int(self.started * 1000), random.randrange(10 ** 6))
        self.handler = None
        self.finished = False

    @property
    def name(self):
        return os.path.basename(self.path)

    @property
    def output(self):
        return os.path.join(self.path, OUTNAME)

    @property
    def log_path(self):
        return os.path.join(self.path, LOGNAME)

    @staticmethod
    def _mkdir(path, exist_ok):
        """Private folder (gateway output inside); the mode is ignored on Windows."""
        os.makedirs(path, mode=0o700, exist_ok=exist_ok)

    def _create(self):
        """Create a new, unique folder: never reuse an existing one."""
        self._mkdir(self.root, exist_ok=True)
        stamp = time.strftime('%Y%m%d-%H%M%S', time.localtime(self.started))
        base = '%s_%s_%s' % (self.caller, stamp, self.pid)
        name = base
        while True:
            path = os.path.join(self.root, name)
            try:
                self._mkdir(path, exist_ok=False)
                return path
            except FileExistsError:
                name = '%s_%04x' % (base, random.randrange(0x10000))

    def start(self):
        if self.owned:
            check_run_dir(self.path)               # before anything is written into it
            os.makedirs(self.path, exist_ok=True)
        else:
            retention = getattr(config, 'run_retention_days', 7)
            stale = getattr(config, 'stale_marker_days', 2)
            prune(self.root, retention, stale)
            self.path = self._create()
        if self.owned:
            os.makedirs(self.output, exist_ok=True)
        else:
            self._mkdir(self.output, exist_ok=True)
        with open(os.path.join(self.path, MARKER), 'w') as f:
            f.write('pid=%s\nstarted=%s\n' % (
                self.pid, time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(self.started))))
        bind_run(self.run_id)
        self.handler = attach_log(self.log_path, self.run_id, self.debug)
        logger.info('[run] caller=%s pid=%s folder=%s', self.caller, self.pid, self.path)
        return self

    def finish(self, code):
        """Log the result, close this run's log, remove the marker, append the index line.
        Safe to call twice; never raises."""
        if self.finished:
            return
        self.finished = True
        took = time.time() - self.started
        try:
            logger.info('[run] result=%s exit=%s duration=%.1fs',
                        result_name(code), code, took)
        except Exception:
            pass
        try:
            if self.handler is not None:
                detach_log(self.handler)
        finally:
            bind_run(None)
        try:
            os.remove(os.path.join(self.path, MARKER))
        except OSError:
            pass
        self._index(code, took)

    def _index(self, code, took):
        """One line, one write call in append mode. Inside the folder when the caller owns
        it (nothing is written outside it); a failure is ignored."""
        try:
            where = self.path if self.owned else self.root
            line = '%s caller=%s pid=%s run=%s result=%s exit=%s duration=%.1fs\n' % (
                time.strftime('%Y-%m-%d %H:%M:%S'), self.caller, self.pid,
                re.sub(r'\s', '_', self.name), result_name(code), code, took)
            fd = os.open(os.path.join(where, INDEXNAME),
                         os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
            try:
                os.write(fd, line.encode('utf-8'))
            finally:
                os.close(fd)
        except Exception:
            pass
