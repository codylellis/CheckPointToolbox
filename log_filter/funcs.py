import ipaddress
import logging
import subprocess
import tempfile
from collections import Counter
from glob import glob
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from config import fout, logfile

# One shared logger for every module: `from funcs import logger`.
logger = logging.getLogger('log_filter')

cpprofile = 'source /etc/profile.d/CP.sh'


def value_key(value):
    """Numbers (ports, protocols) by value, then IPs in address order, then
    everything else alphabetically."""
    if value.isdigit():
        return (0, int(value), '')
    try:
        ip = ipaddress.ip_address(value)
        return (ip.version, int(ip), '')
    except ValueError:
        return (7, 0, value.lower())


def blank_last(value):
    """Sort key for one field value: value_key order, empty values last."""
    return (0, value_key(value)) if value else (1,)


def setup_logger(debug=False):
    """Attach the file handler once; later calls only adjust the level."""
    logger.setLevel(logging.DEBUG if debug else logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        handler = logging.FileHandler(logfile, mode='w', encoding='utf-8')
        handler.setFormatter(logging.Formatter(
            '[%(asctime)s| %(levelname)s| %(processName)s] %(message)s'))
        logger.addHandler(handler)
    return logger


class CommandError(RuntimeError):
    """A shell command finished with a non-zero exit code."""

    def __init__(self, cmd, returncode, stderr=''):
        super().__init__(f'exit code {returncode}: {stderr.strip() or "no stderr"}')
        self.cmd = cmd
        self.returncode = returncode
        self.stderr = stderr


def runcmd(cmd):
    """Run cmd inside the Check Point shell and yield its stdout lines (bytes)
    as they are produced.

    The command is handed straight to bash, so nothing is written to disk and
    output of any size streams through without being held in memory. stderr
    goes to a temporary file so a chatty command cannot fill the pipe and
    stall. Raises CommandError once the output is consumed if the command
    exits non-zero; stopping early kills the command.
    """
    logger.debug('[runcmd] %s', cmd)
    with tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(['/bin/bash', '-c', f'{cpprofile}\n{cmd}\n'],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=err)
        assert proc.stdout is not None  # stdout=PIPE always sets it
        try:
            yield from proc.stdout
        finally:
            proc.stdout.close()
            if proc.poll() is None:
                proc.kill()
            rc = proc.wait()
        if rc != 0:
            err.seek(0)
            raise CommandError(cmd, rc, err.read().decode('utf-8', 'replace'))


class State:
    """Attributes every mixin shares; LogFilter.__init__ assigns the real values.

    Declared here (no values, so no runtime effect) so editors and type
    checkers know they exist on self inside each mixin.
    """
    # set by Arguments.args()
    debug: bool
    inputs: List[str]
    fields: List[str]
    group_by: Optional[str]   # None = not grouped
    require: List[str]        # config.require, or -r for one run
    match: Dict[str, Any]     # config.match, or -m for one run
    exclude: Dict[str, Any]   # config.exclude, or -x for one run
    origins: List[str]        # -O: only these gateways' logs (CN of OriginSicName); [] = all
    sort_by: List[str]        # fields and/or 'logs'; [] = default order
    title: str
    email: bool
    subject: str
    tag: str                  # the -T text ('' without -T): part of the uploaded pdf's name
    no_upload: bool           # -nu
    upload_on: bool           # upload_url set and no -nu
    upload_all: bool          # -d runs: upload every file of output/ (a folder), not only the pdf
    # -d (distribute.py): domains, the -t window and -T text, the flags each job repeats
    domains: List[str]        # [] = not a -d run
    window: str
    title_text: str
    remote_args: List[str]
    sources: List[List[Any]]  # one row per job: domain, log server, server, gateways, status, ...
    notes: List[str]          # gateways not read / read twice, domains without gateways
    # set by Upload.upload_results(): False only when the upload was tried and failed
    uploaded: bool
    # results
    rows: Counter             # tuple of field values -> log count
    stats: Dict[str, Dict]    # input file -> read / matched / malformed / seconds
    failures: Dict[str, str]  # input file -> reason
    groups: Dict[str, Dict]   # group_by value -> hostname, logs, values per field; {} if not grouped
    runtime: float
    pdf: Optional[str]
    # methods one mixin calls on another (Mail uses Report.totals)
    totals: Callable[[], Dict[str, Any]]


class Funcs(State):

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
