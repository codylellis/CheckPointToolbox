"""One shared logger for every module (`from log import logger`), writing to log.log in the project directory.

Nothing goes to stdout: follow a run with `tail -F log.log`. The log is
started fresh each run. Every line carries the run id, so runs appended or
copied together can be told apart.

One-time passwords never reach the log: every password is registered here
(register_secret) the moment it is made, and every record, and every text that
goes into a report, the mail or the saved scripts, passes through mask().
"""
import logging
from uuid import uuid4

from config import logfile

logger = logging.getLogger('rename')
run_id = uuid4().hex[:8]
MASK = '<OTP>'
_secrets = set()


def register_secret(value):
    """Everything from now on that contains value shows MASK instead."""
    if value:
        _secrets.add(str(value))
    return value


def mask(text):
    """text with every registered secret replaced by MASK."""
    text = str(text)
    for s in _secrets:
        text = text.replace(s, MASK)
    return text


class MaskingFormatter(logging.Formatter):
    """Masks the finished text, so an exception traceback (formatted after the filter ran) cannot leak a
    one-time password either (e.g. a TimeoutExpired that carries a mgmt_cli command line)."""

    def format(self, record):
        return mask(super().format(record))


class RunFilter(logging.Filter):
    def filter(self, record):
        record.session = run_id
        if _secrets:
            record.msg = mask(record.getMessage())
            record.args = ()
        return True


def setup_logger(debug=False):
    """Attach the file handler once; later calls only adjust the level."""
    logger.setLevel(logging.DEBUG if debug else logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        handler = logging.FileHandler(logfile, mode='w', encoding='utf-8')
        handler.addFilter(RunFilter())
        handler.setFormatter(MaskingFormatter(
            '%(asctime)s | %(levelname)-7s | %(session)s | %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'))
        logger.addHandler(handler)
    return logger


def section(title):
    """Log a prominent phase banner for easy visual scanning of log.log."""
    bar = '=' * 76
    logger.info(bar)
    logger.info('  %s', title)
    logger.info(bar)


def sub_section(title):
    """Log a visual divider for an individual unit or gateway."""
    pad = max(4, 72 - len(title))
    logger.info('--- %s %s', title, '-' * pad)


def log_table(headers, rows):
    """Write a neatly aligned ASCII table to log.log at INFO level."""
    clean_rows = [[mask(str(c)) for c in r] for r in rows]
    if not clean_rows:
        logger.info('  (none)')
        return
    widths = [max(len(str(h)), *(len(r[i]) for r in clean_rows)) for i, h in enumerate(headers)]
    # cap the last column's divider so long messages do not produce a 250-char dashed line
    sep_widths = widths[:-1] + [min(widths[-1], 48)]
    fmt = lambda cells: '  ' + ' | '.join(str(v).ljust(w) for v, w in zip(cells, widths)).rstrip()
    logger.info(fmt(headers))
    logger.info('  ' + '-+-'.join('-' * w for w in sep_widths))
    for r in clean_rows:
        logger.info(fmt(r))
