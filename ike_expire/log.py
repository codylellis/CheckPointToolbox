"""One shared logger for every module (`from log import logger`), writing to log.log in the project directory.

Nothing goes to stdout: follow a run with `tail -F log.log`. The log is
started fresh each run. Every line carries the run id, so runs appended or
copied together can be told apart.
"""
import logging
from uuid import uuid4

from config import logfile

logger = logging.getLogger('ike_expire')
run_id = uuid4().hex[:8]


class RunFilter(logging.Filter):
    def filter(self, record):
        record.session = run_id
        return True


def setup_logger(debug=False):
    """Attach the file handler once; later calls only adjust the level."""
    logger.setLevel(logging.DEBUG if debug else logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        handler = logging.FileHandler(logfile, mode='w', encoding='utf-8')
        handler.addFilter(RunFilter())
        handler.setFormatter(logging.Formatter('[%(asctime)s| %(levelname)s| %(session)s] %(message)s'))
        logger.addHandler(handler)
    return logger
