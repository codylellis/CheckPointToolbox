#!/usr/bin/python3
"""log_filter: summarize Check Point logs by the fields set in config.py.

    ./log_filter.py -h      (full help)
"""
import multiprocessing
import os
import sys
from collections import Counter
from time import time

import config
from args import Arguments
from distribute import Distribute
from config import chunk_mb, raw_suffixes, workers
from funcs import logger, setup_logger
from records import Matcher, plan, process
from report import Report
from version import BUILD

# flags that only print and exit: log.log of the last run is left as it is
INFO_FLAGS = {'-h', '--help', '-V', '--version'}


class LogFilter(Arguments, Distribute, Report):

    def __init__(self):
        # set by args()
        self.debug = False
        self.inputs = []
        self.fields = list(config.fields)
        self.group_by = config.group_by
        self.require = list(config.require)
        self.match = dict(config.match)
        self.exclude = dict(config.exclude)
        self.origins = []        # -O: only these gateways' logs (OriginSicName CN)
        self.sort_by = list(config.sort_by)
        self.title = config.pdf_title
        self.email = False
        self.subject = config.mail_subject
        self.tag = ''
        self.no_upload = False
        self.upload_on = False   # upload_url set and no -nu
        self.upload_all = False  # -d: every file of output/ goes up, in one folder
        # -d (distribute.py)
        self.domains = []
        self.window = ''
        self.title_text = ''
        self.remote_args = []
        self.sources = []
        self.notes = []
        self.uploaded = True     # False when the upload was tried and failed

        # results
        self.rows = Counter()  # tuple of field values -> log count
        self.stats = {}        # input file -> read / matched / malformed / seconds
        self.failures = {}     # input file -> reason
        self.groups = {}       # set by group()
        self.runtime = 0.0
        self.pdf = None

    def run(self):
        start = time()
        self.args()
        self.createdir()
        self.cleanup()
        if self.domains:
            self.distribute()   # the domains' log servers run it; results added up here
        else:
            self.filter()
        self.runtime = time() - start
        self.writefiles()

    @staticmethod
    def _workers(count):
        n = workers or max(1, (os.cpu_count() or 2) // 2)
        return max(1, min(n, count))

    def filter(self):
        matcher = Matcher(self.fields, self.require, self.match, self.exclude, self.origins)
        chunk = max(1, int(chunk_mb * 2**20))
        tasks = [t + (matcher,) for t in plan(self.inputs, raw_suffixes, chunk)]
        self.stats = {path: Counter() for path in self.inputs}
        n = self._workers(len(tasks))
        logger.info('[filter] %s files, %s tasks, %s workers, fields=%s require=%s '
                    'match=%s exclude=%s origins=%s', len(self.inputs), len(tasks), n,
                    self.fields, self.require, self.match, self.exclude, self.origins)

        if n == 1:
            results = map(process, tasks)
            self._collect(results, len(tasks))
        else:
            # parsing is CPU bound, so processes rather than threads; fork is
            # the Gaia default and avoids re-importing in every worker
            methods = multiprocessing.get_all_start_methods()
            ctx = multiprocessing.get_context('fork' if 'fork' in methods else None)
            with ctx.Pool(n) as pool:
                self._collect(pool.imap_unordered(process, tasks), len(tasks))

        for path, s in self.stats.items():
            logger.info('[filter] %s : read=%s matched=%s malformed=%s cpu=%.1fs',
                        path, s['read'], s['matched'], s['malformed'], s['seconds'])
        logger.info('[filter] %s distinct rows from %s matching logs',
                    len(self.rows), sum(self.rows.values()))

    def _collect(self, results, total):
        for done, r in enumerate(results, 1):
            self.rows.update(r['rows'])
            s = self.stats[r['path']]
            s.update(r['stats'])
            s['seconds'] += r['seconds']
            where = r['path'] if r['start'] is None else f"{r['path']} [{r['start']}:{r['end']}]"
            if r['error']:
                logger.error('[filter] %s : %s', where, r['error'])
                self.failures[r['path']] = r['error']
            logger.info('[filter] %s/%s done %s : read=%s matched=%s %.1fs', done, total,
                        where, r['stats'].get('read', 0), r['stats'].get('matched', 0),
                        r['seconds'])


def main():
    if INFO_FLAGS & set(sys.argv[1:]):
        LogFilter().args()   # argparse prints and exits
        return 0
    setup_logger()
    start = time()
    logger.info('Start Time: %s build=%s', start, BUILD)
    try:
        lf = LogFilter()
        lf.run()
        logger.info('[complete] files=%s rows=%s groups=%s failures=%s uploaded=%s',
                    len(lf.inputs), len(lf.rows), len(lf.groups), len(lf.failures),
                    lf.uploaded if lf.upload_on else 'off')
        return 2 if lf.failures else 0
    except SystemExit:
        raise  # argparse --help / usage errors
    except Exception:
        logger.exception('[main]')
        return 1
    finally:
        logger.info('Total Run Time : %.1f seconds', time() - start)


if __name__ == '__main__':
    raise SystemExit(main())
