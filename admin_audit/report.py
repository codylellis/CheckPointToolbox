import csv
import json

from config import delete_after, fout
from enforce import Enforce
from funcs import logger
from report_html import build_html

HTML = 'admin_audit.html'
COLUMNS =['name', 'status', 'strikes', 'last_login', 'email', 'created', 'authentication',
           'profile', 'note', 'product', 'log_server', 'client_ip', 'comments']


class Report(Enforce):

    def writefiles(self):
        self.inactive = sorted(n for n, a in self.admins.items() if a['status'] == 'inactive')
        logger.info('[report] inactive: %s', self.inactive)

        # strikes, warnings and deletions first, so the files and the summary record them
        self.enforce()

        jfiles = {
            'admins': self.admins,
            'inactive': {n: self.admins[n] for n in self.inactive},
            'deleted': self.deleted,
            'notified': self.notified,
            'failures': self.failures,
        }
        for name, data in jfiles.items():
            with open(f'{fout}/{name}.json', 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=4, sort_keys=True)
            logger.info('[report] wrote %s/%s.json', fout, name)

        # one row per administrator, the ones needing attention first
        order = {'deleted': 0, 'inactive': 1, 'error': 2, 'new': 3, 'active': 4, 'skipped': 5}
        rows = sorted(self.admins.values(), key=lambda a: (order.get(a['status'], 9), a['name']))
        with open(f'{fout}/admins.csv', 'w', encoding='utf-8', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=COLUMNS, extrasaction='ignore')
            writer.writeheader()
            writer.writerows(rows)

        # the summary report as a page (uploaded to nginx; not in the mail archive)
        with open(f'{fout}/{HTML}', 'w', encoding='utf-8') as f:
            f.write(build_html(self, page=True))
        logger.info('[report] wrote %s/%s', fout, HTML)

        # a failed mail is logged and never stops the upload; it makes the exit code 2
        if self.email:
            try:
                self.ugotmail()
            except Exception as e:
                logger.error('[mail] NOT sent: %s: %s', type(e).__name__, e)
                self.mailed = False

    def summary(self):
        """Short end-of-run summary in log.log (nothing on stdout); the details are in the output files."""
        logger.info('[summary] %s administrators, window %s -> %s', len(self.admins), self.start, self.end)
        logger.info('[summary] enforcement: %s', self.mode())
        logger.info('[summary] mail %s', ('sent' if self.mailed else 'NOT sent') if self.email else 'off (-ne)')
        for a in sorted(self.admins.values(), key=lambda a: a['name']):
            strikes = f"{a['strikes']}/{delete_after}" if a['strikes'] else ''
            logger.info('[summary]   %-9s %-5s %-21s %s%s', a['status'], strikes, a['last_login'] or '-',
                        a['name'], f"  ({a['note']})" if a['note'] else '')
        logger.info('[summary] inactive: %s  deleted: %s  notified: %s  failures: %s  reports: %s',
                    len(self.inactive), len(self.deleted), len(self.notified), len(self.failures), fout)
