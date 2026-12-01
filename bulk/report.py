import csv
import json
import os
from pathlib import Path
from uuid import uuid4

from config import invf
from funcs import clean_lines, logger
from mail import Mail
from upload import Upload


def write_json_atomic(path, data):
    """Write json to a temp file in the same folder, then os.replace it over path, so a
    reader (or an overlapping run) never sees a truncated file."""
    tmp = f'{path}.{os.getpid()}.{uuid4().hex[:8]}.tmp'
    try:
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=4)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


class Report(Mail, Upload):

    def writefiles(self):
        jfiles = {
            'failures': self.failures,
            # one tidy list entry per output line
            'stdout': {gw: clean_lines(out) for gw, out in self.stdout.items()},
            # raw output exactly as returned, one string per gateway
            'stdout_dump': self.stdout,
            'allgws': self.allgws,
        }
        if self.generate:
            jfiles.update({
                'inventory': self.inventory,
                'devtype': self.devtype,
                'gwscount': self.gwscount,
                'clcount': self.clcount,
                'smbcount': self.smbcount,
            })

        for name, data in jfiles.items():
            with open(f'{self.fout}/{name}.json', 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=4)
            logger.info('[report] wrote %s/%s.json', self.fout, name)

        # make csv of stdout information (raw multi-line output per gateway)
        with open(f'{self.fout}/stdout.csv', 'w', encoding='utf-8', newline='') as f:
            csv.writer(f).writerows(self.stdout.items())

        # cache the freshly generated inventory for the next run; a run on
        # specific domains (-m <ip>) only refreshes those domains in the cache
        if self.generate:
            cache = self.inventory
            if self.targetdomain != 'all' and Path(invf).exists():
                with open(invf, 'r', encoding='utf-8') as f:
                    cache = {**json.load(f), **self.inventory}
            write_json_atomic(invf, cache)
            logger.info('[report] cached %s domains in %s', len(cache), invf)

        # reverse lookup: gateway -> domain, split by failure type
        gateway_domains = {gw: domain
                           for domain, gws in self.inventory.items()
                           for gw in gws}
        self.cprid = {}   # no output / CPRID (NULL BUF)
        self.failed = {}  # every other execution failure
        for gw, reason in self.failures.items():
            if gw not in gateway_domains:
                continue  # domain-level discovery failure, already logged
            bucket = self.cprid if ('NULL' in reason or 'Empty' in reason) else self.failed
            bucket[gw] = gateway_domains[gw]

        logger.info('[report] Gateway execution failures: %s', self.failed)
        logger.info('[report] No output or CPRID issue: %s', self.cprid)

        self.reportfiles()
        # the zip of every output file: uploaded with the report (the run's one-file
        # download on /bulk/), never mailed
        archive = self.mailzip()
        # before the mail: the Summary links the run on nginx (or says why it is not
        # there), and an SMTP failure never keeps the files off nginx
        self.upload_results()
        if self.email:
            self.ugotmail()
        else:
            logger.info('[mail] -ne: no mail sent; the pdf and %s are in %s',
                        archive.name, archive.parent)
