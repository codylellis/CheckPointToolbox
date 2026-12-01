import csv
import ipaddress
import json
import socket
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

import config
from config import dns_workers, fout, reverse_dns
from funcs import Funcs, blank_last, logger, value_key
from mail import Mail
from pdf import write_pdf
from upload import Upload
from version import BUILD


def record_key(fields, sort_by):
    """Sort key for (row, count): each sort_by field ascending ('logs': most
    first), then most logs, then the row."""
    index = [None if s == 'logs' else fields.index(s) for s in sort_by]

    def key(item):
        row, count = item
        return (*((-count,) if i is None else blank_last(row[i]) for i in index),
                -count, row)
    return key


def group_key(group_by, sort_by):
    """Sort key for (group_by value, group): each sort_by field ascending
    ('logs': most first; another field: the group's lowest value of it),
    then the group_by value."""
    def key(item):
        name, g = item
        parts = []
        for s in sort_by:
            if s == 'logs':
                parts.append((-g['logs'],))
            elif s == group_by:
                parts.append(blank_last(name))
            else:
                parts.append(blank_last((g['values'][s] or [''])[0]))
        return (*parts, value_key(name))
    return key


def reverse_dns_lookup(address):
    """Return the PTR hostname for an IP address, or an empty string."""
    try:
        ipaddress.ip_address(address)
        return socket.gethostbyaddr(address)[0].rstrip('.')
    except (ValueError, OSError):
        return ''


def reverse_dns_lookups(addresses):
    """Resolve IPs concurrently; non-IP values are skipped."""
    ips = []
    for a in dict.fromkeys(addresses):
        try:
            ipaddress.ip_address(a)
            ips.append(a)
        except ValueError:
            pass
    if not ips:
        return {}
    with ThreadPoolExecutor(max_workers=min(dns_workers, len(ips))) as pool:
        return dict(zip(ips, pool.map(reverse_dns_lookup, ips)))


class Report(Funcs, Mail, Upload):

    @property
    def collect(self):
        """The fields listed per group: every field except group_by."""
        return [f for f in self.fields if f != self.group_by]

    def group(self):
        """Fold the distinct rows into one entry per group_by value."""
        gi = self.fields.index(self.group_by)
        others = [(i, f) for i, f in enumerate(self.fields) if i != gi]
        logs, values = Counter(), {}
        for row, count in self.rows.items():
            key = row[gi]
            logs[key] += count
            sets = values.setdefault(key, {f: set() for _, f in others})
            for i, f in others:
                if row[i]:
                    sets[f].add(row[i])

        names = reverse_dns_lookups(logs) if reverse_dns else {}
        groups = {
            key: {'hostname': names.get(key, ''),
                  'logs': logs[key],
                  'values': {f: sorted(v, key=value_key) for f, v in values[key].items()}}
            for key in logs}
        self.groups = dict(sorted(groups.items(), key=group_key(self.group_by, self.sort_by)))
        logger.info('[report] %s groups by %s (%s resolved)', len(self.groups),
                    self.group_by, sum(1 for n in names.values() if n))

    def totals(self):
        read = sum(s['read'] for s in self.stats.values())
        matched = sum(s['matched'] for s in self.stats.values())
        malformed = sum(s['malformed'] for s in self.stats.values())
        totals = {'Files parsed': len(self.stats),
                  'Logs read': read,
                  'Logs matched': matched,
                  'Malformed records': malformed,
                  'Distinct rows': len(self.rows)}
        if not self.group_by and len(self.fields) == 1:
            # one field, one row per value: the row count is the unique count
            totals[f'Distinct {self.fields[0]}'] = len(self.rows)
        if self.group_by:
            totals[f'Distinct {self.group_by}'] = len(self.groups)
        totals.update({'Failures': len(self.failures),
                       'Parse time (s)': round(self.runtime, 1)})
        return totals

    def ranked(self):
        """The distinct rows in sort_by order (default most frequent first):
        [(row, count)]."""
        return sorted(self.rows.items(), key=record_key(self.fields, self.sort_by))

    def writefiles(self):
        if self.group_by:
            self.group()

        # one row per distinct combination, in sort_by order
        ranked = self.ranked()
        with open(f'{fout}/records.csv', 'w', encoding='utf-8', newline='') as f:
            w = csv.writer(f)
            w.writerow(self.fields + ['count'])
            for row, count in ranked:
                w.writerow(list(row) + [count])
        written = ['records.csv']

        if self.group_by:
            collect = self.collect
            with open(f'{fout}/groups.csv', 'w', encoding='utf-8', newline='') as f:
                w = csv.writer(f)
                w.writerow([self.group_by, 'hostname', 'logs'] + collect)
                for key, g in self.groups.items():
                    w.writerow([key, g['hostname'], g['logs']]
                               + [', '.join(g['values'][c]) for c in collect])
            written.append('groups.csv')

        report = {
            'title': self.title,
            'generated': datetime.now().strftime('%Y-%m-%d %H:%M'),
            'build': BUILD,
            'group_by': self.group_by,
            'sort_by': self.sort_by,
            'fields': self.fields,
            'filters': {'require': self.require, 'match': self.match,
                        'exclude': self.exclude,
                        **({'origins': self.origins} if self.origins else {})},
            'totals': self.totals(),
            'files': {p: dict(s) for p, s in self.stats.items()},
            'failures': self.failures,
            'groups': self.groups,
            # [field values..., count]; the PDF lists these when not grouped and
            # uses them for the per-group detail rows when grouped
            'records': [list(row) + [count] for row, count in ranked],
        }
        if self.sources:   # -d: the log servers read, one row per job
            report['sources'] = self.sources
        if self.notes:
            report['notes'] = self.notes
        with open(f'{fout}/report.json', 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=4)
        written.append('report.json')
        logger.info('[report] wrote %s to %s', ', '.join(written), fout)

        # a broken PDF should not cost the CSVs or the email
        try:
            self.pdf = str(write_pdf(report, f'{fout}/log_filter.pdf'))
            logger.info('[report] wrote %s (%s bytes)', self.pdf, Path(self.pdf).stat().st_size)
        except Exception as e:
            logger.exception('[report] pdf')
            self.failures['pdf'] = f'[pdf] : Error : {e}'

        # a failed mail is logged and never stops the upload (and the reverse); each
        # failure makes the exit code 2
        if self.email:
            try:
                self.ugotmail()
            except Exception as e:
                logger.exception('[mail] NOT sent')
                self.failures['mail'] = f'[mail] : Error : {type(e).__name__}: {e}'
        else:
            logger.info('[mail] off (no -e)')
        self.upload_results()
        if not self.uploaded:
            self.failures['upload'] = '[upload] : NOT done (see log.log)'
