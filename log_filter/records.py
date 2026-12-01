"""Parse CPLogFilePrint output into rows of the configured fields.

Everything here is a plain function or picklable object so it can run in
worker processes. One record looks like

    28 ==>Version: 5 Sequence Number: 1 ... Origin: 10.1.1.1
    Time: 23Sep2026-06:40:12 ... Action: accept OriginSicName: "CN=GW1,O=..."
    ['product': "VPN-1 & FireWall-1"] ['src': 10.2.2.2] ...
    ['user': "Administrator
    "] ['src_user_name': "Administrator
    "] ... <==

A value may contain newlines (identity fields end with one), so a record is
everything from the '==>' line up to the line ending in '<==', not one line.
"""
import fnmatch
import os
import re
import shlex
import time
from collections import Counter
from pathlib import Path

from funcs import runcmd

# names CPLogFilePrint prints before the bracketed fields
HEADER_KEYS = frozenset((
    'Version', 'Sequence Number', 'LUUID', 'ContextNum', 'HLL Key', 'LogId',
    'Origin', 'Time', 'Flags', 'Interface', 'Direction', 'Connection Direction',
    'Action', 'Alert', 'OriginSicName'))
HEADER_SPLIT = re.compile(
    r'(?:^|\s)(' + '|'.join(re.escape(k) for k in sorted(HEADER_KEYS, key=len, reverse=True))
    + r'): ')

# "28 ==>" (the index CPLogFilePrint prints) or "1121  1109 ==>" (with -start)
RECORD_START = re.compile(rb'^\d[\d ]*==>')
RECORD_END = b'<=='
NULLS = frozenset(('', '<null>', '<max_null>'))


def clean(value):
    """Strip whitespace and one pair of surrounding quotes; nulls become ''."""
    value = value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = value[1:-1].strip()
    return '' if value in NULLS else value


def decode(data):
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        return data.decode('latin-1')  # accepts any byte sequence


def sic_cn(value):
    """The CN of a SIC name, lowercased: 'CN=gw1,O=mgmt..x7' -> 'gw1' ('' if none)."""
    m = re.match(r'\s*"?CN=([^,"]*)', value or '', re.IGNORECASE)
    return m.group(1).strip().lower() if m else ''


def _patterns(patterns):
    """One case-insensitive regex for a list of shell-style wildcards."""
    if isinstance(patterns, str):
        patterns = [patterns]
    return re.compile('|'.join(fnmatch.translate(str(p)) for p in patterns), re.IGNORECASE)


class Matcher:
    """Pulls the configured fields out of one record and applies the filters."""

    def __init__(self, fields, require=(), match=None, exclude=None, origins=()):
        self.fields = tuple(fields)
        self.require = tuple(require)
        self.match = {k: _patterns(v) for k, v in (match or {}).items()}
        self.exclude = {k: _patterns(v) for k, v in (exclude or {}).items()}
        # -O: only logs from these gateways / cluster members (the CN of OriginSicName)
        self.origins = frozenset(o.strip().lower() for o in origins or () if o.strip())
        names = set(self.fields) | set(self.require) | set(self.match) | set(self.exclude)
        if self.origins:
            names.add('OriginSicName')
        self.header = names & HEADER_KEYS
        # ['name': value] or ['name:': value]; the value ends at the ']' that
        # is followed by the next field or the end of the record
        self.bracket = {
            n: re.compile(r"\['" + re.escape(n) + r":?': (.*?)\](?=\s+\['|\s*<==)", re.DOTALL)
            for n in sorted(names - self.header)}
        # cheap substring test that rejects most records before any regex runs
        # (a required field, and a match field whose patterns cannot match an
        # empty value, has to be present in the record)
        needed = list(self.require) + [n for n, rx in self.match.items() if not rx.match('')]
        self.tokens = tuple(f"['{n}" for n in dict.fromkeys(needed) if n not in self.header)

    def extract(self, text):
        """Return the tuple of field values, or None if the record is filtered out."""
        for token in self.tokens:
            if token not in text:
                return None
        if self.origins and 'OriginSicName: ' not in text:
            return None

        values = {}
        if self.header:
            head = text.split("['", 1)[0].split('==>', 1)[-1].rsplit('<==', 1)[0]
            parts = HEADER_SPLIT.split(head)
            for key, value in zip(parts[1::2], parts[2::2]):
                if key in self.header:
                    values[key] = clean(value)
        if self.origins and sic_cn(values.get('OriginSicName', '')) not in self.origins:
            return None
        for name, rx in self.bracket.items():
            found = dict.fromkeys(clean(v) for v in rx.findall(text))
            values[name] = '; '.join(v for v in found if v)

        for name in self.require:
            if not values.get(name):
                return None
        for name, rx in self.match.items():
            if not rx.match(values.get(name, '')):
                return None
        for name, rx in self.exclude.items():
            if rx.match(values.get(name, '')):
                return None
        return tuple(values.get(f, '') for f in self.fields)


def iter_records(lines, stats):
    """Group lines into whole records (bytes). Lines outside a record (the
    CPLogFilePrint preamble) are skipped; a record cut off by the next one or
    by the end of input is counted as malformed."""
    buf = None
    for line in lines:
        if RECORD_START.match(line):
            if buf is not None:
                stats['malformed'] += 1
            buf = [line]
        elif buf is None:
            continue
        else:
            buf.append(line)
        if line.rstrip().endswith(RECORD_END):
            yield b''.join(buf)
            buf = None
    if buf is not None:
        stats['malformed'] += 1


def text_lines(path, start, end):
    """Lines of an exported text file for the records that begin in
    [start, end). The record in progress at `end` is read to its close, and
    the tail of the record in progress at `start` is left to the chunk before."""
    with open(path, 'rb') as f:
        if start:
            f.seek(start - 1)
            f.readline()  # finish the line that straddles the boundary
        pos = f.tell()
        for line in f:
            if pos >= end and RECORD_START.match(line):
                return
            pos += len(line)
            yield line


def raw_lines(path):
    """Lines of a binary log, exported on the fly by CPLogFilePrint."""
    return runcmd(f'CPLogFilePrint {shlex.quote(path)}')


def is_raw(path, raw_suffixes):
    return Path(path).suffix.lower() in {s.lower() for s in raw_suffixes}


def plan(paths, raw_suffixes, chunk_bytes):
    """Split the inputs into (path, start, end) tasks. Binary logs are one
    task (start/end None); text files are cut into chunk_bytes pieces."""
    tasks = []
    for path in paths:
        if is_raw(path, raw_suffixes):
            tasks.append((path, None, None))
            continue
        size = os.path.getsize(path)
        starts = range(0, size, chunk_bytes) or [0]
        tasks.extend((path, s, min(s + chunk_bytes, size)) for s in starts)
    return tasks


def process(task):
    """Worker: parse one task. Returns rows and counters; never raises."""
    path, start, end, matcher = task
    began = time.time()
    rows, stats, error = Counter(), Counter(), None
    lines = raw_lines(path) if start is None else text_lines(path, start, end)
    try:
        for record in iter_records(lines, stats):
            stats['read'] += 1
            row = matcher.extract(decode(record))
            if row is not None:
                rows[row] += 1
                stats['matched'] += 1
    except Exception as e:
        # keep what was parsed before the failure; the caller records the error
        error = f'{type(e).__name__}: {e}'
    finally:
        lines.close()
    return {'path': path, 'start': start, 'end': end, 'rows': rows,
            'stats': dict(stats), 'error': error, 'seconds': time.time() - began}
