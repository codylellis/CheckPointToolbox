"""The local CSV: one row per gateway / cluster member / cluster, and the checks that need nothing else.

Supported CSV formats (header row required, case-insensitive, any column order; whitespace ignored;
blank lines and lines starting with '#' are skipped):

  1) Standard 3-column IP format:
       IP Address,Gaia Name,SIC Name
       192.0.2.245,GW-1-complete,GW-1-complete

  2) Shorthand 2-column IP format (sets both Gaia Name and SIC Name to New Name):
       IP Address,New Name
       192.0.2.245,GW-1-complete

  3) Name-based format (looks up the gateway / member / cluster by its current object name):
       Current Name,New Name
       GW-1,GW-1-complete
       CXL-1,CXL-1-complete
     ("Old Name", "Object Name" or "Name" are accepted aliases for "Current Name", and separate
      "Gaia Name" + "SIC Name" columns may be used in place of "New Name".)

A row that is wrong is still a row (status invalid, with the reason), so the report lists it.
"""
import csv
from collections import defaultdict

from funcs import hostname_error, object_name_error, valid_ipv4
from log import logger
from model import CLUSTER, INVALID, Row

HEADERS = ('ip address', 'gaia name', 'sic name')
NAME_KEY_ALIASES = ('current name', 'old name', 'object name', 'name')


class InputError(Exception):
    pass


def _parse_header(names, path, line_no):
    """Identify the CSV header format and return (mode, col_map). Raises InputError when unrecognized."""
    def idx(col):
        return names.index(col)

    has_ip = 'ip address' in names
    name_key = next((k for k in NAME_KEY_ALIASES if k in names), None)
    has_gaia_sic = 'gaia name' in names and 'sic name' in names
    has_new = 'new name' in names

    if has_ip and has_gaia_sic:
        return 'ip+gaia+sic', {'ip': idx('ip address'), 'gaia': idx('gaia name'), 'sic': idx('sic name')}
    if has_ip and has_new:
        return 'ip+new_name', {'ip': idx('ip address'), 'new': idx('new name')}
    if name_key and has_gaia_sic:
        return f'{name_key}+gaia+sic', {'cur': idx(name_key), 'gaia': idx('gaia name'), 'sic': idx('sic name')}
    if name_key and has_new:
        return f'{name_key}+new_name', {'cur': idx(name_key), 'new': idx('new name')}

    raise InputError(
        f'{path}: line {line_no} header not recognized ({", ".join(names)}); expected one of: '
        f'"IP Address,Gaia Name,SIC Name", "IP Address,New Name", or "Current Name,New Name"'
    )


def read_rows(path):
    """The CSV as [Row]. InputError when the file cannot be read or has no usable header / data rows."""
    try:
        with open(path, newline='', encoding='utf-8-sig') as f:
            reader = csv.reader(f)
            mode, cols = None, None
            rows = []
            for n, cells in enumerate(reader, 1):
                cells = [c.strip() for c in cells]
                if not any(cells):
                    continue
                first = next((c for c in cells if c), '')
                if first.startswith('#'):
                    continue
                if cols is None:
                    mode, cols = _parse_header([c.lower() for c in cells], path, n)
                    continue
                get = lambda k: cells[cols[k]] if k in cols and cols[k] < len(cells) else ''
                if 'new' in cols:
                    gaia = sic = get('new')
                else:
                    gaia, sic = get('gaia'), get('sic')
                ip = get('ip') if 'ip' in cols else ''
                cur = get('cur') if 'cur' in cols else ''
                row = Row(n, ip, gaia, sic, lookup_name=cur)
                if 'cur' in cols and not cur:
                    invalid(row, 'Current Name is empty')
                rows.append(row)
    except (OSError, UnicodeDecodeError, csv.Error) as e:
        raise InputError(f'cannot read {path}: {e}')
    if cols is None:
        raise InputError(f'{path}: no header row (IP Address,Gaia Name,SIC Name or Current Name,New Name)')
    if not rows:
        raise InputError(f'{path}: no data rows')
    logger.info('[input] loaded %s row(s) from %s (format: %s)', len(rows), path, mode)
    return rows


def invalid(row, why):
    row.status = INVALID
    row.message = why if not row.message else f'{row.message}; {why}'


def check_csv(rows):
    """What can be checked without the management server: IP / current name and new object names,
    duplicates of IPs / current names / new object names. The Gaia name is checked after resolving
    (a cluster row has none)."""
    for r in rows:
        if not r.lookup_name and 'Current Name is empty' not in r.message:
            if not valid_ipv4(r.ip):
                invalid(r, f'"{r.ip}" is not an IPv4 address')
        if not r.sic_name:
            invalid(r, 'SIC Name / New Name is empty')
        else:
            err = object_name_error(r.sic_name)
            if err:
                invalid(r, err)
    dup(rows, lambda r: r.ip if r.ip and valid_ipv4(r.ip) else None, 'IP address')
    dup(rows, lambda r: r.lookup_name.lower() if r.lookup_name else None, 'Current Name')
    dup(rows, lambda r: r.sic_name.lower() or None, 'SIC Name')


def check_gaia_names(rows):
    """After resolving: the Gaia Name of every row that has a hostname to set (not a cluster row)."""
    for r in rows:
        if r.status or r.kind == CLUSTER:
            continue
        if not r.gaia_name:
            invalid(r, 'Gaia Name is empty')
        else:
            err = hostname_error(r.gaia_name)
            if err:
                invalid(r, err)
    dup([r for r in rows if r.kind != CLUSTER], lambda r: r.gaia_name.lower() or None, 'Gaia Name')


def dup(rows, key, what):
    """Mark every row that shares its `what` with another row."""
    seen = defaultdict(list)
    for r in rows:
        k = key(r)
        if k:
            seen[k].append(r)
    for k, group in seen.items():
        if len(group) > 1:
            lines = ', '.join(str(r.line) for r in group)
            for r in group:
                invalid(r, f'duplicate {what} "{k}" in the CSV (lines {lines})')
