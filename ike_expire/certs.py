"""The valid IKE (VPN) certificates of every Internal CA on this server and when they expire.

On a Multi-Domain Server, mdsstat lists the Domain Management Servers here
(CMAs) and for each one whose CPCA is up

    mdsenv <cma>; cpca_client lscert -stat Valid -kind IKE

lists its valid IKE certificates (one per gateway / cluster member: Subject
CN=<object> VPN Certificate, Serial, Not_Before, Not_After). A CMA whose CPCA
is down is reported as not checked. The CMA names are mapped to their domains
with mgmt_cli -r true show-domains (read-only). A single management server
(no mdsstat) has one ICA: the same cpca_client without mdsenv.
"""
import datetime
import json
import re
import shlex
import socket
import subprocess

from config import cmd_timeout
from log import logger

LSCERT = 'cpca_client lscert -stat Valid -kind IKE'
DATE_FORMATS = ('%a %b %d %H:%M:%S %Y', '%b %d %H:%M:%S %Y', '%a %b %d %Y', '%b %d %Y',
                '%Y-%m-%d %H:%M:%S', '%Y-%m-%d')
ANSI = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')
STATUSES = ('expired', 'critical', 'expiring', 'ok')


class CertError(Exception):
    pass


def sh(cmd, timeout=None):
    """Run cmd in bash with the Check Point environment (mdsenv, cpca_client, mgmt_cli);
    (exit code, stdout + stderr)."""
    timeout = timeout or cmd_timeout
    logger.debug('[cmd] %s', cmd)
    try:
        p = subprocess.run(['/bin/bash', '-c', f'source /etc/profile.d/CP.sh >/dev/null 2>&1; {cmd}'],
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise CertError(f'{cmd.split(";")[-1].strip()}: no answer in {timeout}s')
    except OSError as e:
        raise CertError(f'{cmd}: {e}')
    return p.returncode, (p.stdout or '') + (p.stderr or '')


def parse_date(text):
    cleaned = ' '.join(text.split())
    for fmt in DATE_FORMATS:
        try:
            return datetime.datetime.strptime(cleaned, fmt)
        except ValueError:
            continue
    return None


def parse_mdsstat(text):
    """mdsstat -> [(CMA name, CPCA state: 'up' / 'down' / ...)], read by the column headers."""
    cols, out = None, []
    for line in ANSI.sub('', text).splitlines():
        line = line.strip()
        if not line.startswith('|'):
            continue
        cells = [c.strip() for c in line.strip('|').split('|')]
        if cols is None:
            if 'Name' in cells and 'CPCA' in cells:
                cols = cells
            continue
        if cells and cells[0] == 'CMA' and len(cells) == len(cols):
            row = dict(zip(cols, cells))
            state = row['CPCA'].split()
            out.append((row['Name'], state[0].lower() if state else ''))
    return out


def parse_lscert(text):
    """cpca_client lscert -> [{subject, status, kind, serial, not_before, not_after (datetimes)}];
    an entry whose dates do not parse keeps them as None."""
    certs, cur = [], None
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r'Subject\s*=\s*(.*)$', line)
        if m:
            cur = {'subject': m.group(1).strip(), 'not_before': None, 'not_after': None}
            certs.append(cur)
            continue
        if cur is None:
            continue
        for k, v in re.findall(r'\b(Status|Kind|Serial)\s*=\s*(\S+)', line):
            cur[k.lower()] = v
        m = re.search(r'Not_Before:\s*(.+?)\s+Not_After:\s*(.+)$', line)
        if m:
            cur['not_before'], cur['not_after'] = parse_date(m.group(1)), parse_date(m.group(2))
        elif 'Not_After:' in line:
            cur['not_after'] = parse_date(line.split('Not_After:', 1)[1])
    return certs


def gateway_name(subject):
    """'CN=gw1 VPN Certificate,O=cma1.mds1.abc123' -> 'gw1'."""
    m = re.search(r'(?:^|,)\s*CN\s*=\s*([^,]+)', subject, re.I)
    cn = m.group(1).strip() if m else subject
    return re.sub(r'\s+VPN Certificate$', '', cn, flags=re.I)


def status(days, warn_days, alert_days):
    if days < 0:
        return 'expired'
    if days <= warn_days:
        return 'critical'
    if days <= alert_days:
        return 'expiring'
    return 'ok'


def counts(rows):
    out = dict.fromkeys(STATUSES, 0)
    for r in rows:
        out[r['status']] += 1
    return out


def cma_domains(run=sh, page=500):
    """{Domain Management Server name: domain name} from mgmt_cli -r true show-domains ({} if that fails)."""
    out, offset = {}, 0
    while True:
        try:
            rc, text = run(f'mgmt_cli -r true show-domains details-level full limit {page} offset {offset} '
                           '--format json')
            data = json.loads(text)
        except (CertError, ValueError) as e:
            logger.warning('[certs] show-domains: %s (CMAs are listed without their domain)', e)
            return out
        if rc != 0:
            logger.warning('[certs] show-domains: %s (CMAs are listed without their domain)',
                           data.get('message', f'exit code {rc}'))
            return out
        for d in data.get('objects', []):
            for s in d.get('servers', []):
                if s.get('name'):
                    out[s['name']] = d['name']
        offset += page
        if offset >= data.get('total', 0):
            return out


def collect(domains=None, warn_days=30, alert_days=90, run=sh, now=None):
    """(rows soonest expiry first, checked CAs, failures). domains: only the CMAs of these domains (-d)."""
    now = now or datetime.datetime.now()
    cas, failed, checked = [], [], []
    try:
        rc, out = run('mdsstat')
    except CertError as e:
        return [], [], [f'mdsstat: {e}']
    if rc == 127 or 'command not found' in out:
        host = socket.gethostname()                     # single management server: its own ICA
        logger.info('[certs] no mdsstat: single management server %s', host)
        cas.append(('', host, host, LSCERT))
    else:
        cmas = parse_mdsstat(out)
        if not cmas:
            return [], [], ['mdsstat: no Domain Management Server listed']
        names = cma_domains(run)
        wanted = {d.lower() for d in domains or []}
        for cma, cpca in cmas:
            dom = names.get(cma, '')
            if wanted and dom.lower() not in wanted and cma.lower() not in wanted:
                continue
            label = f'{dom} ({cma})' if dom else cma
            if cpca == 'up':
                cas.append((dom, cma, label, f'mdsenv {shlex.quote(cma)} >/dev/null 2>&1; {LSCERT}'))
            elif cpca == 'down':
                logger.warning('[certs] %s: CPCA is down, not checked', label)
                failed.append(f'{label}: CPCA down')
            else:
                logger.info('[certs] %s: CPCA %s, skipped', label, cpca or 'not listed')
        if wanted and not cas and not failed:
            failed.append(f'no Domain Management Server here for {" ".join(sorted(domains))}')

    rows, seen = [], set()
    for dom, cma, label, cmd in cas:
        try:
            rc, out = run(cmd)
        except CertError as e:
            logger.error('[certs] %s: %s', label, e)
            failed.append(f'{label}: {e}')
            continue
        if rc != 0 and 'Operation succeeded' not in out:
            last = [x for x in out.strip().splitlines() if x.strip()][-1:] or [f'exit code {rc}']
            logger.error('[certs] %s: cpca_client failed: %s', label, last[0].strip())
            failed.append(f'{label}: cpca_client {last[0].strip()[:120]}')
            continue
        checked.append(label)
        n = 0
        for c in parse_lscert(out):
            if not c['not_after']:
                logger.warning('[certs] %s: no Not_After date for %s', label, c['subject'])
                failed.append(f'{label}: no expiry date for {c["subject"]}')
                continue
            key = (dom or cma, c.get('serial'), c['subject'])
            if key in seen:                 # the same ICA seen through two CMAs
                continue
            seen.add(key)
            n += 1
            days = (c['not_after'] - now).days
            rows.append({
                'status': status(days, warn_days, alert_days), 'gateway': gateway_name(c['subject']),
                'domain': dom, 'cma': cma, 'not_after': c['not_after'].strftime('%Y-%m-%d %H:%M'),
                'days_left': days,
                'not_before': c['not_before'].strftime('%Y-%m-%d %H:%M') if c['not_before'] else '',
                'serial': c.get('serial', ''), 'subject': c['subject'],
            })
        logger.info('[certs] %s: %s valid IKE certificate(s)', label, n)
    rows.sort(key=lambda r: (r['days_left'], r['domain'].lower(), r['gateway'].lower()))
    return rows, checked, failed
