"""Files in output/: summary.csv, changes.json, failures.json and the generated gateway scripts.

Every text goes through log.mask(), so no one-time password is ever written.
"""
import csv
import glob
import json
import os

from funcs import safe
from gateway import sic_script
from log import mask
from model import CLUSTER, WOULD, Row

SUMMARY_COLUMNS = ['ip', 'domain', 'object_type', 'old_hostname', 'new_hostname', 'old_object_name',
                   'new_object_name', 'old_sic_dn', 'new_sic_dn', 'sic_status', 'old_ike_dn', 'new_ike_dn', 'policy_package',
                   'policy_install', 'status', 'message', 'duration_s', 'warnings']
# only files this tool writes are removed (-o may point at a directory that holds other csv / json / sh files)
OWN_FILES = ('summary.csv', 'changes.json', 'failures.json', 'report.html', 'rename_*.zip', 'dbedit_*.txt',
             '[0-9]*.[0-9]*.[0-9]*.[0-9]*_*.sh')


def prepare(outdir):
    """Create the output directory and remove the last run's files."""
    os.makedirs(outdir, exist_ok=True)
    for pattern in OWN_FILES:
        for f in glob.glob(os.path.join(outdir, pattern)):
            os.remove(f)


def summary_row(r):
    return {'ip': r.ip, 'domain': r.domain, 'object_type': r.kind, 'old_hostname': r.old_hostname,
            'new_hostname': r.new_hostname, 'old_object_name': r.old_name or r.lookup_name, 'new_object_name': r.sic_name,
            'old_sic_dn': r.old_sic_dn, 'new_sic_dn': r.new_sic_dn, 'sic_status': r.sic_status,
            'old_ike_dn': r.old_ike_dn, 'new_ike_dn': r.new_ike_dn,
            'policy_package': r.policy_package, 'policy_install': r.policy_install, 'status': r.status,
            'message': mask(r.message), 'duration_s': f'{r.seconds:.0f}', 'warnings': mask(' | '.join(r.warnings))}


def write_summary(outdir, rows):
    path = os.path.join(outdir, 'summary.csv')
    with open(path, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=SUMMARY_COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow(summary_row(r))
    return path


def clean(value):
    """A row as plain JSON, passwords masked."""
    return json.loads(mask(json.dumps(value)))


def write_changes(outdir, rows, apply):
    """changes.json: every row that has (or had) something to change, with the steps taken / planned."""
    out = []
    for r in rows:
        if not r.changes and not r.steps:
            continue
        out.append(clean({'mode': 'applied' if apply else 'planned', 'ip': r.ip, 'domain': r.domain,
                          'kind': r.kind, 'status': r.status,
                          'hostname': [r.old_hostname, r.new_hostname],
                          'object_name': [r.old_name, r.sic_name],
                          'sic_dn': [r.old_sic_dn, r.new_sic_dn],
                          'ike_dn': [r.old_ike_dn, r.new_ike_dn],
                          'policy_package': r.policy_package, 'policy_install': r.policy_install,
                          'plan': r.changes, 'steps': r.steps}))
    path = os.path.join(outdir, 'changes.json')
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(out, f, indent=2)
    return path


def write_failures(outdir, rows):
    out = [clean({'ip': r.ip, 'line': r.line, 'domain': r.domain, 'object': r.old_name or r.lookup_name, 'status': r.status,
                  'message': r.message, 'steps_done': [s['what'] for s in r.steps]}) for r in rows if r.problem]
    path = os.path.join(outdir, 'failures.json')
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(out, f, indent=2)
    return path


def gateway_script(r):
    """The commands run on this gateway, as a script to read (the one-time password is redacted)."""
    lines = [f'# rename: {r.ip} {r.old_name} -> {r.sic_name} (domain {r.domain or "(server)"})',
             '# run through cprid_util from the management server, never typed on the gateway', '']
    if r.needs_hostname:
        lines += ['# 1. hostname (cprid_util rexec, SIC still works)',
                  f'clish -sc "set hostname {r.gaia_name}"', '']
    if r.needs_sic:
        lines += ['# 2. SIC reset (copied to a private 0700 directory, started detached with setsid nohup)',
                  sic_script('<private dir>/status', None)]
    return '\n'.join(lines) + '\n'


def write_scripts(outdir, rows):
    """output/<ip>_<name>.sh for every gateway / member that has something to do on the gateway."""
    paths = []
    for r in rows:
        if r.kind == CLUSTER or not (r.needs_hostname or r.needs_sic) or r.status not in (WOULD, 'renamed', 'partial', 'failed'):
            continue
        path = os.path.join(outdir, f'{safe(r.ip)}_{safe(r.old_name)}.sh')
        with open(path, 'w', newline='\n') as f:
            f.write(mask(gateway_script(r)))
        paths.append(path)
    return paths
