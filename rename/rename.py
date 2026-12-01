#!/usr/bin/env python3
"""
rename.py - rename gateways / cluster members from a local CSV: Gaia hostname, SmartConsole object name,
SIC name and IKE certificate, without restarting firewall services or interrupting traffic (sk86521), then
verify SIC, install policy, write a report and mail it.

Run in expert on the management server (SMS or Multi-Domain Server, R81.20+) as admin. Driven by a local CSV
(default: renames.csv in this directory, or -f <path>): supports "IP Address,Gaia Name,SIC Name",
"IP Address,New Name", or "Current Name,New Name". PREVIEW by default (resolves every row, runs the
read-only checks, changes nothing); -x/--apply makes the changes.

Modules:
  args.py       command line
  config.py     timeouts, SIC / install waits, rename methods, default CSV, mail
  inputs.py     the CSV and the checks that need nothing else
  resolve.py    which object owns each IP or Current Name (step 0)
  steps.py      the procedure, one function per step (preflight ... install policy)
  gateway.py    cprid_util on the gateway: combined snapshot, hostname, detached SIC reset script
  api.py        mgmt_cli: cached read-only sessions, read-write sessions, publish / discard, tasks
  shell.py      the one place a shell is started
  model.py      Row: one CSV row and what is learned about it
  output.py     summary.csv, changes.json, failures.json, gateway scripts (one-time password redacted)
  report.py     report.html
  mail.py       the run's mail (summary, zip of output/ attached); -ne for none
  log.py        log.log, structured and readable, one-time passwords masked

Nothing is written to stdout but a one-line hint and the final summary line: everything goes to log.log
(tail -F log.log). One run at a time: a flock on lockfile (config.py) is taken first of all.
Rows are processed one after the other: a risky change, clarity over speed. One failure never stops the
run: it is recorded, the rest goes on and the mail goes out.

Exit code: 0 clean, 1 crash / unusable CSV, 2 finished with failures or the mail was not sent,
3 another run holds the lock, 130 Ctrl-C.
"""
import os
import signal
import socket
import sys
import time

try:
    import fcntl
except ImportError:          # Windows (the unit tests): no locking
    fcntl = None

from api import Api
from args import parse_args
from config import lockfile
from funcs import duration
from inputs import InputError, check_csv, check_gaia_names, read_rows
from log import log_table, logger, run_id, section, setup_logger, sub_section
from mail import Mail, make_archive
from model import PROBLEMS, WOULD
from output import prepare, write_changes, write_failures, write_scripts, write_summary
from report import write_html
from resolve import resolve
from steps import Ctx, StepError, apply_limit, build_units, fail_row, guard, preflight, process_unit


class LockBusy(Exception):
    """Another run holds the lock."""


def take_lock(path):
    """Exclusive non-blocking flock on path, held while the returned file object stays open. None where
    fcntl is missing (Windows); LockBusy when taken."""
    if fcntl is None:
        return None
    f = open(path, 'a')
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (IOError, OSError):
        f.close()
        raise LockBusy(path)
    return f


def _terminate(signum, frame):
    """SIGTERM -> SystemExit, so the finally clauses (API logout) run."""
    raise SystemExit(128 + signum)


def preflight_rows(ctx, rows):
    """Step 1 for every row that resolved: read-only, a failure is recorded on the row."""
    t0 = time.time()
    for r in rows:
        if r.status:
            continue
        sub_section(f'Preflight: {r.ip} ({r.kind} "{r.obj_name}" -> "{r.sic_name}")')
        try:
            preflight(ctx, r)
        except StepError as e:
            fail_row(r, str(e))
        except Exception as e:
            logger.exception('[preflight] %s', r.ip)
            fail_row(r, f'preflight: unexpected {type(e).__name__}: {e}')
        for w in r.warnings:
            logger.warning('[preflight]   WARNING      : %s', w)
        logger.info('[preflight]   verdict      : [%s] %s', r.status.upper(), r.message)
    logger.info('[preflight] Completed in %.2fs', time.time() - t0)


def _log_plan(units):
    """Log the sequential apply execution plan before any gateway or management object is modified."""
    active_units = [u for u in units if any(r.status == WOULD for r in u)]
    if not active_units:
        logger.info('[plan] Nothing to change: 0 unit(s) scheduled')
        return active_units
    logger.info('[plan] %d unit(s) scheduled (sequential, cluster members STANDBY -> ACTIVE -> cluster):',
                len(active_units))
    for i, u in enumerate(active_units, 1):
        name = u[0].cluster or u[0].obj_name
        kind = 'cluster' if u[0].cluster else 'gateway'
        items = ', '.join(
            f'{r.obj_name}->{r.sic_name}' + (f'({r.ha_state})' if r.ha_state else '')
            for r in u if r.status == WOULD
        )
        logger.info('[plan]   %d. %-7s %-18s : %s', i, kind, name, items)
    return active_units


def run(args):
    started = time.time()
    mode = 'apply' if args.apply else 'preview'
    section(f'RENAME RUN STARTED ({mode.upper()})  |  run_id={run_id}')
    logger.info('[run] Command : %s', ' '.join(sys.argv))
    logger.info('[run] Mode    : %s | CSV: %s | Output: %s', mode.upper(), args.file, args.output)
    logger.info('[run] Options : install=%s | email=%s | limit=%s | domain=%s | debug=%s',
                'off (--no-install)' if args.no_install else 'on',
                'on' if args.email else 'off (-ne)',
                args.limit or 'all',
                ', '.join(args.domain) if args.domain else 'all',
                'on' if args.debug else 'off')

    rows = read_rows(args.file)
    check_csv(rows)
    prepare(args.output)
    api = Api()
    try:
        section('PHASE 0: RESOLVE')
        found = resolve(api, rows, args.domain)
        check_gaia_names(rows)

        section('PHASE 1: PREFLIGHT (READ-ONLY CHECKS)')
        ctx = Ctx(api, apply=args.apply, install=not args.no_install, outdir=args.output, is_mds=found.is_mds)
        preflight_rows(ctx, rows)
        apply_limit(rows, args.limit)

        if args.apply:
            section('PHASE 2: APPLY CHANGES')
            units = _log_plan(build_units(rows))
            for idx, unit in enumerate(units, 1):
                process_unit(ctx, unit, unit_index=idx, unit_total=len(units))
    finally:
        api.close()

    section('PHASE 3: OUTPUT & SUMMARY')
    notes = [f'domain active on the other MDS, not checked: {e} (run rename.py there too)' for e in found.elsewhere]
    notes += [f'domain could not be read: {e}' for e in found.errors]

    files = [write_summary(args.output, rows), write_changes(args.output, rows, args.apply),
             write_failures(args.output, rows)] + write_scripts(args.output, rows)
    server = found.here or socket.gethostname()
    report = os.path.join(args.output, 'report.html')
    write_html(report, rows, mode, server, started, notes)
    files.append(report)
    logger.info('[output] Wrote %d file(s) to %s: %s',
                len(files), args.output, ', '.join(os.path.basename(f) for f in files))

    problems = [r for r in rows if r.status in PROBLEMS]
    mailed = True
    if args.email:
        try:
            archive = make_archive(args.output, files)
            suffix = ' | preview' if not args.apply else (
                ' | changes made' if any(r.steps for r in rows) else ' | no changes made')
            Mail(f'{args.subject}{suffix}', server, args.output, started, mode).send(rows, archive)
        except Exception as e:
            logger.error('[mail] NOT sent: %s: %s', type(e).__name__, e)
            mailed = False

    def _arrow(a, b):
        return a if a == b or not b else f'{a} -> {b}'

    summary_rows = [
        (r.ip or r.lookup_name, r.kind or '-', _arrow(r.old_name or r.lookup_name, r.sic_name),
         r.sic_status or '-', r.policy_install or '-', r.status,
         duration(r.seconds) if r.seconds else '-', r.message)
        for r in rows
    ]
    log_table(('IP / Key', 'Type', 'Name', 'SIC', 'Policy Install', 'Status', 'Time', 'Message'), summary_rows)

    counts = {}
    for r in rows:
        counts[r.status] = counts.get(r.status, 0) + 1
    line = (f'{mode}: {len(rows)} row(s): ' + ', '.join(f'{n} {s}' for s, n in sorted(counts.items()))
            + f'; mail {"sent" if args.email and mailed else "NOT sent" if args.email else "off (-ne)"}')
    rc = 2 if problems or found.elsewhere or found.errors or not mailed else 0
    logger.info('[summary] %s', line)
    for r in problems:
        logger.error('[summary] PROBLEM: %s %s [%s]: %s', r.target_label, r.old_name or r.lookup_name, r.status, r.message)
    logger.info('[summary] Total time: %s | Exit code: %d | Output: %s',
                duration(time.time() - started), rc, args.output)
    print(f'rename: {line}; output {args.output}')
    return rc


def main():
    args = parse_args()
    try:
        lock = take_lock(lockfile)
    except LockBusy:
        sys.stderr.write(f'rename: another run holds {lockfile}, exiting without doing anything\n')
        return 3
    except OSError as e:
        sys.stderr.write(f'rename: cannot open the lock file {lockfile}: {e}\n')
        return 1
    signal.signal(signal.SIGTERM, _terminate)
    from config import logfile
    setup_logger(args.debug)
    print(f'rename: follow the run with: tail -F {logfile}')
    try:
        return run(args)
    except InputError as e:
        logger.error('[run] %s', e)
        sys.stderr.write(f'rename: {e}\n')
        return 1
    except Exception:
        logger.exception('[run] failed')
        sys.stderr.write(f'rename: crashed, see {logfile}\n')
        return 1
    finally:
        if lock:
            lock.close()


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        logger.warning('[run] interrupted')
        sys.exit(130)
