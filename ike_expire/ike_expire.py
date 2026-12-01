#!/usr/bin/env python3
"""
ike_expire.py - the valid IKE (VPN) certificates of every Internal CA on this
management server and when they expire.

Run in expert on the management server (Multi-Domain or single): reads every
Domain Management Server's ICA here with cpca_client (read-only), writes
output/ike_expire.html (every certificate, soonest expiry first, with a
filter) plus ike_expire.csv / .pdf for download, mails the expired / expiring
ones with the full list (-ne for no mail) and uploads the files plus
output/summary.json to nginx (upload_url in config.py; -nu for none).

Modules:
  args.py       command line
  config.py     thresholds, mail, upload
  certs.py      mdsstat / cpca_client / show-domains -> certificate rows
  report.py     ike_expire.html, ike_expire.csv, ike_expire.pdf
  pdf.py        a small PDF writer (standard library only)
  mail.py       the run's mail; -ne for none
  upload.py     summary.json and the PUT of every file to nginx (WebDAV); -nu for none
  version.py    BUILD: the build ID in the log, the HTML / PDF, the mail and summary.json; -V prints it

Nothing is written to stdout: everything goes to log.log in the project
directory (tail -F log.log to follow a run).
"""
import datetime
import os
import socket
import sys
import time

from args import parse_args
from certs import collect, counts
from config import files as want_files
from config import upload_url
from log import logger, setup_logger
from mail import Mail
from report import CSV, HTML, PDF, write_csv, write_html, write_pdf
from upload import SUMMARY, Uploader, UploadError, size_text, write_summary
from version import BUILD


def prepare(outdir):
    """Create the output directory and remove the last run's files (only the ones this tool
    writes, so -o can point at a folder that holds other files)."""
    os.makedirs(outdir, exist_ok=True)
    for name in (CSV, HTML, PDF, SUMMARY):
        path = os.path.join(outdir, name)
        if os.path.isfile(path):
            os.remove(path)


def write_files(args, rows, checked, failed, server):
    """ike_expire.csv / .pdf (config files) and ike_expire.html; [paths], downloads first."""
    stamp = datetime.datetime.now().strftime('%Y-%m-%d %H:%M')
    downloads = []
    if 'csv' in want_files:
        write_csv(os.path.join(args.output, CSV), rows)
        downloads.append(CSV)
    if 'pdf' in want_files:
        write_pdf(os.path.join(args.output, PDF), rows, checked, failed, server, stamp, args.warn, args.days)
        downloads.append(PDF)
    write_html(os.path.join(args.output, HTML), rows, checked, failed, server, stamp, downloads,
               args.warn, args.days)
    out = [os.path.join(args.output, f) for f in downloads + [HTML]]
    for f in out:
        logger.info('[run] wrote %s (%s)', f, size_text(os.path.getsize(f)))
    return out


def upload(args, folder, files, summary):
    """files and summary.json to <upload_url><folder>/; (False if it failed, note for the log)."""
    if not args.upload:
        return True, ('off (-nu)' if args.no_upload else 'off (upload_url is empty)' if not upload_url
                      else 'off (-d run)')
    try:
        up = Uploader()
        logger.info('[upload] %s file(s) to %s', len(files) + 1, up.where(folder))
        start = time.time()
        sent, gone = up.publish(folder, files, summary)
    except UploadError as e:
        logger.error('[upload] NOT done: %s', e)
        return False, 'NOT done'
    except Exception as e:
        logger.error('[upload] NOT done: %s: %s', type(e).__name__, e)
        return False, 'NOT done'
    msg = f'done: {len(files) + 1} file(s), {size_text(sent)} to {up.where(folder)} in {time.time() - start:.1f}s'
    if gone:
        msg += f', deleted {len(gone)} old: {" ".join(gone)}'
    logger.info('[upload] %s', msg)
    return True, msg


def run(args):
    started = time.time()
    server = socket.gethostname()
    prepare(args.output)
    logger.info('[run] %s, output %s, critical <= %s d, expiring <= %s d', server, args.output, args.warn,
                args.days)
    rows, checked, failed = collect(args.domain, args.warn, args.days)
    files = write_files(args, rows, checked, failed, server)
    summary = write_summary(os.path.join(args.output, SUMMARY), server, started, rows, checked, failed,
                            files, args.warn, args.days)
    uploaded, upload_note = upload(args, server, files, summary)
    mailed = True
    if args.email:
        try:
            Mail(args.subject, server, args.warn, args.days).send(
                rows, checked, failed, [f for f in files if not f.endswith('.html')])
        except Exception as e:
            logger.error('[mail] NOT sent: %s: %s', type(e).__name__, e)
            mailed = False
    c = counts(rows)
    logger.info('[summary] %s certificate(s) from %s CA(s): %s expired, %s critical (<= %s d), '
                '%s expiring (<= %s d), %s ok', len(rows), len(checked), c['expired'], c['critical'],
                args.warn, c['expiring'], args.days, c['ok'])
    for r in rows:
        if r['status'] != 'ok':
            logger.warning('[summary] %s: %s / %s expires %s (%s d)', r['status'], r['domain'] or r['cma'],
                           r['gateway'], r['not_after'], r['days_left'])
    (logger.error if failed else logger.info)('[summary] not checked %s %s', len(failed), ' | '.join(failed))
    logger.info('[summary] mail %s', 'sent' if args.email and mailed else 'NOT sent' if args.email else 'off (-ne)')
    logger.info('[summary] upload %s', upload_note)
    logger.info('[summary] run time %.0fs', time.time() - started)
    return 2 if failed or not mailed or not uploaded else 0


def main():
    args = parse_args()
    setup_logger(args.debug)
    logger.info('[run] ike_expire build %s: %s', BUILD, ' '.join(sys.argv))
    try:
        return run(args)
    except Exception:
        logger.exception('[run] failed')
        return 2


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        logger.warning('[run] interrupted')
        sys.exit(130)
