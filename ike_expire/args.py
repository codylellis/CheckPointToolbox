"""Command line for ike_expire."""
import argparse
from textwrap import dedent

from config import (alert_days, cwd, fout, logfile, mail_cc, mail_from, mail_server, mail_subject, mail_to,
                    page_url, upload_token, upload_url, warn_days)
from version import BUILD


def parse_args(argv=None):
    ap = argparse.ArgumentParser(
        prog='python3 ike_expire.py',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description='List the valid IKE (VPN) certificates of every Internal CA on this management\n'
                    'server and when they expire: one HTML page (+ CSV / PDF), mailed and uploaded\n'
                    'to nginx. Read-only: cpca_client lscert and mgmt_cli -r true show-domains.',
        epilog=dedent(f'''\
        [Scope]
        Check Point Software - MDS or SMS, run in expert on the management server.
        MDS: every Domain Management Server here whose CPCA is up (mdsstat), with
        mdsenv <cma>; cpca_client lscert -stat Valid -kind IKE. SMS: its own ICA.

        [Status]
        expired   past Not_After
        critical  expires within --warn days (default {warn_days})
        expiring  expires within --days days (default {alert_days})
        ok        later

        [Log]
        Nothing is printed: every message goes to {logfile}
        (started fresh each run). Follow a run with: tail -F {logfile}

        [Output]
        {fout}/ike_expire.html   every certificate, soonest expiry first, with a filter
        {fout}/ike_expire.csv    the same for Excel           (files in config.py)
        {fout}/ike_expire.pdf    the same, printable           (files in config.py)
        {fout}/summary.json      the run as JSON, for a web page or monitoring

        [Email]
        Every run mails the expired / expiring certificates and the full list,
        with the CSV / PDF attached (recipients and SMTP server in config.py or
        config_local.py). page_url: {page_url or '(empty: no link in the mail)'}

        [Upload]
        With upload_url set in config.py, every full run PUTs ike_expire.html,
        the CSV / PDF and summary.json to <upload_url><host name>/ (nginx
        WebDAV, bearer token upload_token) and deletes the files there that it
        did not write. -d runs are partial and never upload; -nu for none.
        upload_url: {upload_url or '(empty: no upload)'}

        [Cron]
        Gaia rewrites admin's crontab from its own database, so add the job with
        clish (add cron job) or to another user's crontab (crontab -u <user> -e).
        cron's PATH has no python3 / mgmt_cli: source CP.sh first.
        Every day at 06:00 (add -ne to upload without mailing):
        0 6 * * * . /etc/profile.d/CP.sh; {cwd}/ike_expire.py > {cwd}/run.out 2>&1

        [Examples]
        ./ike_expire.py                    every CA, mailed, uploaded
        ./ike_expire.py -ne                no mail (still uploaded)
        ./ike_expire.py -ne -nu            no mail, no upload
        ./ike_expire.py --days 120 --warn 45
        ./ike_expire.py -ne -d Branches    one domain's CA (never uploaded)

        [Exit code]
        0 every CA read (and mailed / uploaded), 2 a CA could not be read (CPCA
        down, cpca_client failed) or the mail / upload failed.
        '''))
    ap.add_argument('-d', '--domain', action='append', help='only the CA of this domain or CMA (repeatable)')
    ap.add_argument('--days', type=int, default=alert_days,
                    help=f'expiring: within this many days (default {alert_days})')
    ap.add_argument('--warn', type=int, default=warn_days,
                    help=f'critical: within this many days (default {warn_days})')
    ap.add_argument('-o', '--output', default=fout, help=f'output directory (default {fout})')
    ap.add_argument('-V', '--version', action='version', version=f'ike_expire build {BUILD}',
                    help='print the build ID (version.py) and exit')
    ap.add_argument('-debug', '--debug', action='store_true', help=f'also log every command in {logfile}')
    ###email###
    ap.add_argument('-ne', '--no-email', action='store_true',
                    help='Send no mail (the files are still written and uploaded)')
    ap.add_argument('-sub', '--subject', default=mail_subject,
                    help=f'Email subject line (default: "{mail_subject}")')
    ###upload###
    ap.add_argument('-nu', '--no-upload', action='store_true',
                    help='Upload nothing to nginx (upload_url in config.py)')
    args = ap.parse_args(argv)
    if args.warn > args.days:
        ap.error(f'--warn ({args.warn}) must not be more than --days ({args.days})')
    args.email = not args.no_email
    # a -d run is partial: uploading it would replace the server's full list
    args.partial = bool(args.domain)
    args.upload = bool(upload_url) and not args.no_upload and not args.partial
    if args.email and not (mail_to and mail_server and mail_from):
        ap.error('set mail_to, mail_from and mail_server in config.py '
                 '(or config_local.py); every run mails its report (-ne for none)')
    if args.email and not all(isinstance(m, list) for m in (mail_to, mail_cc)):
        ap.error('mail_to and mail_cc in config.py must be lists of addresses')
    if args.upload and not upload_token:
        ap.error('set upload_token in config.py (or config_local.py) for upload_url '
                 '(-nu for no upload)')
    return args
