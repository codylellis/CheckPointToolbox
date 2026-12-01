"""Command line for rename."""
import argparse
import os
from textwrap import dedent

from config import csv_file, cwd, fout, logfile, mail_cc, mail_from, mail_server, mail_subject, mail_to


def parse_args(argv=None):
    ap = argparse.ArgumentParser(
        prog='./rename.py',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description='Rename Check Point gateways and cluster members from a CSV: the Gaia hostname, the\n'
                    'SmartConsole object name, the SIC name and the IKE certificate, without restarting\n'
                    'firewall services (sk86521: only CPD is restarted). PREVIEW by default; -x/--apply\n'
                    'changes things.',
        epilog=dedent(f'''\
        [Scope]
        Check Point R81.20+, run in expert as admin on the SMS or the Multi-Domain Server. Gateways are
        reached with cprid_util (no SSH). Gaia gateways and clusters only: VSX and Scalable Platform are skipped.

        [CSV]
        Defaults to the local CSV file {csv_file} when -f is omitted.
        Header row required (case-insensitive); whitespace ignored; blank and '#' lines skipped.
        Supported formats:
          IP Address,Gaia Name,SIC Name     (explicit Gaia hostname + object/SIC name)
          IP Address,New Name               (sets both Gaia hostname and object/SIC name)
          Current Name,New Name             (looks up by current object name instead of IP)
        Example:
          Current Name,New Name
          GW-1,GW-1-complete
          CXL-1,CXL-1-complete
        IP Address / Current Name  identifies the gateway, cluster member or cluster object (VIP).
                                   A cluster row renames only the cluster object + IKE cert and installs policy.
        Gaia Name                  the new Gaia hostname (ignored for a cluster row).
        SIC Name                   the new object name; the SIC DN CN must end up equal to it.

        [Preview and apply]
        Without -x nothing is changed: every row is resolved and checked (names, SIC healthy, cprid
        reaches the gateway, current hostname / policy / cluster state) and the report says what -x would do.
        With -x each gateway is done in turn: hostname, object name, SIC reset, verification, policy install.
        A cluster's members go one at a time, STANDBY first, each verified before the next; policy is
        installed once per cluster. Any failure stops that gateway / cluster, never the whole run.

        [Log]
        Nothing is printed but a hint and the last line: every message goes to {logfile}
        (started fresh each run). Follow a run with: tail -F {logfile}

        [Output]
        {fout}/report.html       the run in one page
        {fout}/summary.csv       one line per CSV row
        {fout}/changes.json      what was (or would be) changed
        {fout}/failures.json     rows with a problem
        {fout}/<ip>_<name>.sh    the gateway commands, one-time password redacted
        {fout}/rename_<time>.zip  what the mail attaches

        [Email]
        Every run mails the summary with the zip attached (recipients and SMTP server are set in
        config.py or config_local.py). The subject gets " | preview" or " | changes made" added.

        [Examples]
        ./rename.py                               preview local {os.path.basename(csv_file)}, mailed
        ./rename.py -ne                           preview local {os.path.basename(csv_file)}, no mail
        ./rename.py -f renames.csv -x             apply changes from a specific CSV
        ./rename.py -f renames.csv -x -l 1        change the first row that needs a change
        ./rename.py -f renames.csv -x --no-install   no policy install

        [Exit code]
        0 clean, 1 crash (or an unusable CSV), 2 finished with failures or the mail was not sent,
        3 another run holds the lock, 130 Ctrl-C.
        '''))
    ap.add_argument('-f', '--file', default=csv_file,
                    help=f'CSV file (default: {csv_file}; supports IP Address,Gaia Name,SIC Name | '
                         f'IP Address,New Name | Current Name,New Name)')
    ap.add_argument('-x', '--apply', action='store_true', help='make the changes (default: preview only)')
    ap.add_argument('-l', '--limit', type=int, default=0, metavar='N',
                    help='change at most N rows (the first that need a change); default all')
    ap.add_argument('--no-install', action='store_true', help="don't install policy afterwards")
    ap.add_argument('--domain', action='append', help='only look for the addresses in this domain (repeatable)')
    ap.add_argument('-o', '--output', default=fout, help=f'output directory (default {fout})')
    ap.add_argument('-d', '--debug', action='store_true', help=f'also log every API call in {logfile}')
    ###email###
    ap.add_argument('-ne', '--no-email', action='store_true', help='Send no mail (the files are still written)')
    ap.add_argument('-sub', '--subject', default=mail_subject,
                    help=f'Email subject base (default: "{mail_subject}"); " | preview" / " | changes made" is added')
    args = ap.parse_args(argv)
    args.email = not args.no_email
    if args.limit < 0:
        ap.error('-l must be 0 (all) or more')
    if not os.path.isfile(args.file):
        ap.error(f'no such file: {args.file} (create {csv_file} or pass -f <path>)')
    if args.email and not (mail_to and mail_server and mail_from):
        ap.error('set mail_to, mail_from and mail_server in config.py '
                 '(or config_local.py); every run mails its report (-ne for none)')
    if args.email and not all(isinstance(m, list) for m in (mail_to, mail_cc)):
        ap.error('mail_to and mail_cc in config.py must be lists of addresses')
    return args
