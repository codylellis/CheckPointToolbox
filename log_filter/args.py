import argparse
import os
import re
import sys
from argparse import RawTextHelpFormatter
from datetime import datetime, timedelta
from glob import glob
from ipaddress import ip_address
from pathlib import Path
from textwrap import dedent

import config
from config import (fout, input_patterns, logfile, mail_cc, mail_server, mail_subject,
                    mail_to, pdf_title, show_patterns, show_windows)
from funcs import CommandError, State, logger, runcmd, setup_logger
from install import install, install_dir
from version import BUILD


def expand(items, patterns):
    """Files for a list of paths, directories and globs, in order, no repeats.
    Raises FileNotFoundError naming the first item that matched nothing."""
    files = []
    for item in items:
        p = Path(item)
        if p.is_dir():
            found = sorted({f for pat in patterns for f in glob(str(p / pat))})
        elif p.is_file():
            found = [str(p)]
        else:
            found = sorted(glob(item, recursive=True))
        found = [f for f in found if Path(f).is_file()]
        if not found:
            raise FileNotFoundError(item)
        files.extend(found)
    return list(dict.fromkeys(files))


def log_groups(files):
    """{domain: [log file]} for the output of -s. MDS logs are grouped by the
    domain (customers/<name>/); anything else by its directory."""
    groups = {}
    for f in files:
        parts = Path(f).parts
        if 'customers' in parts[:-1]:
            name = parts[parts.index('customers') + 1]
        else:
            name = str(Path(f).parent)
        groups.setdefault(name, []).append(f)
    return dict(sorted(groups.items()))


# 2026-09-24_000000.log: the time the log was switched (closed)
LOG_NAME_TIME = re.compile(r'(\d{4}-\d{2}-\d{2}_\d{6})')


def log_time(path, now=None):
    """The newest entry a log can hold: the switch time in its name, or for
    the active fw.log (and any other name) its modification time."""
    m = LOG_NAME_TIME.match(Path(path).name)
    if m:
        try:
            return datetime.strptime(m.group(1), '%Y-%m-%d_%H%M%S')
        except ValueError:
            pass
    try:
        return datetime.fromtimestamp(os.path.getmtime(path))
    except OSError:
        return now or datetime.now()


def in_window(files, hours, now=None):
    """The logs still being written in the last `hours` (None = all), oldest first."""
    now = now or datetime.now()
    timed = sorted((log_time(f, now), f) for f in files)
    return [f for t, f in timed if hours is None or t >= now - timedelta(hours=hours)]


def time_sections(files, windows=show_windows, now=None):
    """[(label, files)] for each (label, hours) window plus 'All Time'.

    A log belongs to a window when it was still being written inside it, so
    the lists are cumulative and each one is complete for its window. Files
    are oldest first.
    """
    files = list(files)
    sections = [(label, in_window(files, hours, now)) for label, hours in windows]
    sections.append(('All Time', in_window(files, None, now)))
    return sections


def window_name(label):
    """'last 30 days' -> 'last-30-days', the -t spelling of a time window."""
    return re.sub(r'\s+', '-', label.strip().lower())


WINDOW_UNITS = {'hour': 1, 'day': 24, 'week': 7 * 24, 'month': 30 * 24}  # month = 30 days


def window_hours(text):
    """-t value -> hours back; None for 'all' / 'all-time'. Raises ValueError.
    'last-30-days', 'last 30 days', 'last_12_hours', 'last-2-weeks' and
    'last-6-months' (30 days each) all work."""
    name = re.sub(r'[\s_]+', '-', text.strip().lower())
    if name in ('all', 'all-time'):
        return None
    m = re.fullmatch(r'last-(\d+)-(hour|day|week|month)s?', name)
    if not m or int(m.group(1)) == 0:
        raise ValueError(text)
    return int(m.group(1)) * WINDOW_UNITS[m.group(2)]


def find_logs():
    """Every log under show_patterns (MDS domains, SMS and log servers)."""
    return sorted({f for pat in show_patterns for f in glob(pat, recursive=True)})


def domain_logs(target):
    """(files, problem) for -s <domains> -t: every log of the domains named
    ('all' = every domain), before the time window is applied."""
    files = find_logs()
    if not files:
        return [], f'no log files found in {show_patterns}'
    wanted = [t.strip() for t in target.split(',') if t.strip()]
    if not wanted:
        return [], '-t needs domains: -s <name|IP|all> -t <window> (run -s to list the domains)'
    if [w.lower() for w in wanted] == ['all']:
        return files, None
    groups = log_groups(files)
    on_mds = any('customers' in Path(f).parts[:-1] for f in files)
    ip_names = mds_domains() if on_mds and any(is_ip(w) for w in wanted) else {}
    selected, problems = select_groups(groups, wanted, ip_names)
    if problems:
        return [], '; '.join(problems) + ' (run ./log_filter.py -s to list the domains)'
    return [f for logs in selected.values() for f in logs], None


def is_ip(value):
    try:
        ip_address(value)
        return True
    except ValueError:
        return False


def parse_mdsstat(lines):
    """{domain server IP: name} from mdsstat output. Rows look like
    '| CMA |HQ_Server       | 10.1.1.21       | up 5043  | ...'."""
    domains = {}
    for line in lines:
        cells = [c.strip() for c in line.split('|')]
        if len(cells) > 3 and cells[1].upper() == 'CMA' and is_ip(cells[3]):
            domains[cells[3]] = cells[2]
    return domains


def mds_domains():
    """{domain server IP: name} on this MDS; {} anywhere mdsstat does not run."""
    try:
        return parse_mdsstat(line.decode('utf-8', 'replace') for line in runcmd('mdsstat'))
    except (CommandError, OSError) as exc:
        logger.warning('[show] mdsstat failed: %s', exc)
        return {}


def match_groups(groups, name):
    """The log groups a domain name picks. Case-insensitive, and a name also
    matches without its '_Server' suffix, so 'HQ' finds an HQ_Server directory
    and the reverse. mdsstat cuts long names short ('VPN-EU1_LogServ...');
    those match as a prefix."""
    def bare(n):
        n = n.lower()
        return n[:-len('_server')] if n.endswith('_server') else n

    if name.endswith('...'):
        prefix = name[:-3].lower()
        return [g for g in groups if g.lower().startswith(prefix)]
    return [g for g in groups if bare(g) == bare(name)]


def select_groups(groups, wanted, ip_names):
    """Pick log groups by domain name or domain server IP.

    ip_names maps IP -> domain server name as mdsstat prints it.
    Returns (selected groups, a line for each item that did not resolve to
    exactly the domains it names).
    """
    selected, problems = {}, []
    for item in wanted:
        name = ip_names.get(item, item)
        hits = match_groups(groups, name)
        if is_ip(item) and item not in ip_names:
            problems.append(f'{item}: not a domain server IP in mdsstat')
        elif not hits:
            problems.append(f'{item}: no logs found'
                            + (f' (mdsstat name {name!r})' if name != item else ''))
        elif len(hits) > 1 and name.endswith('...'):
            problems.append(f'{item}: mdsstat name {name!r} matches {", ".join(hits)}; '
                            'use the full domain name')
        else:
            for g in hits:
                selected[g] = groups[g]
    return selected, problems


def group_ips(groups, ip_names):
    """{log group: domain server IP} for the groups mdsstat names exactly one of."""
    ips = {}
    for ip, name in ip_names.items():
        hits = match_groups(groups, name)
        if len(hits) == 1:
            ips[hits[0]] = ip
    return ips


def window_label(window):
    """-t value as words for the email subject: 'last-7-days' -> 'Last 7 days'."""
    words = re.sub(r'[\s_-]+', ' ', (window or '').strip()).lower()
    return words[:1].upper() + words[1:]


def subject_line(base, title, window):
    """'<base> | <-T text> | <-t window>', leaving out the parts not given."""
    parts = [base, (title or '').strip(), window_label(window)]
    return ' | '.join(p for p in parts if p)


def report_title(extra):
    """config.pdf_title, with the -T text appended when given."""
    extra = (extra or '').strip()
    return f'{pdf_title} - {extra}' if extra else pdf_title


def sort_fields(text):
    """-o / config.sort_by as a list; 'count' is an alias of 'logs'."""
    names = [s.strip() for s in text.split(',')] if isinstance(text, str) else list(text)
    return ['logs' if n.lower() in ('logs', 'count') else n for n in names if n]


def field_list(text):
    """-r value -> field names; 'none' = no required fields."""
    if text.strip().lower() == 'none':
        return []
    return [f.strip() for f in text.split(',') if f.strip()]


def field_patterns(items):
    """-m / -x values -> {field: [patterns]}, the shape of config.match.
    Each item is 'FIELD=PATTERN[,PATTERN...]'; a field given twice adds its
    patterns. A lone 'none' gives {} (no filter). Raises ValueError naming
    the item that is not FIELD=PATTERN."""
    if [i.strip().lower() for i in items] == ['none']:
        return {}
    out = {}
    for item in items:
        name, sep, text = item.partition('=')
        patterns = [p.strip() for p in text.split(',') if p.strip()]
        if not sep or not name.strip() or not patterns:
            raise ValueError(item)
        out.setdefault(name.strip(), []).extend(patterns)
    return out


def check_fields(fields, group_by, require, match, exclude, sort_by=()):
    """Return a problem with the field settings, or None."""
    if not fields or not all(isinstance(f, str) and f for f in fields):
        return 'fields must be a non-empty list of field names'
    if len(set(fields)) != len(fields):
        return 'fields contains a name twice'
    if group_by is not None and group_by not in fields:
        return f'group_by {group_by!r} must be one of fields {fields}'
    for name in sort_by:
        if name != 'logs' and name not in fields:
            return f'sort field {name!r} must be "logs" or one of fields {fields}'
    if not all(isinstance(f, str) and f for f in require):
        return 'require must be a list of field names'
    for name, value in (('match', match), ('exclude', exclude)):
        if not isinstance(value, dict):
            return f'{name} must be a dict of field -> list of patterns'
    return None


def remote_args(a):
    """The flags a -d job repeats on each log server: -F -r -m -x -g -o and -D."""
    extra = []
    for flag, value in (('-F', a.fields), ('-r', a.require), ('-g', a.group_by), ('-o', a.sort)):
        if value is not None:
            extra += [flag, value]
    for flag, values in (('-m', a.match), ('-x', a.exclude)):
        for v in values or []:
            extra += [flag, v]
    if a.debug:
        extra.append('-D')
    return extra


class Arguments(State):

    def args(self):
        parser = argparse.ArgumentParser(add_help=False,
            formatter_class=RawTextHelpFormatter,
            prog='python3 log_filter.py',
            description='Summarise Check Point logs by the fields set in config.py',
            epilog=dedent(f'''\
            [Scope]
            Check Point Management / Log Server (MDS, SMS, dedicated log server)

            [Input]
            Binary logs (*.log, *.adtlog) are streamed through CPLogFilePrint.
            Anything else is read as text already exported by CPLogFilePrint.
            A directory means every {', '.join(input_patterns)} file in it.

            [Fields]
            Set in config.py (-F -r -m -x -g -o override them for one run): fields={config.fields} group_by={config.group_by!r}
            sort_by={config.sort_by} require={config.require} match={config.match} exclude={config.exclude}

            [Paths]
            Log: {logfile}
            Output: {fout}
              records.csv     - one row per distinct field combination, with a count
              groups.csv      - only when grouping (-g); one row per group_by value,
                                other fields collected
              report.json     - totals, files, failures and records or groups; input for ./pdf.py
              log_filter.pdf  - report (the only file uploaded; -d: everything here is)
              log_filter_<time>.zip - the .csv / .json files, attached to the mail (-e)
              -d runs also: commands.sh (the jobs, to run again by hand) and per log
              server <DOMAIN>_<server>.pdf / .records.csv / .groups.csv / .report.json / .log

            [Upload]
            With upload_url set in config.py, every run PUTs the finished pdf (nothing
            else) to <upload_url><host name>/log_filter_<YYYYmmdd-HHMMSS>[_<-sub> <-T>].pdf
            (nginx WebDAV, bearer token upload_token; upload_mirrors get the same), then
            deletes the files there older than upload_keep_days ({getattr(config, 'upload_keep_days', 7)}).
            Older files in other servers' folders go too. -nu for none. Each request is logged.
            upload_url: {getattr(config, 'upload_url', '') or '(empty: no upload)'}

            [Domains (-d)]
            Run on the Multi-Domain Server: -d <domains> -t <window> reads each domain's
            internal gateway / cluster log settings (send-logs-to-server; externally
            managed and interoperable devices are left out) and picks, per domain,
            the fewest log servers that hold every gateway's logs once (a gateway that
            logs to two servers is read on one only; MLM log servers first, the work
            spread over the MLMs). When a domain needs a second log server (some gateways
            log only there), that server is read with -O for those gateways alone, so no
            gateway's logs are counted twice.
            Each picked server runs ./log_filter.py -s <log server>
            -t <window> -nu (plus -F -r -m -x -g -o as given) over CPRID, one job per
            server at a time, after this copy is installed there (as --install). A log
            server on this MDS runs in {getattr(config, 'mds_job_dir', '') or config.cwd + '/mds_job'}.
            The results come back to output/ (one pdf per log server) and are added up
            into one report and pdf. The jobs are listed in log.log and output/commands.sh.
            Nothing is mailed without -e; the upload sends every file in output/, in one folder.

            [Install]
            Run on the Multi-Domain Server with the working copy: --install copies every
            *.py here (code, config.py, config_local.py; not the tests) to each
            Multi-Domain Log Server over CPRID (cprid_util putfile + rexec, no SSH) into
            {install_dir()}, then checks python3 can load it and the md5 sums
            match. The target's log.log and output/ are left alone. Logged to log.log.

            [Examples]

            Whole domains over their log servers (MLMs), from the MDS
            ./log_filter.py -d HQ,Branches -t last-6-months
            ./log_filter.py -d all -t last-30-days -T 'All domains' -e

            Install / update this copy on every Multi-Domain Log Server, or on some
            ./log_filter.py --install
            ./log_filter.py --install MLM1,10.1.1.12

            Show log files on this server
            ./log_filter.py -s                      # domains with logs, and their IPs
            ./log_filter.py -s all                  # every log, one -l list per domain
            ./log_filter.py -s Branches_Server      # one domain's logs by time window
            ./log_filter.py -s 10.1.1.21,HQ_Server  # by domain server IP or name

            A domain's logs for a time window (no -l needed)
            ./log_filter.py -s management_server -t last-30-days    # an SMS
            ./log_filter.py -s 10.1.1.21,HQ_Server -t last-7-days -e
            ./log_filter.py -s all -t last-24-hours

            Binary logs
            ./log_filter.py -l $FWDIR/log/2026-09-23_000000.log,$FWDIR/log/2026-09-24_000000.log

            Every exported file in a directory, report title, email
            ./log_filter.py -l /var/tmp/CPLogFilePrint/ -T 'Branches 7-30 to 8-12' -e

            Nothing uploaded to nginx
            ./log_filter.py -s Branches_Server -t last-7-days -nu

            Group by a field (one row per dst, with its services and users collected)
            ./log_filter.py -l /var/tmp/CPLogFilePrint/ -g dst

            Sort the results by service, then most logs first
            ./log_filter.py -l /var/tmp/CPLogFilePrint/ -o service,logs

            Override the fields for one run
            ./log_filter.py -l '/var/tmp/export/*.CPLogFilePrint' -F src,dst,service -g src

            Unique users that logged in to Remote Access in the last 6 months
            (one row per user, so memory stays flat however long the window is;
            "Distinct user" in the report totals is the answer)
            ./log_filter.py -s VPN_Server -t last-6-months -F user -r user \\
                -m event_type=Login -m status=Success -x none -T 'Remote Access users'
            ''')
        )
        parser.add_argument('-l', '--list',
            help='Comma-separated log files, directories or globs to parse')
        parser.add_argument('-s', '--show', nargs='?', const='', metavar='DOMAIN',
            help='Show log files and exit\n'
                 '  -s              list the domains with logs\n'
                 '  -s all          every log, one list per domain\n'
                 '  -s HQ,10.1.1.5  those domains\' logs by time window\n'
                 '                  (domain names or domain server IPs)\n'
                 'With -t: parse those domains\' logs for that window instead')
        parser.add_argument('-d', '--domains', metavar='DOMAINS',
            help='Run on the MDS: these domains\' logs (names, comma-separated, or\n'
                 '"all"), read on the log servers their gateways log to, over\n'
                 'CPRID, one per gateway set (no duplicates); needs -t.\n'
                 'Results are added up into one report, one pdf per log server too')
        parser.add_argument('-t', '--time', metavar='WINDOW',
            help='Only the logs written in this window, e.g. last-24-hours,\n'
                 'last-7-days, last-30-days, last-2-weeks, last-6-months\n'
                 '(30 days each), all-time.\n'
                 'With -s <domains> it picks the logs itself (no -l); with -l it\n'
                 'narrows that list. Whole log files are taken: the oldest one\n'
                 'can hold some entries from before the window.')
        parser.add_argument('-F', '--fields', help='Comma-separated fields (overrides config.fields)')
        parser.add_argument('-r', '--require', metavar='FIELDS',
            help='Comma-separated fields a record must have a value for\n'
                 f'(overrides config.require = {config.require}; "none" = no fields)')
        parser.add_argument('-m', '--match', action='append', metavar='FIELD=PATTERN',
            help='Keep only records where FIELD matches PATTERN (wildcards * ?,\n'
                 'several patterns comma-separated). Repeat for more fields; all\n'
                 'must match. Replaces config.match; "none" turns it off.\n'
                 "e.g. -m 'status=Success' -m 'Action=accept,decrypt'")
        parser.add_argument('-x', '--exclude', action='append', metavar='FIELD=PATTERN',
            help='Drop records where FIELD matches PATTERN; same form as -m.\n'
                 'Replaces config.exclude; "none" turns it off.')
        parser.add_argument('-O', '--origins', metavar='GATEWAYS',
            help='Keep only logs from these gateways: the CN of OriginSicName\n'
                 '(a cluster\'s members log under their own names), comma-separated,\n'
                 'case-insensitive. -d sets it on a log server it reads only for\n'
                 'some of a domain\'s gateways. e.g. -O fw-member1,fw-member2')
        parser.add_argument('-g', '--group-by', metavar='FIELD',
            help='Group by this field: writes groups.csv and a per-value PDF\n'
                 f'(default: config.group_by = {config.group_by!r}; "none" turns it off)')
        parser.add_argument('-o', '--sort', metavar='FIELDS',
            help='Sort the CSVs and PDF tables by these comma-separated fields\n'
                 '(ascending; "logs" = most logs first), e.g. -o service,logs\n'
                 f'(default: config.sort_by = {config.sort_by}; most logs first)')
        parser.add_argument('-T', '--title',
            help=f'Added to the report title: -T "R1 last 7 days" -> '
                 f'"{pdf_title} - R1 last 7 days"\n(default: "{pdf_title}")')
        ###email###
        parser.add_argument('-e', '--email', action='store_true',
            help='Email the results (recipients and SMTP server are set in config.py)')
        parser.add_argument('-sub', '--subject', default=None,
            help=f'Start of the email subject (default: "{mail_subject}");\n'
                 '-T and -t are added: "<subject> | <-T text> | Last 7 days".\n'
                 'When given, it also names the uploaded pdf (with -T), so the\n'
                 'report can be told apart on the web server')
        ###upload###
        parser.add_argument('-nu', '--no-upload', action='store_true',
            help='Upload nothing to nginx (upload_url in config.py; by default\n'
                 'every run uploads its pdf)')
        ###install###
        parser.add_argument('-i', '--install', nargs='?', const='all', metavar='SERVERS',
            help='Copy this log_filter to the Multi-Domain Log Servers over CPRID\n'
                 'and exit (run on the MDS):\n'
                 '  --install              every Multi-Domain Log Server\n'
                 '  --install MLM1,10.1.1.5 those servers (names or IPs)')
        ###general###
        parser.add_argument('-D', '--debug', action='store_true', help='Enable Debugging')
        parser.add_argument('-V', '--version', action='version', version=f'log_filter build {BUILD}',
            help='Print the build ID and exit')
        parser.add_argument('-h', '--help', action='help', default=argparse.SUPPRESS, help='')
        a = parser.parse_args()

        if a.install is not None:
            if a.list or a.show is not None or a.time is not None or a.domains:
                parser.error('--install runs on its own (no -l / -s / -t / -d)')
            setup_logger(a.debug)
            logger.info('install=%s dir=%s', a.install, install_dir())
            print(f'Monitor progress in separate session\n# tail -F {logfile}')
            sys.exit(install(a.install))

        hours = None
        if a.time is not None:
            try:
                hours = window_hours(a.time)
            except ValueError:
                parser.error(f'-t {a.time!r}: use last-<N>-hours / -days / -weeks / -months or all-time, '
                             'e.g. last-30-days')

        if a.show is not None and a.time is None and not a.domains:
            sys.exit(self.show(a.show))

        self.debug = a.debug
        setup_logger(self.debug)
        logger.info('domains=%s list=%s show=%s time=%s fields=%s require=%s match=%s exclude=%s '
                    'group_by=%s sort=%s email=%s upload=%s', a.domains, a.list, a.show, a.time, a.fields,
                    a.require, a.match, a.exclude, a.group_by, a.sort, a.email,
                    'off (-nu)' if a.no_upload else
                    getattr(config, 'upload_url', '') or 'off (upload_url is empty)')

        if a.domains is not None:
            if a.list or a.show is not None:
                parser.error('-d reads the domains\' own log servers: no -l / -s with it')
            if a.time is None:
                parser.error('-d needs a window: -d <domains> -t last-30-days')
            if a.origins is not None:
                parser.error('-d sets -O itself, per log server: no -O with it')
            self.domains = [d.strip() for d in a.domains.split(',') if d.strip()]
            if not self.domains:
                parser.error('-d needs domain names or "all"')
            self.window = a.time
            self.title_text = (a.title or '').strip()
            self.upload_all = True
            files = []   # the log servers read them; filled in when the jobs are done
            self.remote_args = remote_args(a)
        elif a.show is not None:
            if a.list:
                parser.error('use -s <domains> -t <window> or -l <files>, not both')
            files, problem = domain_logs(a.show)
            if problem:
                parser.error(problem)
        elif a.list:
            try:
                files = expand([i.strip() for i in a.list.split(',') if i.strip()],
                               input_patterns)
            except FileNotFoundError as exc:
                parser.error(f'no log files found for: {exc}')
        else:
            parser.error('specify log files with -l, or domains and a window with -s <domain> '
                         '-t last-30-days (use -s to list them)')
        if a.time is not None and not self.domains:
            files = in_window(files, hours)
            if not files:
                parser.error(f'no logs written in {a.time}')
        self.inputs = files
        logger.info('[args] %s input files\n%s', len(self.inputs), '\n'.join(self.inputs))

        # fields
        self.fields = ([f.strip() for f in a.fields.split(',') if f.strip()]
                       if a.fields else list(config.fields))
        # grouping is optional: -g wins, then config.group_by when it is one
        # of this run's fields, otherwise the records are reported ungrouped
        if a.group_by:
            self.group_by = None if a.group_by.lower() == 'none' else a.group_by
        else:
            self.group_by = config.group_by if config.group_by in self.fields else None
        # -o wins; config.sort_by drops names that are not this run's fields
        if a.sort is not None:
            self.sort_by = sort_fields(a.sort)
        else:
            self.sort_by = [s for s in sort_fields(config.sort_by)
                            if s == 'logs' or s in self.fields]
        # filters: each flag replaces its config setting for this run
        if a.require is not None:
            self.require = field_list(a.require)
        for flag, name, given in (('-m', 'match', a.match), ('-x', 'exclude', a.exclude)):
            if given is not None:
                try:
                    setattr(self, name, field_patterns(given))
                except ValueError as exc:
                    parser.error(f"{flag} {str(exc)!r}: use FIELD=PATTERN, "
                                 f"e.g. {flag} 'service=53,123'")
        if a.origins is not None:
            self.origins = [o.strip() for o in a.origins.split(',') if o.strip()]
            if not self.origins:
                parser.error('-O needs gateway names, e.g. -O fw-member1,fw-member2')
        problem = check_fields(self.fields, self.group_by, self.require,
                               self.match, self.exclude, self.sort_by)
        if problem:
            parser.error(problem)

        self.title = report_title(a.title)
        # the uploaded pdf's name: -sub (only when given) then -T
        self.tag = ' '.join(p for p in ((a.subject or '').strip(), (a.title or '').strip()) if p)

        # email
        self.email = a.email
        self.subject = subject_line(a.subject or mail_subject, a.title, a.time)
        if self.email and not (mail_to and mail_server):
            parser.error('set mail_to and mail_server in config.py before using --email')
        if self.email and not all(isinstance(m, list) for m in (mail_to, mail_cc)):
            parser.error('mail_to and mail_cc in config.py must be lists of addresses')

        # upload
        self.no_upload = a.no_upload
        self.upload_on = bool(getattr(config, 'upload_url', '')) and not a.no_upload
        if self.upload_on and not getattr(config, 'upload_token', ''):
            parser.error('set upload_token in config.py for upload_url (-nu for no upload)')

        print(f'Monitor progress in separate session\n# tail -F {logfile}')

    @staticmethod
    def show(target=''):
        """-s: list the domains with logs. -s all: print the log files, then
        one comma-separated list per domain to paste after -l. -s <domains>:
        one list per time window for each domain asked for by name / IP.
        Returns the exit code."""
        files = find_logs()
        if not files:
            print(f'no log files found in {show_patterns}')
            return 1
        groups = log_groups(files)
        wanted = [t.strip() for t in target.split(',') if t.strip()]

        # mdsstat maps domain server IPs to names; only an MDS / MLM has it
        on_mds = any('customers' in Path(f).parts[:-1] for f in files)
        ip_names = {}
        if on_mds and (not wanted or any(is_ip(w) for w in wanted)):
            ip_names = mds_domains()

        def print_domains():
            ips = group_ips(groups, ip_names)
            width = max(len(g) for g in groups)
            for name, logs in groups.items():
                print(f'  {name:<{width}}  {ips.get(name, ""):<15}  {len(logs)} logs')

        if not wanted:
            print('Domains with logs:\n')
            print_domains()
            print('\nShow one domain\'s logs with -s <name or IP>, every log with -s all;'
                  '\nparse a window with -s <name or IP> -t last-30-days')
            return 0

        by_time = [w.lower() for w in wanted] != ['all']
        if by_time:
            selected, problems = select_groups(groups, wanted, ip_names)
            if problems:
                if on_mds and not ip_names:
                    ip_names = mds_domains()  # for the IP column below
                print('\n'.join(problems) + '\n\nDomains with logs:\n')
                if any(is_ip(w) for w in wanted) and not ip_names:
                    print('  (mdsstat gave no domain server IPs; use the name)\n')
                print_domains()
                return 1
            groups = selected
            files = [f for logs in groups.values() for f in logs]

        for f in files:
            print(f)
        for name, logs in groups.items():
            if not by_time:
                print(f'\n[ {name} ]\n\n{",".join(logs)}')
                continue
            print(f'\n##### {name} #####')
            for label, section in time_sections(logs):
                cmd = (f'./log_filter.py -l {",".join(section)}\n'
                       f'./log_filter.py -s {name} -t {window_name(label)}') if section else 'none'
                print(f'\n[ {label} ]\n\n{cmd}')
        print(dedent(f'''
            Example:

            ./log_filter.py -l {','.join(files[:2])}

            Or a whole directory:

            ./log_filter.py -l {Path(files[0]).parent}/
            '''))
        return 0
