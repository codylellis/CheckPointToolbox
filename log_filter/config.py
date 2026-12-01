"""Settings for log_filter. Put site values in config_local.py (see the end)."""
import os

### General Configuration ###
# filepaths
cwd = os.path.dirname(os.path.abspath(__file__))
fout = f'{cwd}/output'          # reports (csv / json / pdf / zip)
logfile = f'{cwd}/log.log'      # everything the run reports; started fresh each run

### Input ###
# -l takes files, directories and globs. A directory is expanded to the files
# in it that match input_patterns (not recursive).
input_patterns = ['*.log', '*.adtlog', '*.CPLogFilePrint']

# Files with these suffixes are binary Check Point logs and are streamed
# through CPLogFilePrint. Anything else is read as CPLogFilePrint text output
# that was already exported (e.g. 2026-09-24_000000.log.CPLogFilePrint).
raw_suffixes = ['.log', '.adtlog']

# where -s looks for binary logs (MDS domains, SMS and log servers)
show_patterns = ['/opt/**/fw1/log/*.log', '/var/log/opt/**/fw1/log/*.log']

# -s <domain> lists that domain's logs once per window (label, hours back),
# followed by 'All Time'. Each list holds every log with entries in the
# window, so it can be pasted after -l as it is.
show_windows = [('last 24 hours', 24), ('last 48 hours', 48), ('last 7 days', 7 * 24),
                ('last 14 days', 14 * 24), ('last 30 days', 30 * 24)]

# Exported text files are split into chunks of this size so one large file
# is parsed by every worker at once. Binary logs are one task per file.
chunk_mb = 64

# parser processes; 0 = half the CPUs (the rest left for CPLogFilePrint / the box)
workers = 0

### Fields ###
# Every CPLogFilePrint record has a header followed by bracketed fields:
#
#   0 ==>Version: 5 ... Origin: 10.1.1.1 Time: 23Sep2026-06:40:12 ...
#        Action: accept ... ['src': 10.2.2.2] ['dst': 10.3.3.3] ['service': 443]
#        ['user': "jsmith"] ... <==
#
# Any header name (Origin, Time, Flags, Interface, Direction,
# Connection Direction, Action, Alert, OriginSicName, LogId, ...) or bracketed name
# (src, dst, service, s_port, proto, user, src_user_name, src_machine_name,
# rule_name, layer_name, service_id, inzone, outzone, product, xlatesrc, ...)
# can be used below. Names are case-sensitive, exactly as CPLogFilePrint
# prints them, minus a trailing ':' (['scheme:': "IKE"] is 'scheme').
# A name that appears several times in one record (rule_name, layer_name) has
# its distinct values joined with '; '.

# columns written to records.csv, one row per distinct combination plus a
# count. Avoid high-cardinality fields (s_port, Time) unless you need them:
# every distinct value is another row held in memory.
fields = ['dst', 'service', 'user']

# Optional grouping; None (the default) reports the records as they are.
# Set a field here, or pass -g FIELD for one run, to also write groups.csv
# and lay the PDF out with one row per distinct value of that field (must be
# one of fields); every other field is listed as the set of values seen.
# -g none turns grouping off for a run when this is set.
group_by = None

# Order of records.csv, groups.csv and the PDF tables; -o for one run.
# Field names (ascending: ports numerically, IPs in address order, blanks
# last) and/or 'logs' (most logs first), applied in turn. Empty: records
# most logs first, groups by group_by value. Grouped, a field other than
# group_by sorts by each group's lowest value of it. Example: ['service', 'logs']
sort_by = []

# a record is kept only when all of these fields have a value
require = ['dst']

# keep only records where the field matches one of the patterns; drop
# records where it matches an exclude pattern. Case-insensitive, shell-style
# wildcards (* ?). An empty dict disables the filter. Examples:
#   match = {'Action': ['accept'], 'product': ['VPN-1 & FireWall-1']}
#   match = {'dst': ['10.90.*']}
#   exclude = {'service': ['53', '123']}
match = {}
exclude = {}

### Report ###
# resolve group_by values that are IP addresses to PTR names
reverse_dns = True
dns_workers = 32

# PDF: most values listed in one cell (0 = all), rows in each "Top" table,
# and rows in the records table when not grouping (0 = all; records.csv
# always has every row)
pdf_title = 'Connection Report'
pdf_max_values = 100
pdf_top = 25
pdf_max_records = 5000

### Email (used when the -e / --email flag is given) ###
# lists of addresses; leave mail_cc empty ([]) for no CC
# defaults are empty so the script starts; -e refuses to run until they are set
mail_to = []                            # e.g. ['firewall-team@example.com']
mail_cc = []
mail_server = ''                        # e.g. 'smtp.example.com'
mail_from = 'log_filter@example.com'
mail_subject = 'Check Point | Log Filter'  # default; override per run with -sub

# the zip of the .csv / .json files is left out of the email when it is larger
# than this; the PDF is always attached
mail_max_mb = 20
# seconds the SMTP server gets for each step (connect, send, answer)
mail_timeout = 30

### Upload to nginx (with upload_url set, every run uploads its pdf; -nu for none) ###
# The pdf, and nothing else, is PUT (WebDAV) to
# <upload_url><server>/log_filter_<YYYYmmdd-HHMMSS>[_<-sub text> <-T text>].pdf with
# 'Authorization: Bearer <upload_token>'; a -d run uploads every file of output/ into
# one folder of that name instead. An nginx location that works with it is in README.md.
# upload_url = '' for no upload, e.g. 'https://reports.example.com/log_filter-upload/'
upload_url = ''
upload_token = ''           # the bearer token that nginx location accepts
# more nginx servers that get the same upload, after upload_url: [(url, token), ...]
# (same verify / timeout / retries / keep); each is tried even when one before it failed
upload_mirrors = []
# after each upload, files in the server's folder older than this many days are
# deleted, and so are other servers' (a folder left empty goes too); 0 keeps everything
upload_keep_days = 7
# TLS: True = verify against the system CAs, a path = that CA bundle (PEM),
# False = no check (like curl -k)
upload_verify = True
upload_timeout = 60         # seconds per request step (connect, send, answer)
upload_retries = 2          # connection errors and HTTP 5xx are retried this often,
upload_retry_wait = 10      # this many seconds apart

### Domains (-d, run on the Multi-Domain Server) ###
# ./log_filter.py -d HQ,Branches -t last-6-months runs one job per log server picked (see
# ./log_filter.py -h [Domains]) over CPRID, one at a time on each server. Every job_poll
# seconds the MDS asks whether a job is done; one not done after job_timeout_hours is
# stopped. A log server on the MDS itself runs in mds_job_dir ('' = <this folder>/mds_job).
job_poll = 30
job_timeout_hours = 24
mds_job_dir = ''

### Install (--install, run on the Multi-Domain Server) ###
# ./log_filter.py --install copies this copy (every *.py but the tests: code, config.py,
# config_local.py) to every Multi-Domain Log Server (or --install MLM1,10.1.1.5) over
# CPRID into install_dir ('' = the same path as this copy), then checks it loads.
install_dir = ''
install_timeout = 120       # seconds for each cprid_util / mgmt_cli call

### Site overrides ###
# Site-specific values (addresses, SMTP server, upload token) live in config_local.py
# next to this file (git-ignored, and copied by --install); any name assigned there
# replaces the default above.
try:
    from config_local import *  # type: ignore  # noqa: F401,F403
except ImportError:
    pass
