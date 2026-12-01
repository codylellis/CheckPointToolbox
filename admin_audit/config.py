import os

### General Configuration ###
# filepaths
cwd = os.path.dirname(os.path.abspath(__file__))
fout = f'{cwd}/output'          # reports (json / csv / tgz)
logfile = f'{cwd}/log.log'

# seconds to wait for one mgmt_cli call before giving up
cmd_timeout = 120

# parallel mgmt_cli calls, all on the run's one API session
workers = 8

# the slow passes run after every administrator's window search, with fewer
# parallel calls so they do not starve the log server:
#  - after a timeout, search shorter slices, newest first, covering the same dates
#  - inactive administrators get their last login (last_login_days) searched
slow_workers = 2
timeout_retries = 2  # maximum reductions per window or history search (0 disables retries)

# idle timeout (seconds, 10-3600) of the run's API session
session_timeout = 3600

# an administrator with no Management login in this many days is inactive
# (default; override per run with -D)
inactive_days = 60

# only audit "Log In" records from these products count as a login.
# WEB_API is the Management API (mgmt_cli, API keys): API-key administrators
# only ever log in that way. Gaia OS logins (SSH, Expert Shell, Console,
# Web UI) never count.
login_products = ['SmartConsole', 'WEB_API']

# log servers show logs searches (default for -l), by name (e.g. 'MDM1',
# 'MLM1') or IP; [] = all log servers
log_servers = []

# log servers that hold no audit logs (e.g. a SmartEvent server). Audit logs
# live on the MDM / SMS, so show logs reporting one of these as disconnected
# cannot hide a login. A disconnected server NOT listed here makes every
# admin with no login found an 'error' (no strike) for that run.
ignore_log_servers = []

# administrators with these authentication methods cannot log in to
# skipped: none
skip_auth_methods = []

# how far back (days) to look for the last login of an inactive administrator.
# Only fills in the report; searching all retained logs can time out.
last_login_days = 365

# an administrator that has never logged in counts as inactive unless it was
# created less than this many days ago (status 'new', no strike). 0 = no grace.
new_admin_grace_days = 0

# administrator names never flagged, emailed or deleted. Case-insensitive;
# exact names, or shell wildcards: '*infinity*' matches any name containing
# 'infinity', 'svc_*' any name starting with 'svc_'
exclude_admins = ['admin', '*infinity*']

### Enforcement (-n warns, -x also deletes) ###
statefile = f'{cwd}/state.json'    # consecutive inactive runs per administrator
deletedlog = f'{cwd}/deleted.log'  # append-only record of every deletion (json lines)

# delete on this many consecutive inactive scheduled runs; earlier runs warn
delete_after = 3

# a run sooner than this after an administrator's last strike does not count,
# so a manual re-run cannot push an account towards deletion
min_strike_gap_hours = 20

# email (every run mails the summary; -ne for none)
# mail_to / mail_cc - system administrators: get the summary report only.
#   Warning / deletion notices go only to the offending administrator, at the
#   email address set on its administrator object. Leave mail_cc empty ([]) for no CC.
# mail_to / mail_server default to empty so the script starts; a run that mails (every
# run without -ne, and -n / -x) refuses to start until they are set
mail_to = []                      # e.g. ['firewall-team@example.com']
mail_cc = []
mail_server = ''                  # e.g. 'smtp.example.com'

mail_from = 'admin_audit@example.com'
mail_subject = 'Check Point | MDM | admin_audit'          # summary; override per run with -sub
warn_subject = 'Check Point | Inactive administrator account'
deleted_subject = 'Check Point | Administrator account deleted'

### Upload to nginx (every run uploads its files; -nu for none) ###
# admin_audit.html, admins.csv, the .json files and summary.json (last) go to
# <upload_url><server>/ with 'Authorization: Bearer <upload_token>', and the
# files there this run did not write are deleted. People read them at /admin_audit/.
# upload_url = '' for no upload, e.g. 'https://reports.example.com/admin_audit-upload/'
upload_url = ''
upload_token = ''           # the bearer token the nginx location accepts (see README.md)
# more nginx servers that get the same upload, after upload_url: [(url, token), ...]
# (same verify / timeout / retries); each is tried even when one before it failed
upload_mirrors = []
# TLS: True = verify against the system CAs, False = no check (like curl -k),
# or the path of a CA bundle file
upload_verify = True
upload_timeout = 60         # seconds per request step (connect, send, answer)
upload_retries = 2          # connection errors and HTTP 5xx are retried this often,
upload_retry_wait = 10      # this many seconds apart
