import os

### General ###
# Paths are derived from this file's folder, so the working directory never matters (cron).
cwd = os.path.dirname(os.path.abspath(__file__))
invf = f'{cwd}/inventory.json'  # cached domain -> gateway inventory

# One folder per run: <runs_root>/<caller>_<YYYYmmdd-HHMMSS>_<pid>/ holds run.log and
# output/ (reports, json, csv, mail/), so runs that overlap never share a file.
# <runs_root>/index.log gets one line per finished run.
runs_root = f'{cwd}/runs'
# At the start of a run, run folders last modified more than this many days ago are
# deleted (0 or None: keep everything). A folder with a `running` marker is kept unless
# the marker is older than stale_marker_days (a run that crashed).
run_retention_days = 7
stale_marker_days = 2

# Seconds to wait for one mgmt_cli / cprid_util call before giving up.
cmd_timeout = 120

# cprid_util rexec returns at most ~60000 bytes. A result at or above this
# size is treated as truncated and fetched again via a file and getfile.
cprid_limit = 59000

# Domain IPs reported by mdsstat that must never be targeted.
exclude_domains = []

### Mail ###
# Every run sends one mail, '<subject> | Summary': the report as the body, the pdf
# attached, and the link to the run's uploaded results. Lists of addresses; leave
# mail_cc empty ([]) for no CC. bulk refuses to start until mail_to and mail_server
# are set, unless it is run with -ne.
mail_to = []                      # e.g. ['firewall-team@example.com']
mail_cc = []
mail_server = ''                  # e.g. 'smtp.example.com'
mail_from = 'bulk@example.com'
mail_subject = 'BULK'             # the mail is '<subject> | Summary'
# Seconds the SMTP server gets for each step (connect, upload, accept).
mail_timeout = 120
# Largest message the SMTP server takes. Base64 makes the pdf about a third bigger in
# the mail; a mail over the limit (or over the SIZE the server advertises) is sent
# without the pdf, which stays in <run folder>/output/mail/.
mail_max_size = 25 * 1024 * 1024
# Rows per table and output lines per gateway in the Summary mail; the attached pdf
# and report.html have every row and every line.
email_rows = 300
email_lines = 20

### Upload (optional) ###
# A run with -c / -f PUTs report.html, the pdf, the zip and summary.json (last) to
# <upload_url><server>/<run folder>/ on an nginx WebDAV location, with
# 'Authorization: Bearer <upload_token>' (-nu for no upload). -mv / -g runs and runs
# started by another tool (--caller / --run-dir) upload nothing.
# upload_url = '' disables the upload, e.g. 'https://reports.example.com/bulk-upload/'
upload_url = ''
upload_token = ''                 # the bearer token the nginx location accepts
# More nginx servers that get the same upload, after upload_url: [(url, token), ...]
# (same verify / timeout / retries / keep); each is tried even when one before it failed.
upload_mirrors = []
# After each upload, run folders on the server older than this many days are deleted;
# 0 keeps everything.
upload_keep_days = 7
# TLS: True = verify against the system CAs, False = no check (like curl -k),
# or the path of a CA bundle file.
upload_verify = True
upload_timeout = 120              # seconds per request step (connect, send, answer)
upload_retries = 2                # connection errors and HTTP 5xx are retried this often,
upload_retry_wait = 10            # this many seconds apart
