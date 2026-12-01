"""Settings for ike_expire."""
import os

cwd = os.path.dirname(os.path.abspath(__file__))

# output/ next to the script unless -o is given; the last run's files are removed each run
fout = os.path.join(cwd, 'output')

# everything the run reports goes here (nothing to stdout); started fresh each run
logfile = os.path.join(cwd, 'log.log')

### Certificates ###
# status of a valid IKE certificate: expired (past Not_After), critical (within
# warn_days), expiring (within alert_days), ok. --warn / --days override per run.
alert_days = 90
warn_days = 30
# downloads written next to ike_expire.html (and attached to the mail); [] for the page only
files = ['csv', 'pdf']
cmd_timeout = 60            # seconds for each mdsstat / cpca_client / mgmt_cli call

### Email (every run mails its report; -ne for none) ###
# lists of addresses; leave mail_cc empty ([]) for no CC
# mail_to / mail_server default to empty so the script starts; a run that
# mails refuses to start until they are set.
mail_to = []                            # e.g. ['firewall-team@example.com']
mail_cc = []
mail_server = ''                        # e.g. 'smtp.example.com'
mail_from = 'ike_expire@example.com'   # every mail is sent from this address
mail_subject = 'IKE Expire'            # default; override per run with -sub
mail_timeout = 60                      # seconds the SMTP server gets for each step
mail_attach = True                     # attach the files listed in `files`
# the web page linked in the mail ('' for no link). {server} in it is replaced with this
# server's host name, e.g. 'https://reports.example.com/ike_expire/{server}/ike_expire.html'
# (the uploaded page); without {server}, '#<server>' is appended (a page that reads
# every server's summary.json and jumps to this one).
page_url = ''

### Upload to nginx (every full run uploads its files; -nu for none) ###
# ike_expire.html, the downloads and summary.json are PUT (WebDAV) to
# <upload_url><server>/ with 'Authorization: Bearer <upload_token>', and the
# files there this run did not write are deleted. -d runs never upload.
# upload_url = '' for no upload, e.g. 'https://reports.example.com/ike_expire-upload/'
# (an nginx location that works with it is in README.md).
upload_url = ''
upload_token = ''           # the bearer token that nginx location accepts
# more nginx servers that get the same upload, after upload_url: [(url, token), ...]
# (same verify / timeout / retries); each is tried even when one before it failed
upload_mirrors = []
# check the server certificate: True = the system CA store, a path = that CA
# file (PEM), False = don't check (curl -k)
upload_verify = True
upload_timeout = 60         # seconds per request step (connect, send, answer)
upload_retries = 2          # connection errors and HTTP 5xx are retried this often,
upload_retry_wait = 10      # this many seconds apart

### Site overrides ###
# Site-specific values (IPs, addresses, credentials) live in config_local.py
# next to this file (git-ignored); any name assigned there replaces the
# default above.
try:
    from config_local import *  # noqa: F401,F403
except ImportError:
    pass
