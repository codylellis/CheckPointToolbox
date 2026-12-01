import os

### General Configuration ###
# filepaths
cwd = os.path.dirname(os.path.abspath(__file__))
fout = f'{cwd}/output'          # reports (json / csv / txt)
invf = f'{cwd}/inventory.json'  # domain -> [gateway ip]; symlink target for the exporters
devt = f'{cwd}/devtype.json'    # gateway ip -> OS;        symlink target for the exporters
logfile = f'{cwd}/log.log'

# seconds to wait for one mgmt_cli / queryDB_util call before giving up
cmd_timeout = 120

# CPRID port probed on every gateway, and how long to wait for the connect
cprid_port = 18208
conn_timeout = 5

# upper bound on concurrent worker threads. Domain discovery is a stream of
# mgmt_cli calls against one management server, so keep this modest.
max_workers = 16

# concurrent 'show group' lookups inside one domain's network group export.
# Up to max_workers domains run at once, so up to max_workers * group_workers
# threads want the API during the group stage; show_concurrency caps how many
# of them actually run a call.
group_workers = 4

# Management API 'show' calls (every mgmt_cli show, from every stage and
# thread) running at once against the management server; the rest wait.
show_concurrency = 5
# a show that times out (cmd_timeout, or the API reporting a timeout / busy
# server) is tried show_attempts times in all, waiting show_retry_delay *
# attempt seconds before each retry (10 s, then 20 s); the API may only be loaded
show_attempts = 3
show_retry_delay = 10

# domain IPs reported by mdsstat that must never be targeted
exclude_domains = []

# queryDB_util login used to read VSX cluster members (the Management API
# does not expose them). Masked in the log; set your own in config_local.py.
querydb_user = 'admin'
querydb_password = 'admin'

### Firewall network feed ###
# Every firewall's IP addresses as a flat list for a Check Point Network Feed
# object (Format: Flat List, Data type: IP Address, Delimiter: space,
# Data column: 1, Ignore lines with prefix: #):
#   #<object name>
#   <ip> # <interface>        (main = not on an interface, VIP, mgmt for VSX)
#   ...
# Gateways, cluster members and VSX members: the main IP and every interface
# IP. Clusters: the VIP and every cluster interface VIP. 0.0.0.0 is left out.
# Written to output/feeds/chkp-fw_all.txt every run, and to fw_feed (serve it
# over HTTPS as the feed URL) only when inventory.json / devtype.json are
# refreshed too, so a run that lost most gateways never shrinks the feed.
fw_feed = f'{cwd}/all_firewalls.txt'

# output/feeds/chkp-fw_external.txt: each gateway's external interface is the
# interface (and source address) of its route to this IP ('ip route get')
external_probe = '8.8.8.8'

### Objects ###
# Every local host, network and TCP / UDP service object in each domain is
# listed (details-level full, one read-only API session per domain) into
# output/objects/, one file per type (hosts, networks, services_tcp,
# services_udp), with the settings needed to review or recreate each one.
object_types = ['network', 'host', 'service-tcp', 'service-udp']

# idle timeout (seconds, 10-3600) of each domain's API session
session_timeout = 3600

### VPN communities ###
# Every VPN community of these types is read in each domain (and Global) with
# 'show vpn-communities-<type> details-level full' into output/vpn/: the answer as
# the API gave it (shared secrets redacted) in vpn/raw/, and vpn_communities /
# vpn_gateways with each gateway's VPN domain resolved to networks. [] for none.
# -nv skips them for one run.
vpn_community_types = ['meshed', 'star']

# Exporter safety net: the symlink targets (inventory.json / devtype.json)
# are only refreshed when this run found at least this share of the
# responsive gateways the previous run did. A connectivity blip that drops
# most gateways then leaves the exporters on the last good list.
target_min_ratio = 0.5

### Email (every run sends one mail, '<subject> - Summary'; -ne for none) ###
# The Summary has the report tables and the pdf attached, and links to the
# report files on nginx (upload_url / upload_mirrors below); the files
# themselves are never mailed.
# lists of addresses; leave mail_cc empty ([]) for no CC
# mail_to / mail_server default to empty so the script starts; a run that
# mails refuses to start until they are set.
mail_to = []
mail_cc = []
mail_server = ''
mail_from = 'inventory@example.com'   # every mail is sent from this address
mail_subject = 'Inventory'  # default; override per run with -sub
email_rows = 300                      # rows per table in the mail; the pdf and the files have every row
# seconds the SMTP server gets for each step (connect, each 1 MB of the
# upload, accepting the message)
mail_timeout = 120
# largest message the SMTP server takes (25 MB is common); a mail over it is
# not sent and the run fails with its size. Base64 makes the attached pdf
# about a third bigger than the file.
mail_max_size = 25 * 1024 * 1024

### Upload to nginx (every full run uploads output/; -nu for none) ###
# Every file under output/ is PUT (WebDAV) to <upload_url><host name>/<folder>/
# with 'Authorization: Bearer <upload_token>', mail/mail.json last, and the
# files / folders there the run did not write are deleted. -m <some domains>,
# -g and -r runs never upload. upload_url = '' for no upload.
# e.g. https://reports.example.com/inventory-upload/; the Summary mail
# links https://reports.example.com/inventory/#<host>/.
upload_url = ''
upload_token = ''          # the bearer token the nginx location accepts
# more nginx servers that get the same upload, after upload_url: [(url, token), ...]
# (same verify / timeout / retries); each is tried even when one before it failed
upload_mirrors = []
# check the server certificate: True = the system CA store, a path = that CA
# file (PEM), False = don't check (curl -k)
upload_verify = True
upload_timeout = 120        # seconds per request step (connect, send, answer)
upload_retries = 2          # connection errors and HTTP 5xx are retried this often,
upload_retry_wait = 10      # this many seconds apart

### Site overrides ###
# Site-specific values (IPs, addresses, credentials) live in config_local.py
# next to this file. It is git-ignored; any name assigned there replaces the
# default above.
try:
    from config_local import *  # noqa: F401,F403
except ImportError:
    pass
