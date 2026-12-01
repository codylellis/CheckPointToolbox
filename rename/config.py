"""Settings for rename."""
import os

cwd = os.path.dirname(os.path.abspath(__file__))

# output/ next to the script unless -o is given; old files are removed each run
fout = os.path.join(cwd, 'output')

# default local CSV file when -f/--file is omitted (IP Address,Gaia Name,SIC Name; IP Address,New Name; or Current Name,New Name)
csv_file = os.path.join(cwd, 'renames.csv')

# everything the run reports goes here (nothing but two lines to stdout); started fresh each run
logfile = os.path.join(cwd, 'log.log')

# flock taken before anything else: two runs can never overlap
lockfile = os.path.join(cwd, 'rename.lock')

### Management API / commands ###
page = 500                  # API page size (listings)
retries = 12                # API rate limit ("Too many requests"): wait retry_wait s and retry
retry_wait = 10
cmd_timeout = 120           # seconds one mgmt_cli / cprid_util / dbedit call may take
session_timeout = 1800      # idle timeout of the read-write API sessions
exclude_domains = []        # domain names never touched (the Global domain never is)

### Gateway rename procedure (sk86521: no cpstop / cpstart, no traffic interruption) ###
# seconds to wait, in total, for SIC to come back (test-sic-status communicating, then cprid) after the
# one-time password was set, and how often to ask
sic_wait = 180
sic_poll = 3
# seconds CPD gets to come back after "cpwd_admin start CPD" before the management side sets the one-time
# password (measured ~3s in the lab; elapsed time during mgmt reset-sic is deducted); a refused set is retried
# otp_attempts times in all, otp_retry_wait seconds apart
cpd_wait = 10
otp_attempts = 4
otp_retry_wait = 15
# the SIC one-time password (activation key) of a reset. '' (the default): a fresh random one for every reset,
# never written anywhere (masked in the log, the report and the mail). Set a fixed value only if you need to know
# it, for example to finish an interrupted reset by hand.
sic_otp = ''
# seconds an install-policy task may take, and how often show-task is asked
install_timeout = 900
# attempts at each install-policy (access, then threat prevention): lab, the first install after a SIC reset of a
# cluster failed with "Identity Awareness changes were detected in the Threat Prevention Rule Base. Access Policy
# installation is required." although it had reached the gateways, and the same install succeeded when repeated
install_attempts = 2
task_poll = 2
# attempts at clish "set hostname" when the clish database is locked (lock database override in between)
hostname_attempts = 2
# where the private (0700) working directory for the SIC script is made on the gateway
gateway_tmp = '/var/tmp'

# How a CLUSTER MEMBER is renamed in the management database:
#   'api'    set simple-cluster name <cluster> members.update.1.name <old> members.update.1.new-name <new>
#            (ClusterMemberRequest.new-name is in the R81.20 and R82.10 API documentation; confirmed in the lab, R82.10)
#   'dbedit' the legacy method (rename network_objects <old> <new> through dbedit -local on the CMA)
member_rename_method = 'api'
# After SIC is re-established the object's sic-name must end in CN=<new name>. If it does not (the DN kept the
# old name), True rewrites it with dbedit (modify network_objects <obj> sic_name "<new DN>") and runs the SIC
# reset once more; False only reports it. In testing (a gateway and both members of a cluster) the DN followed the
# rename and the fix was never needed, so it is off by default (set True if a site's DN does not follow).
sic_name_fix = False

# IKE (VPN) certificate of a renamed gateway / cluster object, issued by the domain's internal CA (ICA). Its DN
# keeps the old name after a rename, and SmartConsole's "Renew" (and the API's renew) keeps the old DN too (lab).
# True replaces every ICA certificate of the object whose DN is not CN=<ike_cert_cn for the new name>,<ICA DN>:
# vpn-settings.certificates.remove + .add with the new DN under the same name, alternate names kept, published (same
# CN in other letter case: the old one is revoked in the ICA first, sk172610); the gateway gets it with the policy
# install. False only reports it. Certificates of other CAs or with a custom CN are reported, never touched.
ike_cert_renew = True
ike_cert_cn = '{name} VPN Certificate'
# seconds to wait for the ICA to issue the renewed certificate after the publish
cert_wait = 60

# lowest management version (R81.20 = (81, 20)): reset-sic does not exist before it
min_version = (81, 20)
# object names SmartConsole does not accept (lower case)
reserved_names = ['all', 'any', 'none', 'local', 'localhost', 'internal', 'external', 'gateway', 'cluster']

### Email (every run mails its report; -ne for none) ###
# lists of addresses; leave mail_cc empty ([]) for no CC
# mail_to / mail_server default to empty so the script starts; a run that
# mails refuses to start until they are set.
mail_to = []                            # e.g. ['firewall-team@example.com']
mail_cc = []
mail_server = ''                        # e.g. 'smtp.example.com'
mail_from = 'rename@example.com'        # every mail is sent from this address
mail_subject = 'Check Point | rename'  # default; override per run with -sub (' | preview' / ' | changes made' is added)
email_rows = 300                        # rows in the mail's table; the attachment has everything
# seconds the SMTP server gets for each step (connect, each 1 MB of the
# upload, accepting the message); a large attachment can take the server a
# while to scan before it answers
mail_timeout = 120
# largest message the SMTP server takes (25 MB is common). A mail with the
# zip over it goes out without the zip and says where the files are.
# Base64 makes an attachment about a third bigger than the file.
mail_max_size = 25 * 1024 * 1024

### Site overrides ###
# Site-specific values (IPs, addresses, credentials) live in config_local.py
# next to this file. It is git-ignored; any name assigned there replaces the
# default above.
try:
    from config_local import *  # noqa: F401,F403
except ImportError:
    pass
