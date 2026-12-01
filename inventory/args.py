import argparse
from argparse import RawTextHelpFormatter
from ipaddress import ip_address
from textwrap import dedent
from time import time

from config import (cwd, devt, external_probe, fout, fw_feed, invf, logfile, mail_cc,
                    mail_from, mail_server, mail_subject, mail_to, upload_token, upload_url)
from funcs import State, logger, setup_logger, timingfile
from version import BUILD


class Arguments(State):

    def args(self):
        parser = argparse.ArgumentParser(add_help=False,
            formatter_class=RawTextHelpFormatter,
            prog='inventory.py',
            description='Enumerate the SmartConsole objects into files: gateways, exporter target\n'
                        'files, management servers, network groups, hosts, networks and TCP / UDP\n'
                        'services, ready for review and clean-up tooling.',
            epilog=dedent(f'''\
            [Scope]
            Check Point Software - MDM or SMS

            [Instructions]
            Every run does every stage: gateways, management servers, management
            inventory, gateway inventory, network groups, objects, VPN communities,
            every report. -g stops after the gateways, the management servers and
            their CPRID port test (no management or gateway inventory, network groups,
            objects, VPN communities, interoperable devices or externally managed
            gateways) and lists only the internally managed firewalls plus the
            MDM / MLM and SmartEvent servers (with -s also the SMS's Management /
            Secondary Management); CMA, CLM, Log Server, Management, Secondary
            Management and Check Point Host entries are not listed or tested.
            A -g run replaces only the files it writes (inventory, inventory_mgmt,
            main_fw / smb_fw / all_fw, failures, blackbox/, all_gateway_topology,
            all_firewall_topology, management, chkp-fw_all.txt, chkp-mgmt.txt,
            informational/, mail/), in output/ and on nginx, and removes the ones it
            had nothing for; every other file (objects, groups, VPN, run, gateway /
            management inventory, external_topology ...) stays the last full run's.
            -nv leaves out the VPN communities only.

            Run once a week from cron (every run mails its report; -ne for none).
            Gaia regenerates the admin crontab (cron_xlate): use crontab -u <user> -e.
            0 0 * * SUN {cwd}/inventory.py
            No '. /etc/profile.d/CP.sh;' and no '> run.out 2>&1': the script sources CP.sh for
            every command and, run without a terminal, writes only to the log.

            [Upload]
            With upload_url set in config.py, every run of all domains PUTs every file
            under output/ to <upload_url><host name>/<folder>/<file> (nginx WebDAV,
            bearer token upload_token), mail/mail.json last, and deletes the files and
            folders there that the run did not write. A -g run PUTs only its own
            files and deletes only the stale ones of those. Runs on some domains (-m)
            and -r runs never upload; -nu for none.
            upload_url: {upload_url or '(empty: no upload)'}

            dos2unix *.py
            chmod +x inventory.py
            ./inventory.py

            [Paths]
            Log: {logfile}
            Timing: {timingfile} (build, flags, start / finish and the time of every
              section of the last run; not written by -r)
            Output: {fout} (every file as .json and .csv; a file with nothing in it is not written)
              A run writes into {fout}.staging and swaps it in as {fout} once the files, the
              pdf and the mail files are written (before the upload and the mail), so the
              previous run's output stays in place until then, and a run that dies keeps it.
              A -g run moves only its own files in; the rest of {fout} stays.
              blackbox/
                blackbox_*_converted       - Prometheus file_sd targets (the .json)
              topology/
                all_gateway_topology       - Every gateway by domain (before connectivity test):
                                             name, responsive, interfaces (interface, ip, mask)
                all_firewall_topology      - feeds/chkp-fw_all.txt / chkp-fw_external.txt as
                external_topology            .json / .csv: firewall, ip, interface /
                                             gateway, gateway_ip, ip, interface, cluster, vip
                gateway_inventory          - Every gateway: gw-ip, name, os-name (its
                                             hostname), domain-name, domain-ip, appliance-sn,
                                             appliance-model, os-version, jumbo-version
                                             (Jumbo take; firmware version on SMB),
                                             build-number, status (ok, or why it was
                                             not read). Read over CPRID ('cpstat os')
                threat_IPS_AV_AB_report    - Name, IP, Version, Access_Policy,
                                             Access_Policy_Installed, Threat_Policy,
                                             Threat_Policy_Installed, IPS_Enabled,
                                             IPS_Profile, IPS_Version, IPS_Last_Update,
                                             Anti-Virus_Anti-Bot_Enabled ('ips stat', 'fw stat',
                                             'fw stat -b AMW' on the gateway; last update
                                             from the domain's 'show ips-status')
                management                 - Domain -> {{server: {{ipv4-address, type, ...}}}}: every
                                             MDS ("System Data", MDM / MLM), each domain's
                                             CMA / CLM (mds, active) and every other Check
                                             Point host (SmartEvent, Log Server, Management).
                                             With -g only MDM / MLM / SmartEvent (-s: and the
                                             SMS's Management / Secondary Management)
                management_inventory       - Every management server in management but the
                                             CMA / CLM: mgmt-ip, name, os-name, type,
                                             domain-name, domain-ip (where cprid_util runs
                                             from), appliance-sn, appliance-model,
                                             os-version, jumbo-version, build-number,
                                             status. Read over CPRID ('cpstat os'); the
                                             first table of the Summary mail
              feeds/                       - .txt only; the .json / .csv are in topology/
                                             (management for chkp-mgmt)
                chkp-fw_all.txt            - Network feed: #<firewall> then '<ip> # <interface>'
                                             for every IP of it (main, interfaces, cluster
                                             VIPs), no 0.0.0.0
                chkp-fw_external.txt       - '# <gateway>' then '<ip> #<interface>': the interface
                                             (and its address) each single gateway, cluster
                                             member and SMB routes {external_probe} out of
                                             (external_probe in config.py); then
                                             '# <cluster>' and '<vip> #<interface> VIP': the
                                             cluster VIP on a member's external interface
                                             (traffic can leave hidden behind it), once
                chkp-mgmt.txt              - '<ip> #<server>' for every server in management
                                             (with -g: the MDM / MLM / SmartEvent ones)
              informational/
                gateway_to_domain          - Gateway IP -> Domain
                gateway_count / cluster_count / smb_count / vsx_count - IPs by object type
                total_object_count         - Totals
                device_type                - Gateway IP -> OS
                cluster_vip                - Domain -> {{cluster: VIP}}
              vpn/                         - Meshed and star VPN communities (vpn_community_types
                                             in config.py), every domain and Global
                vpn_communities            - Domain -> community -> type, owner_domain, gateways,
                                             center / satellite gateways, mesh-center flag,
                                             external peers, IKE phase 1 / 2 settings,
                                             shared secret configured (never its value),
                                             tunnel granularity, override VPN domains, excluded
                                             services (csv: one row per community)
                vpn_gateways               - Domain -> community -> gateway -> role, ip, VPN
                                             domain resolved to networks, hosts and ranges
                                             (groups expanded); csv: one row per community,
                                             gateway and resolved entry
                raw/vpn_<type>_<domain>.json
                                           - 'show vpn-communities-meshed|star' as the API
                                             answered (pages merged), shared secrets redacted;
                                             a domain without communities has no file
              objects/                     - Objects and run metadata for downstream tools
                inventory                  - Responsive gateways by domain
                main_fw / smb_fw / all_fw  - Gateway IP -> name: Gaia / VSX, Gaia Embedded, both
                inventory_mgmt             - Responsive management servers by cprid context,
                                             the shape of inventory: the MDS IP for the
                                             MDS / MLM and Global hosts (no mdsenv), the
                                             domain's CMA for a host defined in a domain
                failures                   - Every failure (connectivity, domain, stage)
                externally_managed         - Domain -> {{externally managed gateway: {{ipv4-address}}}}
                interoperable_device       - Domain -> {{interoperable device: {{ipv4-address}}}} (API 1.9+)
                interop_topology           - device, interface, ip, mask
                groups                     - Domain -> group -> {{object: ipv4 value}}, nested
                                             groups flattened (csv: domain, group, object, value)
                groups_unsupported         - Group members skipped per domain
                hosts / networks / services_tcp / services_udp
                                           - Every local object of that type (object_types):
                                             the csv has domain, name, address, a column per
                                             setting of the type, color, comments, tags, uid;
                                             the .json keeps every setting
                run                        - What the run covered: target, mode, domains,
                                             object_files (type -> file); not written by -g
              mail/                        - What the mail is made of; -r resends from it alone
                inventory.pdf              - The json reports as tables (./pdf.py rebuilds
                                             it); attached to the Summary
                inventory_<time>.zip       - Every folder above (not the pdf); never mailed,
                                             uploaded with the rest (one-file download)
                mail.json                  - The data of the Summary's body (run, totals,
                                             management and gateway inventory, threat,
                                             failures)
            Refreshed every run unless the run lost most gateways (target_min_ratio):
              {invf}
              {devt}
              {fw_feed}                    - the network feed to serve over HTTPS

            [Examples]

            Multi-Domain (all domains)
            ./inventory.py

            Multi-Domain (specific domains)
            ./inventory.py -m 192.168.1.1,192.168.1.2

            SMS or Standalone
            ./inventory.py -s -m 192.168.1.1

            Firewall / management only: internally managed gateways, blackbox targets,
            feeds, topology and the MDM / MLM / SmartEvent servers (management,
            inventory_mgmt); no gateway or management inventory, hosts, networks,
            services, groups, VPN, interoperable devices, externally managed gateways or
            other management servers; the other files stay the last full run's
            ./inventory.py -g

            Every run emails one mail, '<subject> - Summary' (recipients and SMTP
            server are set in config.py): the tables, the pdf attached, and the link
            to the report files on nginx (upload_url); the files are not mailed
            ./inventory.py -sub 'Weekly inventory'

            No mail (the report, the pdf and output/mail/ are still written and uploaded)
            ./inventory.py -ne

            No upload to nginx
            ./inventory.py -nu

            Email the last run's Summary again (nothing is discovered, rewritten or
            uploaded; the log is appended to, not replaced)
            ./inventory.py -r
            ''')
        )
        parser.add_argument('-m', '--mgmt', default='all',
            help='"all" for every domain (default), one Domain/SMS IP, or a comma-separated '
                 'list of Domain IPs')
        parser.add_argument('-s', '--sms', action='store_true',
            help='Target is an SMS (not MDM); "-m" must be the SMS IP')
        parser.add_argument('-g', '--fw-mgmt', action='store_true',
            help='Firewall / management only: collect the internally managed firewalls and the\n'
                 'MDM / MLM / SmartEvent servers (with -s also the SMS\'s Management / Secondary\n'
                 'Management) and test their CPRID port (inventory.json, inventory_mgmt.json);\n'
                 'skip the gateway / management inventory, hosts, networks, services, groups,\n'
                 'VPN communities, interoperable devices, externally managed gateways and the\n'
                 'other management servers (CMA, CLM, Log Server, Check Point Host). Only the\n'
                 'files a -g run writes are replaced, in output/ and on nginx; the rest of the\n'
                 'last full run stays')
        parser.add_argument('-nv', '--no-vpn', action='store_true',
            help='Skip the VPN communities (output/vpn/)')
        ###email###
        parser.add_argument('-ne', '--no-email', action='store_true',
            help='Send no mail (the report, the pdf and output/mail/ are still written)')
        # every run mails now; -e is still accepted (and does nothing) so cron
        # lines written for the old opt-in keep working
        parser.add_argument('-e', '--email', action='store_true', help=argparse.SUPPRESS)
        parser.add_argument('-r', '--resend', action='store_true',
            help=f'Only email the last run\'s Summary again, from what is in {fout}/mail')
        parser.add_argument('-sub', '--subject', default=mail_subject,
            help=f'Email subject line, followed by " - Summary" '
                 f'(default: "{mail_subject}")')
        ###upload###
        parser.add_argument('-nu', '--no-upload', action='store_true',
            help='Upload nothing to nginx (upload_url in config.py)')
        parser.add_argument('-d', '--debug', action='store_true', help='Enable Debugging')
        parser.add_argument('-V', '--version', action='version',
            version=f'inventory build {BUILD}',
            help='Print the build id of this copy of the code and exit')
        parser.add_argument('-h', '--help', action='help', default=argparse.SUPPRESS, help='')
        a = parser.parse_args()

        self.debug = a.debug
        setup_logger(self.debug, truncate=False)

        def banner():
            logger.info('build=%s target=%s mode=%s email=%s resend=%s fw-mgmt=%s upload=%s',
                        BUILD, a.mgmt, 'SMS' if a.sms else 'MDM', not a.no_email, a.resend,
                        a.fw_mgmt, not a.no_upload)
        banner()   # a usage error below is appended to the log with this line
        if a.resend and (a.sms or a.mgmt != 'all' or a.fw_mgmt):
            parser.error('-r resends the last run as it is; it takes no -m / -s / -g')
        if a.no_email and (a.email or a.resend):
            parser.error('-ne sends no mail; it cannot be combined with -e / -r')

        # target
        self.sms = a.sms
        self.fwmgmt = a.fw_mgmt
        self.novpn = a.no_vpn
        # repeated IPs would start two workers on the same domain
        targets = list(dict.fromkeys(t.strip() for t in a.mgmt.split(',')))
        self.targetdomain = ','.join(targets)
        if self.sms and (targets == ['all'] or len(targets) != 1):
            parser.error('-s requires exactly one SMS IP address in -m')
        if targets != ['all']:
            try:
                for value in targets:
                    ip_address(value)
            except ValueError as exc:
                parser.error(f'invalid target IP address: {exc}')
        try:
            ip_address(external_probe)
        except ValueError as exc:
            parser.error(f'external_probe in config.py: {exc}')

        # email
        self.email = not a.no_email
        self.resend = a.resend
        self.subject = a.subject
        mailing = self.email or self.resend
        if mailing and not (mail_to and mail_server and mail_from):
            parser.error('set mail_to, mail_from and mail_server in config.py '
                         '(or config_local.py); every run mails its report (-ne for none)')
        if mailing and not all(isinstance(m, list) for m in (mail_to, mail_cc)):
            parser.error('mail_to and mail_cc in config.py must be lists of addresses')

        # upload: only a run of every domain; one of some domains would delete every other
        # domain's files. -g uploads only its own files and deletes nothing else (report.py)
        partial = targets != ['all'] and not self.sms
        self.upload = bool(upload_url) and not a.no_upload and not partial and not a.resend
        self.upload_note = ('off (-nu)' if a.no_upload else 'off (upload_url is empty)' if not upload_url
                            else 'off (-r)' if a.resend else 'off (-m some domains)' if partial
                            else '')
        if self.upload and not upload_token:
            parser.error('set upload_token in config.py (or config_local.py) for upload_url '
                         '(-nu for no upload)')

        if not self.resend:
            # the command line is good and the run starts: only now is the log replaced
            # (a resend adds to the log of the run it mails); the lines logged so far are
            # logged again so the fresh log starts with this run's start line
            setup_logger(self.debug, truncate=True)
            logger.info('Build: %s  Start Time: %s', BUILD, getattr(self, 'started', time()))
            banner()

        print(f'Monitor progress in separate session\n# tail -F {logfile}')
