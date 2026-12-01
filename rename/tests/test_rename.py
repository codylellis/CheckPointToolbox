"""Offline tests: python -m unittest discover -s tests (from the project folder). Runs on Windows too:
the management server is a FakeMgmt (API calls keyed on the command), the gateways a FakeShell (cprid_util
calls keyed on the remote command), the mail server a FakeSMTP."""
import contextlib
import csv
import io
import json
import os
import shlex
import sys
import tempfile
import unittest
import unittest.mock
from contextlib import contextmanager

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import log                                             # noqa: E402
import mail as mail_module                             # noqa: E402
import shell                                           # noqa: E402
import steps                                           # noqa: E402
from api import ApiBase, ApiError                      # noqa: E402
from funcs import (dn_cn, dn_with_cn, hostname_error, object_name_error, poll,   # noqa: E402
                   version_tuple)
from gateway import (CPENV, SNAP_CMD, SNAP_MARKS, Gateway, parse_cert_dns, parse_fw_policy, parse_ha,   # noqa: E402
                     parse_hostname, parse_sic_state, parse_snapshot, sic_script)
from inputs import InputError, check_csv, check_gaia_names, read_rows   # noqa: E402
from model import Row                                  # noqa: E402
from resolve import resolve                            # noqa: E402

OTP = 'SECRETOTP123'
DN = 'CN={},O=mgmt.example.com.5kq2xa'
ICA_DN = 'O=mgmt.example.com.5kq2xa'
# an IKE certificate of the cluster CXL in the shape SmartConsole / the ICA makes it: SAN IP Address:192.0.2.246
CXL_PEM = (
           '-----BEGIN CERTIFICATE-----\n'
           'MIIDUTCCAjmgAwIBAgIUctRHTb6EPmNz9f9U8IfxzxMSGOswDQYJKoZIhvcNAQEL\n'
           'BQAwQDEgMB4GA1UECgwXbWdtdC5leGFtcGxlLmNvbS41a3EyeGExHDAaBgNVBAMM\n'
           'E0NYTCBWUE4gQ2VydGlmaWNhdGUwHhcNMjYxMjAxMjAxMjM0WhcNMjcxMjAxMjAx\n'
           'MjM0WjBAMSAwHgYDVQQKDBdtZ210LmV4YW1wbGUuY29tLjVrcTJ4YTEcMBoGA1UE\n'
           'AwwTQ1hMIFZQTiBDZXJ0aWZpY2F0ZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC\n'
           'AQoCggEBALBt3gk4Hn1PqtR5adRDbYLHngqx3Ulc2u7/isRMmDTk1eQ6UH+wFNG2\n'
           'RiTduSMiTTcfZdEfPhF7QfT5Mk36JLHFzvLnrLHflpMK19fOYsCEoJoBpBmcI9r+\n'
           'M0/p6TRA8j+7Ig/1spsmFGWJYzBUwPZzja1Nb/jHDbj43Z4KMEpHyL4ZOYEjv3lk\n'
           'FiDMMjlOLwR8/DVFZg/2Gbn6bf6ltkz2hRpmNtOJP0KNAiZW9RWf3+OXKcMo9Qlx\n'
           'fLylGfYVJPZ7ZlhLpoga4qq0hSHpkBIdwHNVpE1YsHb5ECfmLww9WFbxSR2T1aZ5\n'
           'iLJx4bRdbhnxY/vQN0KyBqDjlm4UFjMCAwEAAaNDMEEwHQYDVR0OBBYEFPnDPgd7\n'
           'eefkx3amskydqHqbZwc3MA8GA1UdEwEB/wQFMAMBAf8wDwYDVR0RBAgwBocEwAAC\n'
           '9jANBgkqhkiG9w0BAQsFAAOCAQEAfoGYbgabdf+zu1uT2spyAjp57S4ji95FdoxY\n'
           'yZ6uII8ZgQaBnAEDzigkmh7JPbsu2s10X6N3XuTfQf4kByuTJRsQDEhv8Gw0mq3t\n'
           'W6GBW/bo7zOpMvooViMd3VuAm2LJhBICbr7ur2kaZPn+WsWL5uZivWXIRHRg7Gpt\n'
           'ObKcFXxulKditFVrjSLbxVp7Lisenx1kbir2DjT3MS7IVZ3dJYnbJ/JiGck4HReN\n'
           '6UHntgWUxo1H6dJ6sS7nFfcpJ/5JDwDLzUjMgzAiQnt1kuRTV08BCzqVG6iya43U\n'
           'wdeJnT6LVDza4tu+cZK6Hxs9jDCOt+zXvZdVWaVc1c2CtJSqcw==\n'
           '-----END CERTIFICATE-----\n')

FW_STAT = ('HOST      POLICY           DATE              \n'
           'localhost {}          7Nov2026 11:15:39 :  [>eth0] [<eth0] [>eth1]\n')
HA = ('\nCluster Mode:   High Availability (Active Up) with IGMP Membership\n\n'
      'ID         Unique Address  Assigned Load   State          Name\n\n'
      '{}\n\nActive PNOTEs: None\n')


def load_json(path):
    with open(path) as f:
        return json.load(f)


class FakeClock:
    """A clock that only moves when somebody sleeps."""

    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.t += max(seconds, 0.01)


class FakeShell:
    """runcmd for cprid_util / dbedit: gateways by IP, answers keyed on the remote command."""

    def __init__(self):
        self.gateways, self.log, self.dbedits, self.puts, self.detached = {}, [], [], [], []
        self.hostname_fail = set()

    def add(self, ip, hostname, policy='branch-policy', ha=''):
        self.gateways[ip] = {'hostname': hostname, 'policy': policy, 'ha': ha, 'sic': 'Trust established',
                             'otp': None, 'files': {}, 'after_reset_policy': None, 'cert_dns': []}

    def ha_text(self, g):
        if not g['ha']:
            return 'HA module not started.\n\nThis gateway not configured as cluster\n'
        rows = '1 (local)  198.51.100.1      0%              {}        CXL1\n2          198.51.100.2      100%            {}         CXL2'
        peer = 'ACTIVE' if g['ha'] == 'STANDBY' else 'STANDBY'
        return HA.format(rows.format(g['ha'], peer))

    def runcmd(self, cmd, timeout=120, check=True):
        self.log.append(cmd)
        if 'cpca_client' in cmd:
            return self.mgmt.cpca(cmd)
        if 'dbedit' in cmd:
            path = [x for x in cmd.splitlines() if 'dbedit' in x][0].split()[-1]
            with open(path) as f:
                self.dbedits.append(f.read())
            return 'ok\n'
        argv = shlex.split([x for x in cmd.splitlines() if 'cprid_util' in x][0])
        g = self.gateways[argv[argv.index('-server') + 1]]
        if 'putfile' in argv:
            with open(argv[argv.index('-local_file') + 1]) as f:
                g['files'][argv[argv.index('-remote_file') + 1]] = f.read()
            self.puts.append(argv[argv.index('-remote_file') + 1])
            return ''
        if g['sic'] != 'Trust established':
            return 'NULL BUF\n'
        c = argv[-1][len(CPENV):]
        if c == SNAP_CMD:
            return (f'{SNAP_MARKS[0]}\n{g["hostname"]}\n'
                    f'{SNAP_MARKS[1]}\nTrust State: {g["sic"]}\n'
                    f'{SNAP_MARKS[2]}\n{FW_STAT.format(g["policy"])}'
                    f'{SNAP_MARKS[3]}\n{self.ha_text(g)}')
        if c == 'hostname':
            return g['hostname'] + '\n\n'
        if c == 'cp_conf sic state':
            return f'\nTrust State: {g["sic"]}\n\n'
        if c == 'fw stat':
            return FW_STAT.format(g['policy'])
        if c == 'cphaprob state':
            return self.ha_text(g)
        if c.startswith('clish -sc'):
            name = c.split('set hostname ')[1].split('"')[0]
            # real Gaia: a case-only change (GW1 -> gw1) is silently ignored (rc 0, no output)
            if g['hostname'] not in self.hostname_fail and name not in self.hostname_fail \
                    and name.lower() != g['hostname'].lower():
                g['hostname'] = name
            return ''
        if c.startswith('umask'):
            return ''
        if c.startswith('grep -F -e :dn '):
            assert '"' not in c, 'cprid_util rexec turns double quotes into single ones'
            return '\t\t:dns_resolver_interval (600)\n' + ''.join(f'\t\t\t\t:dn ("{d}")\n' for d in g['cert_dns'])
        if c.startswith('setsid nohup'):
            path = shlex.split(c)[2]
            text = g['files'][path]
            g['otp'] = [l for l in text.splitlines() if 'cp_conf sic init' in l][0].split()[3]
            g['sic'] = 'Uninitialized'
            if g['after_reset_policy']:
                g['policy'] = g['after_reset_policy']
            g['files'][path.replace('reset.sh', 'status')] = 'START\nSIC_INIT rc=0\nDONE\n'
            self.detached.append(text)
            return ''
        if c.startswith('cat '):
            return g['files'].get(shlex.split(c)[1], '')
        if c.startswith('rm -rf'):
            return ''
        raise AssertionError(f'FakeShell: unexpected command {c!r}')


class FakeMgmt(ApiBase):
    """The management API: gateways-and-servers entries and SIC state, changes recorded in self.writes."""

    def __init__(self, fake_shell):
        self.shell, self.entries, self.sic = fake_shell, [], {}
        fake_shell.mgmt = self
        self.ica = []                   # the domain's ICA: [{'subject', 'status', 'serial'}] (IKE certificates)
        self.calls, self.writes, self.installs, self.extra = [], [], [], []
        self.fail_otp, self.dn_follows, self.install_status = 0, True, 'succeeded'
        self.cluster_policy = 'branch-policy'
        self.fail_installs = 0
        self.vip_clash = False
        self.member_ipv6 = False
        self.certs = {}                 # object uid -> [certificate]
        self.removed = []
        self.add_fails = False
        self.ica_issues = True          # False: the added certificate is not signed
        self.install_pushes_certs = True
        self.serial = 0

    def add_cert(self, obj, dn=None, ca='internal_ca', ca_type='internal-trusted-ca', name='defaultCert'):
        e = self.entry(obj)
        self.serial += 1
        cert = {'objId': f'cert-{e["uid"]}-{name}', 'name': name,
                'distinguished-name': dn or f'CN={obj} VPN Certificate,O=mgmt.example.com.5kq2xa',
                'certificate-authority': {'uid': f'uid-{ca}', 'name': ca, 'type': ca_type}, 'status': 'signed',
                'stored-at': 'management server', 'base64-certificate': f'-----BEGIN CERTIFICATE-----\nPEM{self.serial}\n'}
        self.certs.setdefault(e['uid'], []).append(cert)
        if ca_type == 'internal-trusted-ca':
            self.ica.append({'subject': cert['distinguished-name'], 'status': 'Valid', 'serial': str(1000 + self.serial)})
        return cert

    def cpca(self, cmd):
        line = [x for x in cmd.splitlines() if 'cpca_client' in x][0]
        if 'lscert' in line:
            rows = [c for c in self.ica if c['status'] == 'Valid'] if '-stat Valid' in line else self.ica
            return (f' Operation succeeded. rc=0.\n{len(rows)} certs found.\n\n'
                    + ''.join(f'Subject = {c["subject"]}\nStatus = {c["status"]}   Kind = IKE   Serial = {c["serial"]}   DP = 1\n'
                              f'Not_Before: Tue Nov 17 09:48:24 2026   Not_After: Thu Nov 18 09:48:24 2027\n\n'
                              for c in rows))
        if 'revoke_cert' in line:
            serial = line.split('-s ')[1].split()[0]
            c = next(c for c in self.ica if c['serial'] == serial)
            c['status'] = 'Revoked'
            return ' Certificate was revoked successfully\n'
        raise AssertionError(f'FakeMgmt: unexpected cpca_client command {line!r}')

    def public_cert(self, c):
        return {k: v for k, v in c.items() if k != 'objId'}

    def c_show_simple_gateway(self, b):
        e = self.entry(b['name'])
        return {'uid': e['uid'], 'name': e['name'],
                'vpn-settings': {'certificates': [self.public_cert(c) for c in self.certs.get(e['uid'], [])]}}

    def c_show_simple_cluster(self, b):
        reply = self.c_show_simple_gateway(b)
        reply['cluster-members'] = [{'name': m['name'], 'uid': m['uid'], 'ip-address': m['ipv4-address']}
                                    for m in self.members(self.entry(b['name']))]
        return reply

    def members(self, cluster):
        names = cluster.get('cluster-member-names', [])
        return [e for e in self.entries if e['type'] == 'cluster-member' and e['name'] in names]

    def c_show_generic_object(self, b):
        if b['uid'] == 'uid-internal_ca':
            return {'uid': b['uid'], 'name': 'internal_ca', 'type': 'ca', 'caType': 'INTERNAL', 'dn': ICA_DN}
        raise ApiError(f'show-generic-object: Requested object [{b["uid"]}] not found')

    def certificates(self, b):
        """vpn-settings.certificates.remove / .add as the real API (lab, R82.10): the removal is refused without
        ignore-warnings; the add makes the ICA issue the certificate and is refused when the object still has a
        certificate with the same DN ignoring case."""
        e = self.entry(b['name'])
        certs = self.certs.setdefault(e['uid'], [])
        if 'vpn-settings.certificates.remove' in b:
            if not b.get('ignore-warnings'):
                raise ApiError('set-simple-gateway: The removal of the certificate is irreversible')
            certs[:] = [c for c in certs if c['name'] != b['vpn-settings.certificates.remove']]
            self.removed.append(b['vpn-settings.certificates.remove'])
        if 'vpn-settings.certificates.add.name' in b:
            # the real API appends the ICA's DN to the one it is given (lab)
            dn = b['vpn-settings.certificates.add.enrollment.enrollment-settings.distinguished-name'] + ',' + ICA_DN
            if any(dn_cn(c['distinguished-name']).lower() == dn_cn(dn).lower() for c in certs):   # lab: by CN
                raise ApiError(f'set-simple-gateway: Runtime error: Fwm command: [gen-pki-cert-req] failed with reason: '
                               f'[-1000] error: [Certificate with same DN already exists on {e["name"]}]')
            if self.add_fails or any(c['status'] == 'Valid' and c['subject'].lower() == dn.lower() and c['subject'] != dn
                                     for c in self.ica):       # lab: "Certificate with a different letters' case exists"
                raise ApiError('set-simple-gateway: Runtime error: No result fwset in result from fwm command: '
                               '[gen-pki-cert-req]')
            self.serial += 1
            self.ica.append({'subject': dn, 'status': 'Valid', 'serial': str(1000 + self.serial)})
            certs.append({'objId': f'cert-{self.serial}', 'name': b['vpn-settings.certificates.add.name'],
                          'distinguished-name': dn,
                          'certificate-authority': {'uid': b['vpn-settings.certificates.add.certificate-authority'],
                                                    'name': 'internal_ca', 'type': 'internal-trusted-ca'},
                          'status': 'signed' if self.ica_issues else 'pending',
                          'stored-at': b['vpn-settings.certificates.add.stored-at'],
                          'base64-certificate': f'-----BEGIN CERTIFICATE-----\nPEM{self.serial}\n'})

    def add(self, name, ip, typ='simple-gateway', members=None, policy='branch-policy', **kw):
        e = {'uid': f'uid-{name}', 'name': name, 'type': typ, 'ipv4-address': ip, 'version': 'R82.10',
             'operating-system': 'Gaia', 'hardware': 'Open server',
             'network-security-blades': {'firewall': True, 'site-to-site-vpn': True, 'ips': True},
             'policy': {'access-policy-installed': True, 'access-policy-name': policy,
                        'threat-policy-installed': True, 'threat-policy-name': policy}}
        if members:
            e['cluster-member-names'] = members
        if typ == 'cluster-member':
            for k in ('version', 'operating-system', 'hardware', 'network-security-blades'):
                e.pop(k)
        e.update(kw)
        self.entries.append(e)
        if typ != 'CpmiGatewayCluster':
            self.sic[name] = {'state': 'communicating', 'dn': DN.format(name)}
        return e

    def for_domain(self, domain):
        return self

    @contextmanager
    def writer(self, domain, description=''):
        yield self

    def entry(self, name):
        return next(e for e in self.entries if e['name'] == name)

    def call(self, cmd, body=None):
        body = dict(body or {})
        self.calls.append((cmd, body))
        handler = getattr(self, 'c_' + cmd.replace('-', '_'), None)
        if handler is None:
            raise AssertionError(f'FakeMgmt: unexpected call {cmd}')
        if cmd.startswith(('set', 'reset', 'install')):
            self.writes.append((cmd, body))
        return handler(body)

    def c_show_domains(self, b):
        raise ApiError('show-domains: not a Multi-Domain Server')

    c_show_mdss = c_show_domains

    def c_show_gateways_and_servers(self, b):
        offset, limit = b.get('offset', 0), b.get('limit', 500)
        page = self.entries[offset:offset + limit]
        if b.get('details-level') == 'standard':
            page = [{'uid': e['uid'], 'name': e['name'], 'type': e['type']} for e in page]
        elif self.member_ipv6 and any(e['type'] == 'cluster-member' for e in page):
            # lab, R82.10: a cluster member with an IPv6 interface breaks the full listing
            raise ApiError("show-gateways-and-servers: ['ffff:ffff:ffff:ffff::'] Is not a valid IPv6 netmask")
        return {'objects': page, 'total': len(self.entries)}

    def c_show_objects(self, b):
        found = [e for e in self.entries + self.extra if b['filter'].lower() in e['name'].lower()]
        return {'objects': found, 'total': len(found)}

    def c_test_sic_status(self, b):
        s = self.sic[b['name']]
        return {'sic-message': f'SIC Status for {b["name"]}: {s["state"]}', 'sic-status': s['state'],
                'sic-name': s['dn']}

    def c_publish(self, b):
        return {}

    def c_show_task(self, b):
        return {'tasks': [{'status': self.install_status if b['task-id'] == 'inst' else ('failed' if b['task-id'] == 'inst-bad' else 'succeeded'),
                           'task-details': [{'message': 'policy failed on target'}]}]}

    def c_reset_sic(self, b):
        self.sic[b['name']]['state'] = 'uninitialized'
        return {'tasks': [{'task-id': 't-reset'}]}

    def c_install_policy(self, b):
        self.installs.append(b)
        target = self.entry(b['targets.1'])
        if self.install_pushes_certs and b.get('access'):
            gws = self.members(target) if target['type'] == 'CpmiGatewayCluster' else [target]
            for g in gws:
                self.shell.gateways[g['ipv4-address']]['cert_dns'] = [
                    c['distinguished-name'] for c in self.certs.get(target['uid'], [])]
        if self.fail_installs:
            self.fail_installs -= 1
            return {'tasks': [{'task-id': 'inst-bad'}]}
        return {'tasks': [{'task-id': 'inst'}]}

    def rename(self, old, new):
        self.entry(old)['name'] = new
        for e in self.entries:
            if old in e.get('cluster-member-names', []):
                e['cluster-member-names'] = [new if n == old else n for n in e['cluster-member-names']]
        if old in self.sic:
            self.sic[new] = self.sic.pop(old)

    def renaming(self, b):
        """Real API: a rename is refused with a certificate warning unless ignore-warnings is true."""
        if ('new-name' in b or 'members.update.1.new-name' in b) and not b.get('ignore-warnings'):
            raise ApiError('set: Validation failed with 1 warning; Changing the name will require manually '
                           'regenerating a new certificate for this machine.')

    def c_set_simple_gateway(self, b):
        self.renaming(b)
        self.certificates(b)
        if 'new-name' in b:
            self.rename(b['name'], b['new-name'])
        if 'one-time-password' in b:
            self.otp(b['name'], b['one-time-password'])
        return {}

    def c_set_simple_cluster(self, b):
        self.renaming(b)
        # lab: a leftover host object with the cluster's VIP (old_CXL_vip) makes EVERY edit of the cluster fail
        # with this validation warning unless ignore-warnings is true
        if self.vip_clash and not b.get('ignore-warnings'):
            raise ApiError('set-simple-cluster: [{"fault-message": "Multiple objects have the same IP address '
                           '192.0.2.246"}]')
        self.certificates(b)
        if 'new-name' in b:
            self.rename(b['name'], b['new-name'])
        if 'members.update.1.new-name' in b:
            self.rename(b['members.update.1.name'], b['members.update.1.new-name'])
        if 'members.update.1.one-time-password' in b:
            self.otp(b['members.update.1.name'], b['members.update.1.one-time-password'])
        return {}

    def otp(self, name, otp):
        if self.fail_otp:
            self.fail_otp -= 1
            raise ApiError('set-simple-gateway: connection to the gateway refused')
        g = self.shell.gateways[self.entry(name)['ipv4-address']]
        if g['sic'] != 'Uninitialized' or g['otp'] != otp:
            raise ApiError('set-simple-gateway: SIC initialization failed')
        g['sic'] = 'Trust established'
        s = self.sic[name]
        s['state'] = 'communicating'
        if self.dn_follows:
            s['dn'] = dn_with_cn(s['dn'], name)


def make_ctx(mgmt, **kw):
    settings = dict(sic_wait=10, sic_poll=1, cpd_wait=0, otp_retry_wait=0, otp_attempts=3)
    settings.update(kw)
    return steps.Ctx(mgmt, clock=FakeClock(), new_otp=lambda: OTP, **settings)


class LabTest(unittest.TestCase):
    """A fake SMS with GW1 and the cluster CXL (CXL1 standby, CXL2 active) and the log in a temp file."""

    def setUp(self):
        self._runcmd, shell.runcmd = shell.runcmd, None
        self.sh = FakeShell()
        shell.runcmd = self.sh.runcmd
        self.sh.add('192.0.2.245', 'GW1')
        self.sh.add('192.0.2.247', 'CXL1', ha='STANDBY')
        self.sh.add('192.0.2.248', 'CXL2', ha='ACTIVE')
        self.m = FakeMgmt(self.sh)
        self.m.add('GW1', '192.0.2.245')
        self.m.add('CXL', '192.0.2.246', 'CpmiGatewayCluster', members=['CXL2', 'CXL1'])
        self.m.add('CXL2', '192.0.2.248', 'cluster-member')
        self.m.add('CXL1', '192.0.2.247', 'cluster-member')
        self.tmp = tempfile.TemporaryDirectory()
        self.out = os.path.join(self.tmp.name, 'output')
        os.makedirs(self.out)
        self.logpath = os.path.join(self.tmp.name, 'log.log')
        self._logfile, log.logfile = log.logfile, self.logpath
        log.setup_logger(True)

    def tearDown(self):
        shell.runcmd = self._runcmd
        for h in list(log.logger.handlers):
            h.close()
            log.logger.removeHandler(h)
        log.logfile = self._logfile
        self.tmp.cleanup()

    def rows(self, *specs):
        rows = [Row(i + 2, ip, host, name) for i, (ip, host, name) in enumerate(specs)]
        check_csv(rows)
        resolve(self.m, rows)
        check_gaia_names(rows)
        return rows

    def prepared(self, *specs, **kw):
        rows = self.rows(*specs)
        ctx = make_ctx(self.m, apply=True, outdir=self.out, **kw)
        for r in rows:
            if not r.status:
                steps.preflight(ctx, r)
        return ctx, rows

    def apply(self, *specs, **kw):
        ctx, rows = self.prepared(*specs, **kw)
        for unit in steps.build_units(rows):
            steps.process_unit(ctx, unit)
        return ctx, rows

    def logtext(self):
        for h in log.logger.handlers:
            h.flush()
        with open(self.logpath, encoding='utf-8') as f:
            return f.read()

    def writes(self):
        return [w[0] for w in self.m.writes]


class TestFuncs(unittest.TestCase):

    def test_names(self):
        self.assertEqual(hostname_error('gw-1'), '')
        for bad in ('', '-gw', 'gw-', 'gw_1', 'a.b', 'x' * 64, '123', 'gw 1'):
            self.assertNotEqual(hostname_error(bad), '', bad)
        self.assertEqual(object_name_error('gw1.site_a-b'), '')
        for bad in ('', 'gw 1', 'a,b', 'CN=x', '_gw', 'Any', 'x' * 101):
            self.assertNotEqual(object_name_error(bad), '', bad)

    def test_dn(self):
        self.assertEqual(dn_cn('CN=GW1,O=mgmt.example.com.5kq2xa'), 'GW1')
        self.assertEqual(dn_cn('cn=cp_mgmt,o=x'), 'cp_mgmt')
        self.assertEqual(dn_cn(''), '')
        self.assertEqual(dn_with_cn('CN=GW1,O=R1.x', 'gw9'), 'CN=gw9,O=R1.x')
        self.assertEqual(version_tuple('R82.10'), (82, 10))
        self.assertIsNone(version_tuple('Gaia'))

    def test_poll(self):
        c, n = FakeClock(), [0]

        def check():
            n[0] += 1
            return n[0] == 3
        self.assertTrue(poll(check, 100, 5, c))
        self.assertEqual(c.t, 10)
        self.assertFalse(poll(lambda: False, 12, 5, FakeClock()))


class TestParsers(unittest.TestCase):

    def test_gateway_outputs(self):
        self.assertEqual(parse_hostname('GW1\n\n'), 'GW1')
        self.assertEqual(parse_sic_state('\nTrust State: Trust established\n\n'), 'Trust established')
        self.assertEqual(parse_fw_policy(FW_STAT.format('branch-policy')), 'branch-policy')
        self.assertEqual(parse_fw_policy('HOST POLICY DATE\n'), '')
        self.assertEqual(parse_fw_policy('localhost  InitialPolicy  1Jan2026 10:00:00 : x'), 'InitialPolicy')

    def test_ha(self):
        out = ('1 (local)  198.51.100.1      0%              STANDBY        CXL1\n'
               '2          198.51.100.2      100%            ACTIVE         CXL2\n')
        self.assertEqual(parse_ha(out), ('STANDBY', ['STANDBY', 'ACTIVE']))
        self.assertEqual(parse_ha('HA module not started.\n\nThis gateway not configured as cluster'), ('', []))

    def test_default_otp(self):
        import config
        self.assertEqual(config.sic_otp, '')
        one, two = steps.Ctx(None).new_otp(), steps.Ctx(None).new_otp()
        self.assertRegex(one, r'^[0-9a-f]{16}$')                 # random, letters and digits only
        self.assertNotEqual(one, two)
        with unittest.mock.patch.object(steps, 'sic_otp', 'fixed123'):
            self.assertEqual(steps.Ctx(None).new_otp(), 'fixed123')

    def test_install_policy_gets_install_timeout(self):
        """mgmt_cli install-policy waits for the install; a retry took over 120 s (cmd_timeout) and was
        killed although it succeeded. install-policy and publish get install_timeout."""
        import api
        seen = []

        def run(argv, **kw):
            seen.append((argv[1], kw['timeout']))
            return unittest.mock.Mock(returncode=0, stdout='{}', stderr='')
        with unittest.mock.patch.object(api.subprocess, 'run', run):
            for cmd in ('install-policy', 'publish', 'show-task', 'set-simple-gateway'):
                api.Api(session='/tmp/x.sid').call(cmd, {})
        import config
        self.assertEqual(dict(seen), {'install-policy': max(config.install_timeout, config.cmd_timeout),
                                      'publish': max(config.install_timeout, config.cmd_timeout),
                                      'show-task': config.cmd_timeout, 'set-simple-gateway': config.cmd_timeout})

    def test_task_messages_reads_comments_and_stage_errors(self):
        from api import task_messages
        task = {'status': 'failed', 'comments': 'Installation failed on gw1',
                'task-details': [{'stagesInfo': [{'messages': [{'type': 'warn', 'message': 'just a warning'},
                                                              {'type': 'err', 'message': 'Access Policy installation is required.'}]}]}]}
        text = task_messages(task)
        self.assertIn('Installation failed on gw1', text)
        self.assertIn('Access Policy installation is required.', text)
        self.assertNotIn('just a warning', text)

    def test_set_hostname_case_only_uses_temp_name(self):
        sh = FakeShell()
        sh.add('203.0.113.1', 'GW1')
        with unittest.mock.patch.object(shell, 'runcmd', sh.runcmd):
            Gateway('203.0.113.1').set_hostname('gw1', 'GW1')
            self.assertEqual(sh.gateways['203.0.113.1']['hostname'], 'gw1')
            self.assertTrue(any('gw1-tmp' in c for c in sh.log))

    def test_script_redaction(self):
        real, saved = sic_script('/var/tmp/x/status', OTP), sic_script('/var/tmp/x/status', None)
        self.assertIn(f'cp_conf sic init {OTP} norestart', real)
        self.assertNotIn(OTP, saved)
        self.assertIn('norestart', saved)
        for word in ('cpstop', 'cpstart', 'cprestart', 'cpconfig', 'sic_reset', 'reboot'):
            self.assertNotIn(word, real)


class TestInputs(unittest.TestCase):

    def write(self, text, bom=False):
        f = tempfile.NamedTemporaryFile('w', suffix='.csv', delete=False, encoding='utf-8-sig' if bom else 'utf-8')
        f.write(text)
        f.close()
        self.addCleanup(os.remove, f.name)
        return f.name

    def test_read(self):
        rows = read_rows(self.write('ip address , SIC NAME,gaia name\n\n 192.0.2.245 , gw1 , gw1h \n', bom=True))
        self.assertEqual([(r.ip, r.gaia_name, r.sic_name, r.line) for r in rows], [('192.0.2.245', 'gw1h', 'gw1', 3)])

    def test_bad_files(self):
        with self.assertRaises(InputError):
            read_rows(self.write('IP,Name\n1.1.1.1,a\n'))
        with self.assertRaises(InputError):
            read_rows(self.write('IP Address,Gaia Name,SIC Name\n'))
        with self.assertRaises(InputError):
            read_rows('/nonexistent/x.csv')

    def test_checks(self):
        rows = [Row(2, '203.0.113.1', 'a', 'a'), Row(3, '203.0.113.1', 'b', 'b'), Row(4, 'nope', 'c', 'c'),
                Row(5, '203.0.113.5', 'd', 'A'), Row(6, '203.0.113.6', 'e', 'a'), Row(7, '203.0.113.7', 'bad name', 'ok')]
        check_csv(rows)
        self.assertEqual([r.status for r in rows], ['invalid'] * 3 + ['invalid', 'invalid', ''])
        self.assertIn('duplicate IP', rows[0].message)
        self.assertIn('not an IPv4', rows[2].message)
        check_gaia_names(rows)
        self.assertIn('Gaia hostname', rows[5].message)


class TestResolve(LabTest):

    def test_member_with_ipv6_breaks_full_listing(self):
        """R82.10: the full listing fails once a member has an IPv6 interface; the objects are read one by one
        and the members come from their cluster."""
        self.m.member_ipv6 = True
        rows = self.rows(('192.0.2.245', 'gw1', 'gw1'), ('192.0.2.247', 'cxl1', 'cxl1'), ('192.0.2.246', 'x', 'cxl'))
        self.assertEqual([(r.kind, r.obj_name, r.status) for r in rows],
                         [('gateway', 'GW1', ''), ('cluster member', 'CXL1', ''), ('cluster', 'CXL', '')])
        self.assertEqual(rows[1].cluster, 'CXL')
        self.assertEqual(rows[1].uid, 'uid-CXL1')
        self.assertEqual(rows[1].policy_package, 'branch-policy')
        self.assertTrue(any(c == 'show-simple-cluster' for c, b in self.m.calls))

    def test_kinds(self):
        self.m.add('vsx1', '10.0.0.9', 'CpmiVsxNetobj')
        self.m.add('old', '10.0.0.8', 'simple-gateway', version='R80.40')
        rows = self.rows(('192.0.2.245', 'gw1', 'gw1'), ('192.0.2.247', 'cxl1', 'cxl1'),
                         ('192.0.2.246', 'x', 'cxl'), ('10.9.9.9', 'n', 'n'), ('10.0.0.9', 'v', 'v'),
                         ('10.0.0.8', 'o', 'o'))
        self.assertEqual([r.kind for r in rows][:3], ['gateway', 'cluster member', 'cluster'])
        self.assertEqual(rows[1].cluster, 'CXL')
        self.assertEqual(rows[0].policy_package, 'branch-policy')
        self.assertTrue(any('VPN' in w for w in rows[0].warnings))
        self.assertEqual(rows[3].status, 'not found')
        self.assertEqual(rows[4].status, 'skipped')
        self.assertIn('VSX', rows[4].message)
        self.assertEqual(rows[5].status, 'skipped')
        self.assertIn('R81.20', rows[5].message)
        self.assertEqual(rows[2].status, '')        # the Gaia Name of a cluster row is not checked


class TestPreview(LabTest):

    def test_preview_changes_nothing(self):
        ctx, rows = self.prepared(('192.0.2.245', 'gw1', 'gw1'), ('192.0.2.246', 'ignored', 'cxlnew'))
        self.assertEqual([r.status for r in rows], ['would change'] * 2)
        self.assertIn('set hostname GW1 -> gw1', rows[0].message)
        self.assertIn('reset SIC', rows[0].message)
        self.assertEqual(rows[0].new_sic_dn, DN.format('gw1'))
        self.assertEqual(rows[0].policy_package, 'branch-policy')
        self.assertEqual(rows[1].changes, ['object name'])
        self.assertEqual(self.m.writes, [])
        self.assertEqual(self.sh.puts, [])
        self.assertEqual(self.sh.gateways['192.0.2.245']['hostname'], 'GW1')
        self.assertFalse([c for c in self.sh.log if 'clish' in c or 'putfile' in c])

    def test_no_change(self):
        ctx, rows = self.prepared(('192.0.2.245', 'GW1', 'GW1'))
        self.assertEqual(rows[0].status, 'no change')

    def test_cprid_down(self):
        self.sh.gateways['192.0.2.245']['sic'] = 'Uninitialized'
        rows = self.rows(('192.0.2.245', 'gw1', 'gw1'))
        with self.assertRaises(steps.StepError) as cm:
            steps.preflight(make_ctx(self.m), rows[0])
        self.assertIn('NULL BUF', str(cm.exception))

    def test_collision(self):
        self.m.extra.append({'uid': 'other', 'name': 'gw1', 'type': 'host'})
        rows = self.rows(('192.0.2.245', 'gw1', 'gw1'))
        with self.assertRaises(steps.StepError) as cm:
            steps.preflight(make_ctx(self.m), rows[0])
        self.assertIn('already exists', str(cm.exception))

    def test_unhealthy_sic_blocks(self):
        self.m.sic['GW1']['state'] = 'no response'
        rows = self.rows(('192.0.2.245', 'gw1', 'gw1'))
        with self.assertRaises(steps.StepError) as cm:
            steps.preflight(make_ctx(self.m), rows[0])
        self.assertIn('not communicating', str(cm.exception))

    def test_limit(self):
        ctx, rows = self.prepared(('192.0.2.245', 'gw1', 'gw1'), ('192.0.2.246', 'x', 'cxlnew'))
        steps.apply_limit(rows, 1)
        self.assertEqual([r.status for r in rows], ['would change', 'over limit'])


class TestApplyGateway(LabTest):

    def test_full_rename(self):
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        r = rows[0]
        self.assertEqual(r.status, 'renamed', r.message)
        g = self.sh.gateways['192.0.2.245']
        self.assertEqual(g['hostname'], 'gw1')
        self.assertEqual(self.m.entry('gw1')['ipv4-address'], '192.0.2.245')
        self.assertEqual(r.new_sic_dn, DN.format('gw1'))
        # order: rename, reset-sic, one-time password, install
        self.assertEqual(self.writes(), ['set-simple-gateway', 'reset-sic', 'set-simple-gateway', 'install-policy',
                                          'install-policy'])       # access, then threat prevention
        self.assertEqual(self.m.installs, [{'policy-package': 'branch-policy', 'targets.1': 'gw1', 'access': True,
                                            'threat-prevention': False},
                                           {'policy-package': 'branch-policy', 'targets.1': 'gw1', 'access': False,
                                            'threat-prevention': True}])
        self.assertTrue(r.policy_install.startswith('succeeded'))
        self.assertEqual(len(self.sh.detached), 1)
        self.assertIn(f'cp_conf sic init {OTP} norestart', self.sh.detached[0])
        self.assertEqual(r.otp_dir, '')                        # removed after verification
        self.assertTrue(any('rm -rf' in c for c in self.sh.log))
        for word in ('cpstop', 'cpstart', 'cprestart', 'cpconfig', 'sic_reset', 'reboot'):
            self.assertFalse([c for c in self.sh.log if word in c], word)

    def test_otp_never_in_log_or_files(self):
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        from output import write_changes, write_failures, write_scripts, write_summary
        from report import write_html
        write_summary(self.out, rows)
        write_changes(self.out, rows, True)
        write_failures(self.out, rows)
        write_scripts(self.out, rows)
        write_html(os.path.join(self.out, 'report.html'), rows, 'apply', 'srv', 0)
        self.assertNotIn(OTP, self.logtext())
        names = os.listdir(self.out)
        self.assertIn('192.0.2.245_GW1.sh', names)
        for n in names:
            with open(os.path.join(self.out, n), encoding='utf-8') as f:
                self.assertNotIn(OTP, f.read(), n)

    def test_no_install(self):
        ctx, rows = self.prepared(('192.0.2.245', 'gw1', 'gw1'))
        ctx.install = False
        for u in steps.build_units(rows):
            steps.process_unit(ctx, u)
        self.assertEqual(rows[0].status, 'renamed')
        self.assertEqual(rows[0].policy_install, 'skipped (--no-install)')
        self.assertEqual(self.m.installs, [])

    def test_hostname_only(self):
        self.m.sic['GW1']['dn'] = DN.format('gw1')       # CN already right
        self.m.entry('GW1')['name'] = 'gw1'
        self.m.sic['gw1'] = self.m.sic.pop('GW1')
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        self.assertEqual(rows[0].status, 'renamed', rows[0].message)
        self.assertEqual(self.writes(), ['install-policy'] * 2)
        self.assertEqual(self.sh.detached, [])

    def test_otp_retry(self):
        self.m.fail_otp = 2
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        self.assertEqual(rows[0].status, 'renamed', rows[0].message)

    def test_otp_refused(self):
        self.m.fail_otp = 99
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        r = rows[0]
        self.assertEqual(r.status, 'partial')
        self.assertIn('refused 3 times', r.message)
        self.assertEqual(self.m.installs, [])
        self.assertNotIn(OTP, r.message)
        self.assertTrue(any('still on the gateway' in w for w in r.warnings))

    def test_hostname_failure_stops_before_management(self):
        self.sh.hostname_fail.add('gw1')
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        self.assertEqual(rows[0].status, 'failed')
        self.assertIn('after set hostname', rows[0].message)       # (GW1 -> gw1 goes through gw1-tmp)
        self.assertEqual(self.m.writes, [])

    def test_policy_changed_is_loud(self):
        self.sh.gateways['192.0.2.245']['after_reset_policy'] = 'InitialPolicy'
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        self.assertEqual(rows[0].status, 'partial')
        self.assertIn('POLICY CHANGED', rows[0].message)
        self.assertEqual(self.m.installs, [])

    def test_sic_never_comes_back(self):
        self.m.otp = lambda name, otp: None                   # the set is accepted, trust never forms
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        self.assertEqual(rows[0].status, 'partial')
        self.assertIn('uninitialized', rows[0].message)

    def test_install_failure(self):
        self.m.install_status = 'failed'
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        self.assertEqual(rows[0].status, 'partial')
        self.assertIn('policy install failed', rows[0].message)

    def test_install_retried_once(self):
        self.m.fail_installs = 1                              # lab: the first install after the SIC reset failed
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        self.assertEqual(rows[0].status, 'renamed', rows[0].message)
        self.assertEqual(len(self.m.installs), 3)             # access (failed, repeated), threat prevention

    def test_sic_name_fix(self):
        self.m.dn_follows = False                             # the DN keeps the old CN
        calls = {'n': 0}
        real = self.m.otp

        def otp(name, o):
            calls['n'] += 1
            real(name, o)
            if calls['n'] == 2:                               # second cycle: the dbedit rewrote the DN
                self.m.sic[name]['dn'] = DN.format('gw1')
        self.m.otp = otp
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'), sic_name_fix=True)
        self.assertEqual(rows[0].status, 'renamed', rows[0].message)
        self.assertEqual(len(self.sh.dbedits), 1)
        self.assertIn('modify network_objects gw1 sic_name "CN=gw1,O=mgmt.example.com.5kq2xa"', self.sh.dbedits[0])
        self.assertEqual(len(self.sh.detached), 2)

    def test_sic_name_fix_off(self):
        self.m.dn_follows = False
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'), sic_name_fix=False)
        self.assertEqual(rows[0].status, 'partial')
        self.assertIn('sic_name_fix is off', rows[0].message)
        self.assertEqual(self.sh.dbedits, [])


class TestApplyCluster(LabTest):

    SPEC = (('192.0.2.248', 'cxl2n', 'cxl2n'), ('192.0.2.247', 'cxl1n', 'cxl1n'), ('192.0.2.246', 'x', 'cxln'))

    def test_standby_first_and_one_install(self):
        ctx, rows = self.apply(*self.SPEC)
        self.assertEqual([r.status for r in rows], ['renamed'] * 3, [r.message for r in rows])
        calls = [(c, b.get('name'), b.get('members.update.1.name')) for c, b in self.m.writes]
        first_reset = next(i for i, c in enumerate(calls) if c[0] == 'reset-sic')
        self.assertEqual(calls[first_reset][1], 'cxl1n')       # STANDBY CXL1 first
        resets = [c[1] for c in calls if c[0] == 'reset-sic']
        self.assertEqual(resets, ['cxl1n', 'cxl2n'])
        self.assertEqual(len(self.m.installs), 2)               # access + threat prevention, one target
        self.assertEqual({i['targets.1'] for i in self.m.installs}, {'cxln'})
        self.assertEqual(self.writes()[-1], 'install-policy')
        self.assertEqual(self.m.entry('cxln')['name'], 'cxln')
        self.assertIn(('set-simple-cluster', 'CXL', 'CXL1'), calls)   # member rename through the cluster object

    def test_cluster_validation_warning_does_not_block_otp(self):
        self.m.vip_clash = True
        ctx, rows = self.apply(*self.SPEC)
        self.assertEqual([r.status for r in rows], ['renamed'] * 3, [r.message for r in rows])

    def test_member_failure_stops_the_cluster(self):
        self.m.fail_otp = 99
        ctx, rows = self.apply(*self.SPEC)
        by_ip = {r.ip: r for r in rows}
        self.assertEqual(by_ip['192.0.2.247'].status, 'partial')
        self.assertEqual(by_ip['192.0.2.248'].status, 'skipped')
        self.assertEqual(by_ip['192.0.2.246'].status, 'skipped')
        self.assertEqual(self.m.installs, [])
        self.assertEqual(self.sh.gateways['192.0.2.248']['hostname'], 'CXL2')

    def test_unhealthy_cluster_after_member_stops_the_cluster(self):
        orig = self.sh.ha_text
        self.sh.ha_text = lambda g: orig(g).replace('ACTIVE', 'DOWN')      # nobody ACTIVE, a member DOWN
        ctx, rows = self.apply(*self.SPEC)
        by_ip = {r.ip: r for r in rows}
        self.assertEqual(by_ip['192.0.2.247'].status, 'partial')
        self.assertIn('cluster is not healthy', by_ip['192.0.2.247'].message)
        self.assertEqual(by_ip['192.0.2.248'].status, 'skipped')
        self.assertEqual(self.sh.gateways['192.0.2.248']['hostname'], 'CXL2')

    def test_vip_only(self):
        ctx, rows = self.apply(('192.0.2.246', 'x', 'cxln'))
        self.assertEqual(rows[0].status, 'renamed', rows[0].message)
        self.assertEqual(self.writes(), ['set-simple-cluster'] + ['install-policy'] * 2)
        self.assertEqual(self.sh.puts, [])
        self.assertEqual([c for c in self.sh.log if 'clish' in c], [])

    def test_dbedit_method(self):
        ctx, rows = self.apply(('192.0.2.247', 'cxl1n', 'cxl1n'), member_rename_method='dbedit')
        self.assertIn('rename network_objects CXL1 cxl1n', self.sh.dbedits[0])
        self.assertNotIn(('set-simple-cluster', {'name': 'CXL', 'members.update.1.name': 'CXL1',
                          'members.update.1.new-name': 'cxl1n'}), self.m.writes)


class FakeSMTP:
    sent, size = [], ''

    def __init__(self, server, timeout=None):
        self.esmtp_features = {'size': FakeSMTP.size}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def ehlo(self):
        pass

    def send_message(self, msg):
        FakeSMTP.sent.append(msg)
        return {}


class TestMailAndRun(LabTest):

    def setUp(self):
        super().setUp()
        self._smtp, mail_module.ProgressSMTP = mail_module.ProgressSMTP, FakeSMTP
        self._to, self._srv = mail_module.mail_to, mail_module.mail_server
        mail_module.mail_to, mail_module.mail_server = ['team@example.com'], 'smtp.example.com'
        FakeSMTP.sent, FakeSMTP.size = [], ''
        import args as args_module
        self._args = args_module, args_module.mail_to, args_module.mail_server
        args_module.mail_to, args_module.mail_server = ['team@example.com'], 'smtp.example.com'

    def tearDown(self):
        self._args[0].mail_to, self._args[0].mail_server = self._args[1], self._args[2]
        mail_module.ProgressSMTP = self._smtp
        mail_module.mail_to, mail_module.mail_server = self._to, self._srv
        super().tearDown()

    def csv_file(self, text):
        p = os.path.join(self.tmp.name, 'in.csv')
        with open(p, 'w', newline='') as f:
            f.write(text)
        return p

    def run_main(self, argv):
        import rename
        real_api, rename.Api = rename.Api, lambda: self.m
        real_sleep, steps.Clock = steps.Clock, FakeClock
        try:
            args = __import__('args').parse_args(argv + ['-o', self.out])
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = rename.run(args)
        finally:
            rename.Api, steps.Clock = real_api, real_sleep
        return code, out.getvalue()

    def test_preview_run(self):
        p = self.csv_file('IP Address,Gaia Name,SIC Name\n192.0.2.245, gw1, gw1\n192.0.2.246,x,cxln\n')
        code, out = self.run_main(['-f', p])
        self.assertEqual(code, 0, out)
        self.assertIn('preview: 2 row(s): 2 would change; mail sent', out)
        self.assertEqual(self.m.writes, [])
        msg = FakeSMTP.sent[0]
        self.assertEqual(msg['Subject'], 'Check Point | rename | preview')
        self.assertEqual([a.get_filename()[:7] for a in msg.iter_attachments()], ['rename_'])
        self.assertIn('192.0.2.245', msg.get_body(('plain',)).get_content())
        names = os.listdir(self.out)
        for n in ('report.html', 'summary.csv', 'changes.json', 'failures.json'):
            self.assertIn(n, names)
        with open(os.path.join(self.out, 'summary.csv'), newline='') as f:
            got = list(csv.DictReader(f))
        self.assertEqual(got[0]['old_hostname'], 'GW1')
        self.assertEqual(got[0]['new_hostname'], 'gw1')
        self.assertEqual(got[0]['status'], 'would change')
        self.assertEqual(load_json(os.path.join(self.out, 'failures.json')), [])

    def test_apply_run_with_failures_exits_2(self):
        p = self.csv_file('IP Address,Gaia Name,SIC Name\n192.0.2.245,gw1,gw1\n10.9.9.9,a,a\n')
        code, out = self.run_main(['-f', p, '-x', '-ne'])
        self.assertEqual(code, 2)
        self.assertIn('1 not found', out)
        self.assertIn('1 renamed', out)
        self.assertEqual(FakeSMTP.sent, [])
        fails = load_json(os.path.join(self.out, 'failures.json'))
        self.assertEqual([f['ip'] for f in fails], ['10.9.9.9'])

    def test_apply_subject_and_mail_failure(self):
        class Boom(FakeSMTP):
            def send_message(self, msg):
                raise OSError('relay down')
        mail_module.ProgressSMTP = Boom
        p = self.csv_file('IP Address,Gaia Name,SIC Name\n192.0.2.245,gw1,gw1\n')
        code, out = self.run_main(['-f', p, '-x'])
        self.assertEqual(code, 2)
        self.assertIn('mail NOT sent', out)

    def test_mail_too_big_without_zip(self):
        FakeSMTP.size = '1000'
        p = self.csv_file('IP Address,Gaia Name,SIC Name\n192.0.2.245,gw1,gw1\n')
        self.run_main(['-f', p])
        msg = FakeSMTP.sent[0]
        self.assertEqual(list(msg.iter_attachments()), [])
        self.assertIn('not attached', msg.get_body(('plain',)).get_content())

    def test_apply_mail_has_no_otp(self):
        p = self.csv_file('IP Address,Gaia Name,SIC Name\n192.0.2.245,gw1,gw1\n')
        orig = steps.Ctx.__init__

        def init(self_, *a, **kw):
            orig(self_, *a, **dict(kw, new_otp=lambda: OTP))
        steps.Ctx.__init__ = init
        try:
            self.run_main(['-f', p, '-x'])
        finally:
            steps.Ctx.__init__ = orig
        msg = FakeSMTP.sent[0]
        self.assertEqual(msg['Subject'], 'Check Point | rename | changes made')
        self.assertNotIn(OTP, msg.as_string())
        self.assertNotIn(OTP, self.logtext())


class TestArgs(unittest.TestCase):

    def csv_path(self):
        f = tempfile.NamedTemporaryFile('w', suffix='.csv', delete=False)
        f.close()
        self.addCleanup(os.remove, f.name)
        return f.name

    def test_defaults_are_preview(self):
        import args
        a = args.parse_args(['-f', self.csv_path(), '-ne'])
        self.assertFalse(a.apply)
        self.assertFalse(a.email)
        self.assertEqual(a.limit, 0)
        a = args.parse_args(['-f', self.csv_path(), '-ne', '-x', '-l', '2', '--no-install', '-d'])
        self.assertTrue(a.apply and a.no_install and a.debug)
        self.assertEqual(a.limit, 2)

    def test_default_local_csv(self):
        import args
        p = self.csv_path()
        old = args.csv_file
        try:
            args.csv_file = p
            a = args.parse_args(['-ne'])
            self.assertEqual(a.file, p)
        finally:
            args.csv_file = old

    def test_errors(self):
        import args
        with contextlib.redirect_stderr(io.StringIO()):
            old_csv = args.csv_file
            try:
                args.csv_file = '/nonexistent_default.csv'
                with self.assertRaises(SystemExit):
                    args.parse_args(['-ne'])                   # missing default local CSV
            finally:
                args.csv_file = old_csv
            with self.assertRaises(SystemExit):
                args.parse_args(['-f', '/nonexistent.csv', '-ne'])
            old = args.mail_to, args.mail_server
            try:
                args.mail_to, args.mail_server = [], ''
                with self.assertRaises(SystemExit):
                    args.parse_args(['-f', self.csv_path()])   # mail on, nothing configured
            finally:
                args.mail_to, args.mail_server = old


class TestLock(unittest.TestCase):

    @unittest.skipIf(sys.platform == 'win32', 'flock is not available on Windows')
    def test_second_lock_refused(self):
        import rename
        path = os.path.join(tempfile.gettempdir(), 'rename_test.lock')
        first = rename.take_lock(path)
        try:
            with self.assertRaises(rename.LockBusy):
                rename.take_lock(path)
        finally:
            first.close()


class TestReviewAdditions(LabTest):
    """Order of operations across gateway and management, failure records, OTP in tracebacks, -l, preview guard."""

    def record_events(self):
        events = []
        real_call, real_run = self.m.call, self.sh.runcmd

        def call(cmd, body=None):
            events.append(('api', cmd, dict(body or {})))
            return real_call(cmd, body)

        def run(cmd, timeout=120, check=True):
            if 'dbedit' in cmd:
                events.append(('dbedit', cmd, {}))
            else:
                argv = shlex.split([x for x in cmd.splitlines() if 'cprid_util' in x][0])
                events.append(('gw', 'putfile' if 'putfile' in argv else argv[-1][len(CPENV):], {}))
            return real_run(cmd, timeout, check)
        self.m.call, self.sh.runcmd = call, run
        shell.runcmd = run
        return events

    def test_gateway_script_before_management_reset(self):
        events = self.record_events()
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        self.assertEqual(rows[0].status, 'renamed', rows[0].message)

        def idx(pred):
            return next(i for i, e in enumerate(events) if pred(e))
        hostname = idx(lambda e: e[0] == 'gw' and e[1].startswith('clish -sc'))
        rename = idx(lambda e: e[1] == 'set-simple-gateway' and 'new-name' in e[2])
        put = idx(lambda e: e[1] == 'putfile')
        start = idx(lambda e: e[0] == 'gw' and e[1].startswith('setsid nohup'))
        reset = idx(lambda e: e[1] == 'reset-sic')
        otp = idx(lambda e: e[1] == 'set-simple-gateway' and 'one-time-password' in e[2])
        status = idx(lambda e: e[1] == 'test-sic-status' and e[2].get('name') == 'gw1' and events.index(e) > otp)
        cleanup = idx(lambda e: e[0] == 'gw' and e[1].startswith('rm -rf'))
        install = idx(lambda e: e[1] == 'install-policy')
        self.assertLess(hostname, rename)
        self.assertLess(rename, put)
        self.assertLess(put, start)
        self.assertLess(start, reset)           # the gateway side is started BEFORE the management reset-sic
        self.assertLess(reset, otp)
        self.assertLess(otp, status)
        self.assertLess(status, cleanup)
        self.assertLess(cleanup, install)

    def test_cluster_standby_member_fully_done_before_active(self):
        events = self.record_events()
        self.apply(*TestApplyCluster.SPEC)
        resets = [i for i, e in enumerate(events) if e[1] == 'reset-sic']
        installs = [i for i, e in enumerate(events) if e[1] == 'install-policy']
        self.assertEqual(len(resets), 2)
        self.assertEqual(len(installs), 2)
        # the second member's hostname change comes only after the first member's last verification step
        second_host = [i for i, e in enumerate(events) if e[0] == 'gw' and e[1].startswith('clish -sc')][1]
        first_cleanup = next(i for i, e in enumerate(events) if e[0] == 'gw' and e[1].startswith('rm -rf'))
        self.assertLess(first_cleanup, second_host)
        self.assertGreater(installs[0], resets[1])

    def test_failed_row_records_completed_steps(self):
        self.m.fail_otp = 99
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        from output import write_failures
        path = write_failures(self.out, rows)
        rec = load_json(path)[0]
        self.assertEqual(rec['status'], 'partial')
        done = ' | '.join(rec['steps_done'])
        for word in ('GW1 -> gw1', 'object GW1 -> gw1', 'CPD restarted', 'reset-sic'):
            self.assertIn(word, done)
        self.assertNotIn('one-time password set', done)
        self.assertNotIn(OTP, json.dumps(rec))

    def test_otp_masked_in_traceback(self):
        log.register_secret(OTP)
        try:
            raise RuntimeError(f'command failed: mgmt_cli set-simple-gateway one-time-password {OTP}')
        except RuntimeError:
            log.logger.exception('[test] boom')
        self.assertNotIn(OTP, self.logtext())
        self.assertIn('<OTP>', self.logtext())

    def test_process_unit_refuses_in_preview(self):
        ctx, rows = self.prepared(('192.0.2.245', 'gw1', 'gw1'))
        ctx.apply = False
        with self.assertRaises(RuntimeError):
            steps.process_unit(ctx, rows)
        self.assertEqual(self.m.writes, [])
        self.assertEqual(self.sh.puts, [])

    def test_names_with_trailing_newline_rejected(self):
        self.assertNotEqual(hostname_error('gw1\n'), '')
        self.assertNotEqual(object_name_error('gw1\n'), '')

    def test_dbedit_refuses_unsafe_names(self):
        row = Row(2, '192.0.2.247', 'a', 'b')
        row.obj_name, row.cluster, row.kind = 'CXL 1"; x', 'CXL', 'cluster member'
        ctx = make_ctx(self.m, apply=True, outdir=self.out, member_rename_method='dbedit')
        with self.assertRaises(steps.StepError):
            steps.rename_member_dbedit(ctx, row)
        self.assertEqual(self.sh.dbedits, [])

    def test_prepare_keeps_foreign_files(self):
        from output import prepare
        keep = [os.path.join(self.out, n) for n in ('renames.csv', 'notes.txt', 'other.json', 'backup.sh')]
        drop = [os.path.join(self.out, n) for n in ('summary.csv', 'report.html', '192.0.2.245_GW1.sh', 'rename_1.zip')]
        for p in keep + drop:
            open(p, 'w').close()
        prepare(self.out)
        self.assertTrue(all(os.path.exists(p) for p in keep))
        self.assertFalse(any(os.path.exists(p) for p in drop))


class TestIkeCert(LabTest):
    """The ICA (IKE / VPN) certificate of a renamed gateway / cluster object (lab: SmartConsole's Renew keeps the old
    DN, so the tool renews it with CN=<new name> VPN Certificate and the policy install takes it to the gateway)."""

    def lab_state(self):
        """GW1 as seen in the lab: hostname, object and SIC already gw1, the IKE certificate still CN=GW1."""
        self.sh.gateways['192.0.2.245']['hostname'] = 'gw1'
        self.m.rename('GW1', 'gw1')
        self.m.sic['gw1']['dn'] = DN.format('gw1')
        return self.m.add_cert('gw1', 'CN=GW1 VPN Certificate,O=mgmt.example.com.5kq2xa')

    def test_preview_cert_only(self):
        self.lab_state()
        ctx, rows = self.prepared(('192.0.2.245', 'gw1', 'gw1'))
        r = rows[0]
        self.assertEqual(r.status, 'would change', r.message)
        self.assertEqual(r.changes, ['IKE certificate'])
        self.assertIn('renew IKE certificate defaultCert (CN=GW1 VPN Certificate -> CN=gw1 VPN Certificate', r.message)
        self.assertEqual(r.new_ike_dn, 'CN=gw1 VPN Certificate,O=mgmt.example.com.5kq2xa')
        self.assertEqual(self.m.writes, [])

    def publishes_between(self, first, second):
        cmds = [c for c, b in self.m.calls]
        return cmds[cmds.index(first):cmds.index(second, cmds.index(first) + 1)].count('publish')

    def test_apply_cert_only_case_change_publishes_removal_first(self):
        cert = self.lab_state()
        old_pem = cert['base64-certificate']
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        r = rows[0]
        self.assertEqual(r.status, 'renamed', r.message)
        self.assertEqual(self.writes(), ['set-simple-gateway', 'set-simple-gateway', 'install-policy', 'install-policy'])
        remove, add = [b for c, b in self.m.writes if c == 'set-simple-gateway']
        self.assertEqual(remove, {'name': 'gw1', 'vpn-settings.certificates.remove': 'defaultCert', 'ignore-warnings': True})
        self.assertEqual(add, {'name': 'gw1', 'vpn-settings.certificates.add.name': 'defaultCert',
                               'vpn-settings.certificates.add.certificate-authority': 'uid-internal_ca',
                               'vpn-settings.certificates.add.stored-at': 'management server',
                               'vpn-settings.certificates.add.enrollment.enrollment-settings.distinguished-name':
                                   'CN=gw1 VPN Certificate',
                               # the old (fake) certificate cannot be decoded: the object's IP, as SmartConsole's has
                               'vpn-settings.certificates.add.enrollment.enrollment-settings.alternate-names.1.name-type':
                                   'ip address',
                               'vpn-settings.certificates.add.enrollment.enrollment-settings.alternate-names.1.value':
                                   '192.0.2.245',
                               'ignore-warnings': True})
        self.assertEqual(self.publishes_between('set-simple-gateway', 'set-simple-gateway'), 1)   # GW1 vs gw1: FWM ignores case
        # the ICA refuses a case variant of a valid DN (sk172610): the old certificate was revoked before the add
        self.assertEqual([(c['subject'], c['status']) for c in self.m.ica],
                         [('CN=GW1 VPN Certificate,O=mgmt.example.com.5kq2xa', 'Revoked'),
                          ('CN=gw1 VPN Certificate,O=mgmt.example.com.5kq2xa', 'Valid')])
        self.assertTrue(any('ICA: revoked CN=GW1 VPN Certificate' in s['what'] for s in r.steps))
        new = self.m.certs['uid-GW1'][0]
        self.assertEqual(new['name'], 'defaultCert')
        self.assertNotEqual(new['base64-certificate'], old_pem)
        self.assertEqual(self.sh.gateways['192.0.2.245']['cert_dns'], ['CN=gw1 VPN Certificate,O=mgmt.example.com.5kq2xa'])
        self.assertIn('new IKE certificate on 192.0.2.245', [s['what'] for s in r.steps])
        self.assertIn('IKE certificate defaultCert', r.message)
        self.assertEqual(self.sh.detached, [])                 # no SIC reset for a certificate alone

    def test_full_rename_renews_after_sic_and_before_install(self):
        self.m.add_cert('GW1')
        events = []
        real = self.m.call

        def call(cmd, body=None):
            events.append(cmd)
            return real(cmd, body)
        self.m.call = call
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        self.assertEqual(rows[0].status, 'renamed', rows[0].message)
        self.assertEqual(self.writes(), ['set-simple-gateway', 'reset-sic', 'set-simple-gateway', 'set-simple-gateway',
                                         'set-simple-gateway', 'install-policy', 'install-policy'])
        self.assertEqual(self.m.removed, ['defaultCert'])
        last_set = max(i for i, e in enumerate(events) if e == 'set-simple-gateway')
        self.assertLess(last_set, events.index('install-policy'))       # the certificate before the install
        self.assertEqual(self.m.certs['uid-GW1'][0]['distinguished-name'], 'CN=gw1 VPN Certificate,O=mgmt.example.com.5kq2xa')

    def test_cluster_cert_renewed_once_and_checked_on_members(self):
        self.m.add_cert('CXL')
        ctx, rows = self.apply(*TestApplyCluster.SPEC)
        self.assertEqual([r.status for r in rows], ['renamed'] * 3, [r.message for r in rows])
        cert_calls = [b for c, b in self.m.writes if c == 'set-simple-cluster' and any('certificates' in k for k in b)]
        self.assertEqual(len(cert_calls), 2)                    # remove + add, one session (the DN really changes)
        self.assertEqual(cert_calls[0]['name'], 'cxln')
        self.assertEqual(cert_calls[1]['vpn-settings.certificates.add.enrollment.enrollment-settings.distinguished-name'],
                         'CN=cxln VPN Certificate')
        self.assertEqual(self.m.certs['uid-CXL'][0]['distinguished-name'], 'CN=cxln VPN Certificate,O=mgmt.example.com.5kq2xa')
        cmds = [c for c, b in self.m.calls]
        i = [n for n, (c, b) in enumerate(self.m.calls) if c == 'set-simple-cluster' and any('certificates' in k for k in b)]
        self.assertEqual(cmds[i[0]:i[1]].count('publish'), 0)
        self.assertEqual(self.writes()[-2:], ['install-policy'] * 2)
        cluster = next(r for r in rows if r.kind == 'cluster')
        self.assertEqual(sorted(cluster.cert_check_ips), ['192.0.2.247', '192.0.2.248'])
        for ip in ('192.0.2.247', '192.0.2.248'):
            self.assertEqual(self.sh.gateways[ip]['cert_dns'], ['CN=cxln VPN Certificate,O=mgmt.example.com.5kq2xa'])
        members = [r for r in rows if r.kind == 'cluster member']
        self.assertTrue(all(not r.ike_certs for r in members))
        self.assertFalse([b for c, b in self.m.calls if c == 'show-simple-gateway' and b['name'].startswith(('CXL1', 'CXL2'))])

    def test_external_and_custom_certs_only_warned(self):
        self.m.add_cert('GW1', 'CN=vpn.example.com,O=Example', ca='DigiCert', ca_type='external-trusted-ca', name='ext')
        self.m.add_cert('GW1', 'CN=my-own-name,O=mgmt.example.com.5kq2xa', name='custom')
        ctx, rows = self.prepared(('192.0.2.245', 'gw1', 'gw1'))
        r = rows[0]
        self.assertEqual(r.ike_certs, [])
        self.assertNotIn('IKE certificate', r.changes)
        self.assertTrue(any('ext' in w and 'DigiCert' in w for w in r.warnings), r.warnings)
        self.assertTrue(any('custom CN' in w for w in r.warnings), r.warnings)

    def test_renew_off_only_warns(self):
        self.lab_state()
        ctx, rows = self.prepared(('192.0.2.245', 'gw1', 'gw1'), ike_cert_renew=False)
        self.assertEqual(rows[0].status, 'no change')
        self.assertTrue(any('ike_cert_renew is off' in w for w in rows[0].warnings))

    def test_cert_already_right(self):
        self.lab_state()['distinguished-name'] = 'CN=gw1 VPN Certificate,O=mgmt.example.com.5kq2xa'
        ctx, rows = self.prepared(('192.0.2.245', 'gw1', 'gw1'))
        self.assertEqual(rows[0].status, 'no change')

    def test_ica_does_not_issue(self):
        self.lab_state()
        self.m.ica_issues = False
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'), cert_wait=5)
        r = rows[0]
        self.assertEqual(r.status, 'partial')
        self.assertIn('has not issued', r.message)
        self.assertEqual(self.m.installs, [])

    def test_add_refused_after_published_removal_is_partial(self):
        self.lab_state()
        self.m.add_fails = True
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        r = rows[0]
        self.assertEqual(r.status, 'partial')                   # the removal was published: something changed
        self.assertIn('gen-pki-cert-req', r.message)
        self.assertIn('removed', ' | '.join(s['what'] for s in r.steps))
        self.assertTrue(any('has NO certificate defaultCert' in w for w in r.warnings), r.warnings)
        self.assertEqual(self.m.installs, [])

    def test_double_ica_dn_is_repaired(self):
        """Lab, first try: the DN was sent whole and the ICA's DN was added once more. The CN is right, the DN is
        not: it is replaced, the removal published first (lab: FWM refused the add in the same session because the
        CN was the same)."""
        double = 'CN=gw1 VPN Certificate,O=mgmt.example.com.5kq2xa,O=mgmt.example.com.5kq2xa'
        self.lab_state()['distinguished-name'] = self.m.ica[0]['subject'] = double
        ctx, rows = self.prepared(('192.0.2.245', 'gw1', 'gw1'))
        self.assertIn('CN=gw1 VPN Certificate,O=mgmt.example.com.5kq2xa,O=mgmt.example.com.5kq2xa -> '
                      'CN=gw1 VPN Certificate,O=mgmt.example.com.5kq2xa', rows[0].message)
        for u in steps.build_units(rows):
            steps.process_unit(ctx, u)
        self.assertEqual(rows[0].status, 'renamed', rows[0].message)
        self.assertEqual(self.m.certs['uid-GW1'][0]['distinguished-name'], 'CN=gw1 VPN Certificate,O=mgmt.example.com.5kq2xa')
        idx = [n for n, (c, b) in enumerate(self.m.calls) if c == 'set-simple-gateway' and any('certificates' in k for k in b)]
        self.assertEqual([c for c, b in self.m.calls[idx[0]:idx[1]]].count('publish'), 1)

    def test_ica_dn_unreadable_falls_back_to_the_certificate(self):
        self.lab_state()
        self.m.c_show_generic_object = lambda b: (_ for _ in ()).throw(ApiError('show-generic-object: denied'))
        ctx, rows = self.prepared(('192.0.2.245', 'gw1', 'gw1'))
        self.assertEqual(rows[0].new_ike_dn, 'CN=gw1 VPN Certificate,O=mgmt.example.com.5kq2xa')

    def test_real_rename_replaces_in_one_session(self):
        self.m.add_cert('GW1')
        ctx, rows = self.apply(('192.0.2.245', 'fw-nyc-01', 'fw-nyc-01'))
        self.assertEqual(rows[0].status, 'renamed', rows[0].message)
        idx = [n for n, (c, b) in enumerate(self.m.calls) if c == 'set-simple-gateway' and any('certificates' in k for k in b)]
        self.assertEqual(len(idx), 2)
        self.assertEqual([c for c, b in self.m.calls[idx[0]:idx[1]]].count('publish'), 0)
        self.assertEqual(self.m.certs['uid-GW1'][0]['distinguished-name'],
                         'CN=fw-nyc-01 VPN Certificate,O=mgmt.example.com.5kq2xa')
        self.assertFalse([c for c in self.sh.log if 'cpca_client' in c])       # nothing revoked for a real rename
        self.assertEqual(self.m.ica[0]['status'], 'Valid')

    def test_ica_case_variant_blocks_a_real_rename_cleanly(self):
        """A valid certificate with the target DN in other letter case (another object may own it): not revoked by
        the tool; the add is refused, the session discarded, nothing changed."""
        self.m.add_cert('GW1')
        self.m.ica.append({'subject': 'CN=FW-NYC-01 VPN Certificate,O=mgmt.example.com.5kq2xa', 'status': 'Valid',
                           'serial': '777'})
        self.m.sic['GW1']['dn'] = DN.format('fw-nyc-01')
        self.m.rename('GW1', 'fw-nyc-01')
        self.sh.gateways['192.0.2.245']['hostname'] = 'fw-nyc-01'
        ctx, rows = self.apply(('192.0.2.245', 'fw-nyc-01', 'fw-nyc-01'))
        r = rows[0]
        self.assertEqual(r.status, 'failed', r.message)
        self.assertIn('sk172610', r.message)
        self.assertEqual(self.m.ica[-1]['status'], 'Valid')
        self.assertFalse([c for c in self.sh.log if 'revoke_cert' in c])
        self.assertEqual(self.m.installs, [])

    def test_cert_sans(self):
        self.assertEqual(steps.cert_sans(CXL_PEM), [['ip address', '192.0.2.246']])
        self.assertEqual(steps.cert_sans(CXL_PEM.replace('\n', '\r\n')), [['ip address', '192.0.2.246']])
        self.assertIsNone(steps.cert_sans('-----BEGIN CERTIFICATE-----\nPEM1\n'))
        self.assertIsNone(steps.cert_sans(''))

    def test_old_certificate_alternate_names_are_kept(self):
        cert = self.m.add_cert('CXL')
        cert['base64-certificate'] = CXL_PEM
        ctx, rows = self.apply(('192.0.2.246', 'x', 'cxln'))
        self.assertEqual(rows[0].status, 'renamed', rows[0].message)
        add = next(b for c, b in self.m.writes if c == 'set-simple-cluster' and 'vpn-settings.certificates.add.name' in b)
        prefix = 'vpn-settings.certificates.add.enrollment.enrollment-settings.alternate-names.1.'
        self.assertEqual((add[prefix + 'name-type'], add[prefix + 'value']), ('ip address', '192.0.2.246'))

    def test_parse_lscert(self):
        out = (' Operation succeeded. rc=0.\n2 certs found.\n\n'
               'Subject = CN=GW1 VPN Certificate,O=mgmt.example.com.5kq2xa\n'
               'Status = Valid   Kind = IKE   Serial = 71860   DP = 1\n'
               'Not_Before: Tue Nov 17 09:48:24 2026   Not_After: Thu Nov 18 09:48:24 2027\n\n'
               'Subject = CN=cp_mgmt,O=mgmt.example.com.5kq2xa\n'
               'Status = Valid   Kind = SIC   Serial = 4820   DP = 0\n')
        self.assertEqual(steps.parse_lscert(out), [('CN=GW1 VPN Certificate,O=mgmt.example.com.5kq2xa', 'Valid', 'IKE', '71860'),
                                                   ('CN=cp_mgmt,O=mgmt.example.com.5kq2xa', 'Valid', 'SIC', '4820')])

    def test_certificate_not_on_gateway_after_install(self):
        self.lab_state()
        self.m.install_pushes_certs = False
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        r = rows[0]
        self.assertEqual(r.status, 'partial')
        self.assertIn('does not have the new IKE certificate', r.message)
        self.assertTrue(r.policy_install.startswith('succeeded'))

    def test_no_install_warns(self):
        self.lab_state()
        ctx, rows = self.prepared(('192.0.2.245', 'gw1', 'gw1'))
        ctx.install = False
        for u in steps.build_units(rows):
            steps.process_unit(ctx, u)
        self.assertEqual(rows[0].status, 'renamed')
        self.assertTrue(any('only with a policy install' in w for w in rows[0].warnings))

    def test_cert_read_failure_does_not_block(self):
        def boom(b):
            raise ApiError('show-simple-gateway: server busy')
        self.m.c_show_simple_gateway = boom
        ctx, rows = self.prepared(('192.0.2.245', 'gw1', 'gw1'))
        self.assertEqual(rows[0].status, 'would change')
        self.assertTrue(any('could not read the IKE certificates' in w for w in rows[0].warnings))

    def test_outputs_have_ike_dn(self):
        self.lab_state()
        ctx, rows = self.apply(('192.0.2.245', 'gw1', 'gw1'))
        from output import write_changes, write_summary
        with open(write_summary(self.out, rows), newline='') as f:
            got = list(csv.DictReader(f))[0]
        self.assertEqual(got['old_ike_dn'], 'CN=GW1 VPN Certificate,O=mgmt.example.com.5kq2xa')
        self.assertEqual(got['new_ike_dn'], 'CN=gw1 VPN Certificate,O=mgmt.example.com.5kq2xa')
        ch = load_json(write_changes(self.out, rows, True))[0]
        self.assertEqual(ch['ike_dn'][1], 'CN=gw1 VPN Certificate,O=mgmt.example.com.5kq2xa')
        self.assertIn('IKE certificate', ch['plan'])

    def test_parse_cert_dns(self):
        out = ('\t\t:dns_resolver_interval (600)\n'
               '\t\t\t\t:dn ("CN=CXL VPN Certificate,O=mgmt.example.com.5kq2xa")\n')
        self.assertEqual(parse_cert_dns(out), ['CN=CXL VPN Certificate,O=mgmt.example.com.5kq2xa'])
        self.assertEqual(parse_cert_dns(''), [])


class TestRunLimit(TestMailAndRun):

    def test_apply_limit_one_row(self):
        p = self.csv_file('IP Address,Gaia Name,SIC Name\n192.0.2.245,gw1,gw1\n192.0.2.246,x,cxln\n')
        code, out = self.run_main(['-f', p, '-x', '-l', '1', '-ne'])
        self.assertIn('1 over limit', out)
        self.assertIn('1 renamed', out)
        self.assertEqual({i['targets.1'] for i in self.m.installs}, {'gw1'})
        self.assertEqual(len(self.m.installs), 2)
        self.assertEqual(self.m.entry('CXL')['name'], 'CXL')       # the second row was not touched
        self.assertEqual(code, 0)


class TestLocalCsvAndOptimizations(TestMailAndRun):
    """Tests for local CSV formats (IP+New Name, Current Name+New Name, # comments), snapshot, cpd_wait, RO API cache."""

    def test_csv_ip_new_name_and_comments(self):
        p = self.csv_file('# comment line\n\nIP Address,New Name\n# another comment\n192.0.2.245,GW1-complete\n')
        rows = read_rows(p)
        self.assertEqual([(r.ip, r.gaia_name, r.sic_name, r.lookup_name) for r in rows],
                         [('192.0.2.245', 'GW1-complete', 'GW1-complete', '')])

    def test_csv_current_name_new_name(self):
        p = self.csv_file('# local csv\nCurrent Name,New Name\nGW1,GW1-complete\nCXL,CXL-complete\n')
        rows = read_rows(p)
        self.assertEqual([(r.ip, r.lookup_name, r.gaia_name, r.sic_name) for r in rows],
                         [('', 'GW1', 'GW1-complete', 'GW1-complete'),
                          ('', 'CXL', 'CXL-complete', 'CXL-complete')])
        check_csv(rows)
        self.assertEqual([r.status for r in rows], ['', ''])

    def test_csv_current_name_validation(self):
        p = self.csv_file('Old Name,New Name\n,GW1-new\nGW1,GW1-a\ngw1,GW1-b\n')
        rows = read_rows(p)
        check_csv(rows)
        self.assertEqual([r.status for r in rows], ['invalid', 'invalid', 'invalid'])
        self.assertIn('Current Name is empty', rows[0].message)
        self.assertIn('duplicate Current Name', rows[1].message)

    def test_apply_from_name_based_csv(self):
        p = self.csv_file('Current Name,New Name\nGW1,GW1-complete\nCXL,CXL-complete\n')
        code, out = self.run_main(['-f', p, '-x', '-ne'])
        self.assertEqual(code, 0, out)
        self.assertIn('2 renamed', out)
        self.assertEqual(self.sh.gateways['192.0.2.245']['hostname'], 'GW1-complete')
        self.assertEqual(self.m.entry('GW1-complete')['ipv4-address'], '192.0.2.245')
        self.assertEqual(self.m.entry('CXL-complete')['ipv4-address'], '192.0.2.246')

    def test_name_based_not_found(self):
        p = self.csv_file('Current Name,New Name\nNO-SUCH-GW,NEW-GW\n')
        code, out = self.run_main(['-f', p, '-ne'])
        self.assertEqual(code, 2, out)
        self.assertIn('1 not found', out)
        fails = load_json(os.path.join(self.out, 'failures.json'))
        self.assertEqual(fails[0]['object'], 'NO-SUCH-GW')

    def test_parse_snapshot(self):
        raw = (f'{SNAP_MARKS[0]}\nGW-1\n'
               f'{SNAP_MARKS[1]}\nTrust State: Trust established\n'
               f'{SNAP_MARKS[2]}\n{FW_STAT.format("branch-policy")}'
               f'{SNAP_MARKS[3]}\n'
               '1 (local)  198.51.100.1      0%              STANDBY        CXL-1-2\n'
               '2          198.51.100.2      100%            ACTIVE         CXL-1-1\n')
        host, sic, pol, (mine, states) = parse_snapshot(raw)
        self.assertEqual(host, 'GW-1')
        self.assertEqual(sic, 'Trust established')
        self.assertEqual(pol, 'branch-policy')
        self.assertEqual((mine, states), ('STANDBY', ['STANDBY', 'ACTIVE']))

    def test_cpd_wait_subtracts_elapsed_time(self):
        clock = FakeClock()
        ctx = steps.Ctx(self.m, apply=True, clock=clock, new_otp=lambda: OTP, cpd_wait=20, otp_retry_wait=0)
        rows = self.rows(('192.0.2.245', 'gw1', 'gw1'))
        r = rows[0]
        self.sh.gateways['192.0.2.245']['sic'] = 'Uninitialized'
        self.sh.gateways['192.0.2.245']['otp'] = OTP
        clock.t = 12.0                                      # 12s elapsed since reset_started=0.0
        steps.mgmt_set_otp(ctx, r, OTP, reset_started=0.0)
        self.assertAlmostEqual(clock.t, 20.0)               # only slept the remaining 8s, not 20s

    def test_readonly_api_session_cache_and_invalidation(self):
        import api
        calls = []

        def fake_run(argv, **kw):
            cmd = argv[1]
            calls.append((cmd, '-s' in argv, 'read-only' in argv))
            if cmd == 'login':
                return unittest.mock.Mock(returncode=0, stdout='{"sid": "s123"}', stderr='')
            return unittest.mock.Mock(returncode=0, stdout='{}', stderr='')

        with unittest.mock.patch.object(api.subprocess, 'run', fake_run):
            client = api.Api()
            r1 = client.for_domain('Branch')
            r2 = client.for_domain('Branch')
            self.assertIs(r1, r2)                           # reused cached read-only session
            r1.call('show-simple-gateway', {'name': 'GW-1'})
            with client.writer('Branch', 'test') as w:
                w.call('set-simple-gateway', {'name': 'GW-1', 'new-name': 'GW-2'})
                w.publish()
            self.assertNotIn('Branch', client._readers)        # invalidated after publish
            r3 = client.for_domain('Branch')
            self.assertIsNot(r1, r3)                        # fresh read-only session opened
            client.close()
            self.assertEqual(client._readers, {})
        self.assertIn(('login', False, True), calls)
        self.assertIn(('show-simple-gateway', True, False), calls)


if __name__ == '__main__':
    unittest.main()
