"""Unit tests for the VPN community stage (vpn.py) and its files (report._vpnfiles).

    python -m unittest discover -s tests -v      (from projects/inventory)
"""
import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

# the modules under test live one level up, in projects/inventory/
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import funcs as funcs_module
import mail as mail_module
import report as report_module
import vpn as vpn_module
from groups import Groups
from inventory import Generator
from funcs import Funcs
from mail import Mail
from report import Report
import pdf as pdf_module
from vpn import Vpn, group_entries, leaf_entry, redact_secrets, vpn_mail_rows

SECRET = 'SUPERSECRET-pre-shared-key'
GW_SECRET = 'GWSECRET-preSharedSecret-value'
NET_B_UID = '25326c77-4e9e-40d4-b148-8cd0472d3289'


class VpnHarness(Vpn, Groups):
    """mgmt_cli replaced by canned answers: communities per (domain, command), objects
    per (domain, command, name|uid); an Exception value is raised."""

    def __init__(self, communities=None, objects=None, groupresult=None):
        Generator.__init__(self)
        self.communities = communities or {}
        self.objects = objects or {}
        self.groupresult = groupresult or {}
        self.calls = []
        self.sms = False
        self.targetdomain = 'all'
        self.domainlist = ['dom1', 'dom2', 'dom3']

    def _mgmt_json(self, *words, **kwargs):
        self.calls.append((words, kwargs))
        domain = words[words.index('-d') + 1]
        verb = words.index('show')
        command = words[verb + 1]
        if command.startswith('vpn-communities-'):
            answer = self.communities.get((domain, command), [])
            if isinstance(answer, Exception):
                raise answer
            offset = words[words.index('offset') + 1]
            limit = words[words.index('limit') + 1]
            page = answer[offset:offset + limit]
            return {'from': offset + 1, 'to': offset + len(page), 'total': len(answer),
                    'objects': page}
        key = (domain, command, words[verb + 2], words[verb + 3])
        answer = self.objects[key]
        if isinstance(answer, Exception):
            raise answer
        return answer if command != 'object' else {'object': answer}


def ref(name, kind, uid=None):
    return {'name': name, 'type': kind, 'uid': uid or f'uid-{name}'}


def community(name, kind='meshed', **fields):
    base = {'name': name, 'uid': f'uid-{name}', 'domain': {'name': 'dom1', 'domain-type': 'domain'},
            'granular-encryptions': [],
            'encryption-method': 'prefer ikev2 but support ikev1', 'encryption-suite': 'custom',
            'ike-phase-1': {'encryption-algorithm': 'aes-256', 'data-integrity': 'sha256',
                            'diffie-hellman-group': 'group-14', 'ike-p1-rekey-time': 1440},
            'ike-phase-2': {'encryption-algorithm': 'aes-gcm-256', 'data-integrity': 'sha256',
                            'ike-p2-use-pfs': True, 'ike-p2-pfs-dh-grp': 'group-14',
                            'ike-p2-rekey-time': 3600},
            'routing-mode': 'domain_based', 'disable-nat': True,
            'permanent-tunnels': {'set-permanent-tunnels': 'on all tunnels in the community',
                                  'gateways': []},
            'use-shared-secret': False, 'shared-secrets': [],
            'tunnel-granularity': {'tunnel-per-gateway-pair': True, 'tunnel-per-subnet-pair': False},
            'excluded-services': [], 'override-vpn-domains': [],
            'type': f'vpn-community-{kind}'}
    base.update(fields)
    return base


def gateway(name, domain_ref, ip, kind='simple-gateway', **fields):
    gw = {'name': name, 'type': kind, 'uid': f'uid-{name}', 'ipv4-address': ip,
          'vpn-settings': {'vpn-domain-type': 'manual' if domain_ref else
                           'addresses behind gateway based on topology information'}}
    if domain_ref:
        gw['vpn-settings']['vpn-domain'] = domain_ref
    gw.update(fields)
    return gw


def fixtures():
    """dom1: a meshed community (a group VPN domain with a nested group, a network VPN
    domain only referenced), a star community (a center, an interoperable satellite
    without a VPN domain, a satellite that cannot be read); dom2 has none; dom3's
    meshed listing fails."""
    mesh = community(
        'mesh1', 'meshed',
        gateways=[ref('gwA', 'simple-gateway'), ref('gwB', 'simple-gateway')],
        **{'use-shared-secret': True,
           'shared-secrets': [{'external-gateway': ref('peer1', 'interoperable-device'),
                               'shared-secret': SECRET}],
           'excluded-services': [ref('telnet', 'service-tcp')],
           'override-vpn-domains': [{'gateway': ref('gwB', 'simple-gateway'),
                                     'vpn-domain': ref('net_b', 'network', NET_B_UID)}]})
    star = community(
        'star1', 'star',
        **{'center-gateways': [ref('gwC', 'simple-cluster')],
           'satellite-gateways': [ref('peer1', 'interoperable-device'),
                                  ref('gwE', 'simple-gateway')],
           'mesh-center-gateways': True, 'vpn-routing': 'to center only'})
    objects = {
        ('dom1', 'simple-gateway', 'uid', 'uid-gwA'): gateway(
            'gwA', ref('grp_a', 'group'), '10.0.0.1'),
        # the real API gives a gateway's vpn-domain as a bare uid
        ('dom1', 'simple-gateway', 'uid', 'uid-gwB'): gateway(
            'gwB', NET_B_UID, '10.0.0.2'),
        ('dom1', 'simple-cluster', 'uid', 'uid-gwC'): gateway(
            'gwC', ref('grp_c', 'group'), '10.0.0.3', kind='simple-cluster'),
        ('dom1', 'interoperable-device', 'uid', 'uid-peer1'): gateway(
            'peer1', None, '203.0.113.5', kind='interoperable-device'),
        ('dom1', 'simple-gateway', 'uid', 'uid-gwE'): RuntimeError('Management API error 404'),
        ('dom1', 'object', 'uid', NET_B_UID): {
            'name': 'net_b', 'type': 'network', 'subnet4': '172.16.0.0', 'mask-length4': 16},
        ('dom1', 'group', 'name', 'grp_a'): {
            'name': 'grp_a', 'type': 'group', 'uid': 'uid-grp_a', 'members': [
                {'name': 'net_a', 'type': 'network', 'subnet4': '192.168.1.0',
                 'mask-length4': 24},
                {'name': 'grp_nested', 'type': 'group', 'uid': 'uid-grp_nested'}]},
        ('dom1', 'group', 'uid', 'uid-grp_nested'): {
            'name': 'grp_nested', 'type': 'group', 'uid': 'uid-grp_nested', 'members': [
                {'name': 'h1', 'type': 'host', 'ipv4-address': '192.168.2.5'},
                {'name': 'r1', 'type': 'address-range', 'ipv4-address-first': '192.168.3.1',
                 'ipv4-address-last': '192.168.3.9'}]},
    }
    communities = {('dom1', 'vpn-communities-meshed'): [mesh],
                   ('dom1', 'vpn-communities-star'): [star],
                   ('dom3', 'vpn-communities-meshed'): RuntimeError('Management API error 500')}
    # grp_c comes from the run's group export, not from a live lookup
    groupresult = {'dom1': {'grp_c': {'srv': '198.51.100.7',
                                      'lan': ('198.51.100.0', 24)}}}
    return communities, objects, groupresult


def read_csv(path):
    with open(path, newline='', encoding='utf-8') as f:
        return list(csv.DictReader(f))


class VpnTests(unittest.TestCase):
    def run_stage(self, h=None, domains=None):
        h = h or VpnHarness(*fixtures())
        with self.assertLogs(funcs_module.logger, level='INFO'):
            for domain in domains or h.domainlist:
                h.vpn(domain)
        return h

    def test_meshed_community_is_flattened(self):
        h = self.run_stage()
        c = h.vpn_communities['dom1']['mesh1']
        self.assertEqual((c['type'], c['gateways'], c['center_gateways'], c['satellite_gateways']),
                         ('meshed', ['gwA', 'gwB'], [], []))
        self.assertIsNone(c['mesh_center_gateways'])        # a star setting
        self.assertEqual((c['ike_p1_encryption'], c['ike_p1_integrity'], c['ike_p1_dh_group']),
                         ('aes-256', 'sha256', 'group-14'))
        self.assertEqual((c['ike_p2_encryption'], c['ike_p2_pfs'], c['ike_p2_dh_group']),
                         ('aes-gcm-256', True, 'group-14'))
        self.assertEqual(c['tunnel_granularity'], 'tunnel-per-gateway-pair')
        self.assertEqual((c['routing_mode'], c['disable_nat'], c['permanent_tunnels']),
                         ('domain_based', True, 'on all tunnels in the community'))
        self.assertEqual(c['override_vpn_domains'], ['gwB -> net_b'])
        self.assertEqual(c['excluded_services'], ['telnet'])
        self.assertEqual(c['owner_domain'], 'dom1')
        self.assertIsNone(c['vpn_routing'])                 # a star setting
        # no unit in the answer: the defaults, P1 minutes and P2 seconds
        self.assertEqual((c['ike_p1_rekey_time'], c['ike_p1_rekey_time_unit']), (1440, 'minutes'))
        self.assertEqual((c['ike_p2_rekey_time'], c['ike_p2_rekey_time_unit']), (3600, 'seconds'))
        self.assertEqual(c['granular_encryptions'], [])

    def test_group_vpn_domain_is_expanded_recursively(self):
        h = self.run_stage()
        gw = h.vpn_gateways['dom1']['mesh1']['gwA']
        self.assertEqual((gw['role'], gw['ip'], gw['vpn_domain'], gw['vpn_domain_type']),
                         ('member', '10.0.0.1', 'grp_a', 'manual'))
        found = {(e['name'], e['type'], e['value']) for e in gw['resolved']}
        self.assertEqual(found, {('net_a', 'network', '192.168.1.0/24'),
                                 ('h1', 'host', '192.168.2.5'),
                                 ('r1', 'range', '192.168.3.1-192.168.3.9')})
        self.assertEqual(gw['networks'], '192.168.1.0/24, 192.168.2.5, 192.168.3.1-192.168.3.9')
        # one live lookup per group, shared by the communities of the domain
        groups = [w for w, _ in h.calls if 'group' in w]
        self.assertEqual(len(groups), 2)

    def test_referenced_network_is_read_with_show_object(self):
        h = self.run_stage()
        gw = h.vpn_gateways['dom1']['mesh1']['gwB']
        self.assertEqual([(e['type'], e['value']) for e in gw['resolved']],
                         [('network', '172.16.0.0/16')])
        # the bare uid is shown as the object's name
        self.assertEqual(gw['vpn_domain'], 'net_b')

    def test_vpn_domain_given_by_name_alone_is_tried_by_type(self):
        h = VpnHarness(objects={
            ('dom1', 'network', 'name', 'lan'): RuntimeError('not a network'),
            ('dom1', 'host', 'name', 'lan'): {'name': 'lan', 'type': 'host',
                                              'ipv4-address': '10.9.9.9'}})
        found = h._vpn_resolve('dom1', 'lan', {})
        self.assertEqual([(e['type'], e['value']) for e in found], [('host', '10.9.9.9')])

    def test_star_has_center_and_satellites(self):
        h = self.run_stage()
        c = h.vpn_communities['dom1']['star1']
        self.assertEqual((c['type'], c['center_gateways'], c['satellite_gateways']),
                         ('star', ['gwC'], ['peer1', 'gwE']))
        self.assertEqual(c['gateways'], ['gwC', 'peer1', 'gwE'])
        self.assertTrue(c['mesh_center_gateways'])
        self.assertEqual(c['vpn_routing'], 'to center only')
        roles = {n: g['role'] for n, g in h.vpn_gateways['dom1']['star1'].items()}
        self.assertEqual(roles, {'gwC': 'center', 'peer1': 'satellite', 'gwE': 'satellite'})

    def test_group_export_of_the_run_is_reused(self):
        h = self.run_stage()
        center = h.vpn_gateways['dom1']['star1']['gwC']
        self.assertEqual(center['networks'], '198.51.100.7, 198.51.100.0/24')
        # grp_c was never looked up live
        self.assertFalse(any('uid-grp_c' in w or 'grp_c' in w for w, _ in h.calls))

    def test_gateway_without_a_vpn_domain_gets_a_row_without_entries(self):
        h = self.run_stage()
        peer = h.vpn_gateways['dom1']['star1']['peer1']
        self.assertEqual((peer['ip'], peer['resolved'], peer['vpn_domain'], peer['networks']),
                         ('203.0.113.5', [], '', ''))
        self.assertEqual(peer['vpn_domain_type'],
                         'addresses behind gateway based on topology information')
        self.assertIn('topology', peer['note'])
        self.assertTrue(peer['externally_managed'])
        self.assertEqual(h.vpn_communities['dom1']['star1']['external_peers'], ['peer1'])
        self.assertEqual(h.vpn_communities['dom1']['mesh1']['external_peers'], [])

    def test_unreadable_gateway_is_a_failure_not_an_abort(self):
        h = self.run_stage()
        gone = h.vpn_gateways['dom1']['star1']['gwE']
        self.assertEqual((gone['ip'], gone['resolved']), ('', []))
        self.assertIn('gateway not read', gone['note'])
        self.assertIn('404', h.failures['vpn:dom1:star1:gwE'])
        # the rest of the community and the domain are there
        self.assertIn('gwC', h.vpn_gateways['dom1']['star1'])
        self.assertIn('mesh1', h.vpn_communities['dom1'])

    def test_empty_domain_writes_nothing(self):
        h = self.run_stage()
        self.assertNotIn('dom2', h.vpn_raw)
        self.assertNotIn('dom2', h.vpn_communities)
        self.assertEqual([k for k in h.failures if 'dom2' in k], [])

    def test_failed_listing_is_recorded_and_the_other_type_still_runs(self):
        h = self.run_stage()
        self.assertIn('Management API error 500', h.failures['vpn:dom3:meshed'])
        self.assertNotIn('dom3', h.vpn_raw)
        # the star listing of dom3 was still asked for
        asked = [w for w, _ in h.calls if 'vpn-communities-star' in w and 'dom3' in w]
        self.assertTrue(asked)

    def test_every_listing_is_read_only_full_and_not_logged_with_its_output(self):
        h = self.run_stage()
        listings = [(w, k) for w, k in h.calls if any(str(x).startswith('vpn-communities-') for x in w)]
        self.assertEqual(len(listings), 6)         # 3 domains x meshed / star
        for words, kwargs in listings:
            self.assertEqual(words[:4], ('-r', 'true', '-d', words[3]))
            self.assertEqual(words[words.index('show')], 'show')
            self.assertEqual(words[words.index('details-level') + 1], 'full')
            self.assertTrue(kwargs.get('sensitive_output'))     # secrets stay out of the log
        # only show calls
        self.assertTrue(all('show' in w for w, _ in h.calls))

    def test_listing_is_paged(self):
        many = [community(f'c{i}', 'meshed', gateways=[]) for i in range(5)]
        h = VpnHarness({('dom1', 'vpn-communities-meshed'): many})
        with patch.object(vpn_module, 'PAGE', 2):
            self.run_stage(h, ['dom1'])
        self.assertEqual(sorted(h.vpn_communities['dom1']), [f'c{i}' for i in range(5)])
        raw = h.vpn_raw['dom1']['meshed']
        self.assertEqual((raw['total'], raw['to'], len(raw['objects'])), (5, 5, 5))
        offsets = [w[w.index('offset') + 1] for w, _ in h.calls if 'offset' in w
                   and 'vpn-communities-meshed' in w]
        self.assertEqual(offsets, [0, 2, 4])

    def test_secrets_are_redacted_everywhere(self):
        h = self.run_stage()
        c = h.vpn_communities['dom1']['mesh1']
        self.assertTrue(c['use_shared_secret'])
        self.assertEqual((c['shared_secrets_configured'], c['shared_secret_peers']),
                         (1, ['peer1']))
        for data in (h.vpn_raw, h.vpn_communities, h.vpn_gateways):
            self.assertNotIn(SECRET, json.dumps(data))
        raw = h.vpn_raw['dom1']['meshed']['objects'][0]
        self.assertEqual(raw['shared-secrets'][0]['shared-secret'], '[redacted]')
        self.assertIs(raw['use-shared-secret'], True)      # a switch, not a secret

    def test_rekey_units_and_multiple_key_exchanges_and_granular_encryptions(self):
        p1 = {'encryption-algorithm': 'aes-256', 'data-integrity': 'sha256',
              'diffie-hellman-group': 'group-14', 'ike-p1-rekey-time': 8,
              'ike-p1-rekey-time-unit': 'hours', 'use-multiple-key-exchanges': True,
              'multiple-key-exchanges': {'name': 'MKE1', 'uid': 'u'}}
        p2 = {'encryption-algorithm': 'aes-gcm-256', 'ike-p2-rekey-time': 2,
              'ike-p2-rekey-time-unit': 'hours', 'use-multiple-key-exchanges': False}
        granular = [{'external-gateway': ref('peer1', 'interoperable-device'),
                     'internal-gateway': 'Any', 'encryption-method': 'ikev2 only',
                     'encryption-suite': 'custom',
                     'ike-phase-1': {'encryption-algorithm': 'aes-128', 'data-integrity': 'sha1',
                                     'diffie-hellman-group': 'group-5', 'ike-p1-rekey-time': 4,
                                     'ike-p1-rekey-time-unit': 'days'},
                     'ike-phase-2': {'encryption-algorithm': 'aes-128', 'data-integrity': 'sha1',
                                     'ike-p2-pfs-dh-grp': 'group-2', 'ike-p2-rekey-time': 900}}]
        h = VpnHarness({('dom1', 'vpn-communities-meshed'): [
            community('m', 'meshed', gateways=[], **{'ike-phase-1': p1, 'ike-phase-2': p2,
                                                     'granular-encryptions': granular})]})
        self.run_stage(h, ['dom1'])
        c = h.vpn_communities['dom1']['m']
        self.assertEqual((c['ike_p1_rekey_time'], c['ike_p1_rekey_time_unit']), (8, 'hours'))
        self.assertEqual((c['ike_p2_rekey_time'], c['ike_p2_rekey_time_unit']), (2, 'hours'))
        self.assertEqual((c['ike_p1_use_multiple_key_exchanges'], c['ike_p1_multiple_key_exchanges']),
                         (True, 'MKE1'))
        self.assertEqual((c['ike_p2_use_multiple_key_exchanges'], c['ike_p2_multiple_key_exchanges']),
                         (False, ''))
        self.assertEqual(c['granular_encryptions'], [
            'peer1 / Any: ikev2 only, custom; P1 aes-128 / sha1 / group-5, rekey 4 days; '
            'P2 aes-128 / sha1 / group-2, rekey 900 seconds'])

    def test_mesh_center_gateways_is_a_flag_and_a_double_role_is_kept(self):
        star = community('s', 'star', **{
            'center-gateways': [ref('gwC', 'simple-cluster'), ref('gwX', 'simple-gateway')],
            'satellite-gateways': [ref('gwX', 'simple-gateway'), ref('gwE', 'simple-gateway')],
            'mesh-center-gateways': False})
        objects = {('dom1', 'simple-cluster', 'uid', 'uid-gwC'): gateway('gwC', None, '10.0.0.3'),
                   ('dom1', 'simple-gateway', 'uid', 'uid-gwX'): gateway('gwX', None, '10.0.0.4'),
                   ('dom1', 'simple-gateway', 'uid', 'uid-gwE'): gateway('gwE', None, '10.0.0.5')}
        h = VpnHarness({('dom1', 'vpn-communities-star'): [star]}, objects)
        self.run_stage(h, ['dom1'])
        c = h.vpn_communities['dom1']['s']
        self.assertIs(c['mesh_center_gateways'], False)
        self.assertEqual(c['gateways'], ['gwC', 'gwX', 'gwE'])      # gwX once
        roles = {n: g['role'] for n, g in h.vpn_gateways['dom1']['s'].items()}
        self.assertEqual(roles, {'gwC': 'center', 'gwX': 'center+satellite', 'gwE': 'satellite'})
        self.assertEqual([vpn_mail_rows(h.vpn_communities)[0][i] for i in (3, 4)], [3, 'no'])
        self.assertEqual(vpn_mail_rows({'d': {'x': {'mesh_center_gateways': True}}})[0][4], 'yes')
        self.assertEqual(vpn_mail_rows({'d': {'x': {'mesh_center_gateways': None}}})[0][4], '')

    def test_debug_log_has_no_secret_from_any_vpn_call(self):
        """With debug on, runcmd logs every stdout unless sensitive_output: the gateway /
        interoperable device / object answers carry preSharedSecret, so none may reach the log."""
        import logging
        embedded = {'identityAwareBlade': {'idcSettings': [{'preSharedSecret': GW_SECRET}]}}
        answers = {
            'vpn-communities-meshed': {'objects': [community('m', 'meshed', gateways=[
                ref('gwA', 'simple-gateway'), ref('dev', 'interoperable-device'),
                ref('unk', 'something-else')])], 'total': 1},
            'simple-gateway': {'name': 'gwA', 'type': 'simple-gateway', 'ipv4-address': '10.0.0.1',
                               'vpn-settings': {'vpn-domain': NET_B_UID, 'o': embedded}},
            'interoperable-device': {'name': 'dev', 'type': 'interoperable-device',
                                     'ipv4-address': '10.0.0.2', 'preSharedSecret': GW_SECRET,
                                     'vpn-settings': {'vpn-domain': 'lan'}},
            'object': {'object': {'name': 'unk', 'type': 'simple-gateway',
                                  'vpn-settings': {'o': embedded}}},
            'network': {'name': 'lan', 'type': 'network', 'subnet4': '10.1.0.0',
                        'mask-length4': 24, 'preSharedSecret': GW_SECRET},
            'group': {'name': 'grp', 'type': 'group', 'uid': 'g', 'preSharedSecret': GW_SECRET,
                      'members': [{'name': 'cl', 'type': 'simple-cluster', 'uid': 'cl-uid'}]},
            'simple-cluster': {'name': 'cl', 'type': 'simple-cluster', 'uid': 'cl-uid',
                               'ipv4-address': '10.9.0.1', 'preSharedSecret': GW_SECRET,
                               'cluster-members': []},
        }

        class LoggedHarness(VpnHarness):
            def runcmd(self, cmd, timeout=0, check=True, sensitive_output=False, secrets=()):
                import shlex
                words = shlex.split(cmd)[1:-2]
                verb = words.index('show')
                command = words[verb + 1]
                answer = answers.get(command)
                if command == 'object':
                    answer = answers['object'] if 'uid' in words and NET_B_UID not in words \
                        else {'object': {'name': 'net_b', 'type': 'network', 'preSharedSecret':
                                         GW_SECRET, 'subnet4': '172.16.0.0', 'mask-length4': 16}}
                if answer is None:
                    raise RuntimeError('not found')
                text = json.dumps(answer)
                # what funcs.runcmd logs at debug
                funcs_module.logger.debug('[runcmd] STDOUT\n%s',
                                          '[redacted]' if sensitive_output else text)
                return text

        h = LoggedHarness.__new__(LoggedHarness)
        Generator.__init__(h)
        h.groupresult, h.calls, h.sms = {}, [], False
        h.targetdomain, h.domainlist = 'all', ['dom1']
        # the real _mgmt_json / _mgmt_call / _mgmt_cli, with mgmt_cli replaced by runcmd above
        h._mgmt_json = lambda *w, **k: Funcs._mgmt_json(h, *w, **k)
        previous = funcs_module.logger.level
        funcs_module.logger.setLevel(logging.DEBUG)
        try:
            with self.assertLogs(funcs_module.logger, level='DEBUG') as logged:
                h.vpn('dom1')
                # the lookups of a group member (a cluster) and of an unnamed object type
                h._vpn_flatten('dom1', 'grp', 'group', {})
        finally:
            funcs_module.logger.setLevel(previous)
        text = '\n'.join(logged.output)
        self.assertNotIn(GW_SECRET, text)
        self.assertIn('[redacted]', text)           # the answers were read (and hidden)
        self.assertNotIn(GW_SECRET, json.dumps([h.vpn_raw, h.vpn_communities, h.vpn_gateways]))

    def test_show_helpers_pass_sensitive_output_only_when_asked(self):
        class Spy(Groups):
            def _mgmt_cli(self, domain, *words, session=None, **kwargs):
                self.seen = kwargs
                return {}
        spy = Spy()
        for show in (spy._show_group, spy._show_cluster, spy._show_cluster_member,
                     spy._show_group_with_exclusion, spy._show_group_with_exclusion_definition):
            show('x', 'dom1')
            self.assertEqual(spy.seen, {})
            show('x', 'dom1', sensitive_output=True)
            self.assertEqual(spy.seen, {'sensitive_output': True})

    def test_redaction_covers_any_value_type_and_key_spelling(self):
        value = {
            'preSharedSecret': 'abc', 'PreSharedSecret_2': 5, 'pre-shared-secret': ['a', 'b'],
            'Shared_Secret': {'value': 'x', 'nested': {'k': 'v'}}, 'PASSWORD': 1.5,
            'pass-phrase': 'p', 'PSK': 'k', 'emptySecret': '', 'nullSecret': None,
            'listSecret': [], 'dictSecret': {}, 'use-shared-secret': True,
            'requirePasswordInFirstChallenge': False, 'name': 'keep'}
        out, count = redact_secrets(value)
        hidden = [k for k, v in out.items() if v == '[redacted]']
        self.assertEqual(sorted(hidden), sorted([
            'preSharedSecret', 'PreSharedSecret_2', 'pre-shared-secret', 'Shared_Secret',
            'PASSWORD', 'pass-phrase', 'PSK']))
        self.assertEqual(count, 7)
        self.assertEqual((out['emptySecret'], out['nullSecret'], out['listSecret'],
                          out['dictSecret']), ('', None, [], {}))       # presence stays visible
        self.assertIs(out['use-shared-secret'], True)
        self.assertIs(out['requirePasswordInFirstChallenge'], False)
        self.assertEqual(out['name'], 'keep')

    def test_pre_shared_secret_inside_embedded_gateways_is_redacted(self):
        gw = {'name': 'gw', 'type': 'simple-cluster', 'vpn-settings': {'certificates': [
            {'o': {'identityAwareBlade': {'idcSettings': [{'preSharedSecret': GW_SECRET}],
                                          'citrixSettings': {'preSharedSecret': ''}}}}]}}
        answer = {'objects': [{'name': 'c', 'gateways': [gw],
                               'override-vpn-domains': [{'gateway': gw, 'vpn-domain': 'x'}]}]}
        out, count = redact_secrets(answer)
        self.assertEqual(count, 2)
        self.assertNotIn(GW_SECRET, json.dumps(out))
        idc = out['objects'][0]['gateways'][0]['vpn-settings']['certificates'][0]['o'][
            'identityAwareBlade']
        self.assertEqual(idc['idcSettings'][0]['preSharedSecret'], '[redacted]')
        self.assertEqual(idc['citrixSettings']['preSharedSecret'], '')
        override = out['objects'][0]['override-vpn-domains'][0]['gateway']
        self.assertEqual(
            override['vpn-settings']['certificates'][0]['o']['identityAwareBlade'][
                'idcSettings'][0]['preSharedSecret'], '[redacted]')

    def test_redact_secrets(self):
        value = {'a': [{'shared-secret': 'x', 'name': 'n'}], 'password': 'p',
                 'use-shared-secret': True, 'empty-secret': ''}
        out, count = redact_secrets(value)
        self.assertEqual(count, 2)
        self.assertEqual(out, {'a': [{'shared-secret': '[redacted]', 'name': 'n'}],
                               'password': '[redacted]', 'use-shared-secret': True,
                               'empty-secret': ''})
        self.assertEqual(value['password'], 'p')           # the input is untouched

    def test_domains_include_global_only_for_a_whole_mdm(self):
        h = VpnHarness()
        self.assertEqual(h.vpn_domains(), ['dom1', 'dom2', 'dom3', 'Global'])
        h.targetdomain = 'dom1'
        self.assertEqual(h.vpn_domains(), ['dom1', 'dom2', 'dom3'])
        h.targetdomain, h.sms = 'all', True
        self.assertEqual(h.vpn_domains(), ['dom1', 'dom2', 'dom3'])

    def test_group_with_exclusion_marks_the_excluded_members(self):
        members = {'Include': {'inc': ('10.0.0.0', '10.0.0.255')},
                   'Except': {'ex': {'h': '10.0.0.5'}}}
        self.assertEqual(group_entries(members), [
            {'name': 'inc', 'type': 'range', 'value': '10.0.0.0-10.0.0.255', 'excluded': False},
            {'name': 'h', 'type': 'host', 'value': '10.0.0.5', 'excluded': True}])
        self.assertEqual(leaf_entry('n', ['10.0.0.0', 8])['value'], '10.0.0.0/8')

    def test_unknown_community_type_in_config_is_skipped(self):
        h = VpnHarness(*fixtures())
        with patch.object(vpn_module, 'vpn_community_types', ['bogus', 'meshed']):
            self.run_stage(h, ['dom1'])
        self.assertEqual(list(h.vpn_communities['dom1']), ['mesh1'])

    def test_no_community_types_means_no_calls(self):
        h = VpnHarness(*fixtures())
        with patch.object(vpn_module, 'vpn_community_types', []):
            h.vpn('dom1')
        self.assertEqual(h.calls, [])


class RealStarShapeTests(unittest.TestCase):
    """Shapes taken from a live R82.10 'show vpn-communities-star details-level full'
    (MDM1, RAS domain): shared-secrets entries carry only external-gateway (no value),
    an interoperable device without a VPN domain says 'addresses_behind_gw'."""

    IOP = {'uid': 'u-iop1', 'name': 'invgen_iop1', 'type': 'interoperable-device',
           'ipv4-address': '198.51.100.11', 'interfaces': [],
           'vpn-settings': {'vpn-domain-type': 'manual', 'vpn-domain': 'invgen_grp_outer',
                            'vpn-domain-exclude-external-ip-addresses': False}}
    IOP3 = {'uid': 'u-iop3', 'name': 'invgen_iop3', 'type': 'interoperable-device',
            'ipv4-address': '198.51.100.13', 'interfaces': [],
            'vpn-settings': {'vpn-domain-type': 'addresses_behind_gw',
                             'vpn-domain-exclude-external-ip-addresses': False}}

    def test_listed_shared_secret_peers_count_although_no_value_is_given(self):
        star = community(
            'invgen_star_b', 'star',
            **{'use-shared-secret': True,
               'shared-secrets': [{'external-gateway': dict(self.IOP3)},
                                  {'external-gateway': dict(self.IOP)}]})
        roles = {'center': [], 'satellite': ['invgen_iop3', 'invgen_iop1']}
        details = {'invgen_iop3': {'externally_managed': True},
                   'invgen_iop1': {'externally_managed': True}}
        out = Vpn._vpn_summary('d', 'star', star, roles, details)
        self.assertEqual(out['shared_secrets_configured'], 2)
        self.assertEqual(out['shared_secret_peers'], ['invgen_iop3', 'invgen_iop1'])

    def test_shared_secret_entry_with_an_empty_value_does_not_count(self):
        star = community('s', 'star', **{'shared-secrets': [
            {'external-gateway': dict(self.IOP), 'shared-secret': ''}]})
        out = Vpn._vpn_summary('d', 'star', star, {'center': [], 'satellite': []}, {})
        self.assertEqual((out['shared_secrets_configured'], out['shared_secret_peers']), (0, []))

    def test_addresses_behind_gw_is_noted_as_topology_based(self):
        h = VpnHarness()
        out = h._vpn_gateway('d', 'invgen_star_b', 'satellite', dict(self.IOP3), {})
        self.assertEqual((out['vpn_domain_type'], out['resolved'], out['vpn_domain']),
                         ('addresses_behind_gw', [], ''))
        self.assertIn('topology', out['note'])
        self.assertNotIn('no VPN domain object', out['note'])
        self.assertTrue(out['externally_managed'])


class VpnReportTests(unittest.TestCase):
    def written(self):
        h = VpnHarness(*fixtures())
        with self.assertLogs(funcs_module.logger, level='INFO'):
            for domain in h.domainlist:
                h.vpn(domain)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        out = Path(directory.name)
        r = Report.__new__(Report)
        Generator.__init__(r)
        r.vpn_raw, r.vpn_communities, r.vpn_gateways = h.vpn_raw, h.vpn_communities, h.vpn_gateways
        with patch.object(report_module, 'fout', str(out)):
            r._vpnfiles()
        return h, out

    def test_files(self):
        h, out = self.written()
        files = sorted(p.relative_to(out).as_posix() for p in out.rglob('*') if p.is_file())
        self.assertEqual(files, [
            'vpn/raw/vpn_meshed_dom1.json', 'vpn/raw/vpn_star_dom1.json',
            'vpn/vpn_communities.csv', 'vpn/vpn_communities.json',
            'vpn/vpn_gateways.csv', 'vpn/vpn_gateways.json'])

    def test_raw_is_the_api_answer_redacted(self):
        h, out = self.written()
        raw = json.loads((out / 'vpn/raw/vpn_meshed_dom1.json').read_text())
        self.assertEqual([o['name'] for o in raw['objects']], ['mesh1'])
        self.assertEqual((raw['from'], raw['to'], raw['total']), (1, 1, 1))
        self.assertEqual(raw['objects'][0]['ike-phase-1']['encryption-algorithm'], 'aes-256')
        for path in out.rglob('*'):
            if path.is_file():
                self.assertNotIn(SECRET, path.read_text())

    def test_communities_csv_has_a_row_per_community(self):
        h, out = self.written()
        rows = read_csv(out / 'vpn/vpn_communities.csv')
        self.assertEqual(list(rows[0]), vpn_module.COMMUNITY_COLUMNS)
        self.assertEqual([(r['domain'], r['community'], r['type']) for r in rows],
                         [('dom1', 'mesh1', 'meshed'), ('dom1', 'star1', 'star')])
        self.assertEqual(json.loads(rows[1]['center_gateways']), ['gwC'])
        self.assertEqual(rows[0]['shared_secrets_configured'], '1')
        data = json.loads((out / 'vpn/vpn_communities.json').read_text())
        self.assertEqual(data['dom1']['star1']['satellite_gateways'], ['peer1', 'gwE'])

    def test_gateways_csv_has_a_row_per_resolved_entry(self):
        h, out = self.written()
        rows = read_csv(out / 'vpn/vpn_gateways.csv')
        self.assertEqual(list(rows[0]), vpn_module.GATEWAY_COLUMNS)
        of = lambda community, gateway: [r for r in rows if r['community'] == community
                                         and r['gateway'] == gateway]
        a = of('mesh1', 'gwA')
        self.assertEqual(sorted(r['value'] for r in a),
                         ['192.168.1.0/24', '192.168.2.5', '192.168.3.1-192.168.3.9'])
        self.assertEqual({(r['gateway_ip'], r['vpn_domain'], r['type'], r['role']) for r in a},
                         {('10.0.0.1', 'grp_a', 'meshed', 'member')})
        # the gateway without a VPN domain: one row, no entry
        (peer,) = of('star1', 'peer1')
        self.assertEqual((peer['value'], peer['entry_type'], peer['externally_managed']),
                         ('', '', 'True'))
        # the gateway that could not be read: one row with the reason
        (gone,) = of('star1', 'gwE')
        self.assertIn('gateway not read', gone['note'])

    def test_summary_mail_rows(self):
        h, out = self.written()
        rows = vpn_mail_rows(h.vpn_communities)
        self.assertEqual([r[:4] for r in rows],
                         [['dom1', 'mesh1', 'meshed', 2], ['dom1', 'star1', 'star', 3]])
        self.assertEqual(rows[0][-1], 1)
        titles = [s[0] for s in self.mail(h)._sections()]
        self.assertIn('VPN Communities', titles)
        self.assertLess(titles.index('VPN Communities'), titles.index('Failures'))

    def test_mail_and_pdf_leave_out_an_empty_vpn_section(self):
        h, out = self.written()
        empty = self.mail(h)
        empty.vpn_communities = {}                      # -nv, -g, or none found
        self.assertNotIn('VPN Communities', [s[0] for s in empty._sections()])
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        vpn_dir = Path(directory.name, 'vpn')
        vpn_dir.mkdir()
        (vpn_dir / 'vpn_communities.json').write_text('{}')
        (vpn_dir / 'vpn_gateways.json').write_text('{}')
        self.assertEqual(list(pdf_module.load_sections(directory.name)), [])
        # with communities both tables are there
        titles = [t for t, _, _ in pdf_module.load_sections(out)]
        self.assertEqual(len(titles), 2)

    @staticmethod
    def mail(h):
        m = Mail.__new__(Mail)
        Generator.__init__(m)
        m.vpn_communities = h.vpn_communities
        return m


if __name__ == '__main__':
    unittest.main()
