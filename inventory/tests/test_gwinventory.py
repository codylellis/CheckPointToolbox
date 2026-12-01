"""Gateway inventory (topology/gateway_inventory): parsing the gateway output, the stage, the file."""
import csv
import json
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from subprocess import TimeoutExpired
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import funcs as funcs_module
import gwinventory as gwinventory_module
import report as report_module
from funcs import CommandError
from gwinventory import (INVENTORY_COLUMNS, THREAT_COLUMNS, GwInventory, parse_gateway,
                         parse_threat)
from inventory import Generator
from report import Report

# lab GW 192.168.1.1 (Check Point 3100, R82 Jumbo 130), as REMOTE prints it
GAIA_OUT = '''
Product Name:                  SVN Foundation
SVN Foundation Version String: R82
SVN Foundation Build Number:   998000729
SVN Foundation Status:         OK
OS Name:                       Gaia
OS Major Version:              4
OS Minor Version:              18
OS Build Number:               -
OS SP Major:                   -
OS SP Minor:                   -
OS Version Level:
Appliance SN:                  1730BA4305
Appliance Name:                Check Point 3100
Appliance Manufacturer:        CheckPoint

@@hostname
gw
@@jumbo
\tHOTFIX_R82_JUMBO_HF_MAIN\tTake:  130
@@route
8.8.8.8 via 203.0.113.1 dev eth1 src 203.0.113.70
    cache
@@fwstat
HOST      POLICY           DATE
localhost Standard         22Oct2026  8:12:32 :  [>eth1] [<eth1] [>bond20] [<bond20]
@@ips
IPS Blade is disabled
@@amw

 All Threat Prevention blades are disabled
'''

# lab GW1 (R82.10): 'ips stat' and 'fw stat -b AMW' with every blade on
GW1_THREAT = {
    'ips': ['IPS Status: Enabled', 'Active Profiles: ', 'Optimized',
            'IPS Update Version: 635267067', 'Global Detect: Off', 'Bypass Under Load: Off'],
    'amw': ['Anti Bot:   \t\tEnabled (network signatures=1 behavioral=1)',
            'Anti Virus: \t\tEnabled (network signatures=1 behavioral=1)',
            'IPS:               Enabled (use "ips stat")',
            'Threat Emulation:  Enabled ', 'Mail policy:       Off ',
            'Policy:            ras-main  Wed Oct 21 16:08:09 2026 (traditional=1)'],
    'fwstat': ['HOST      POLICY           DATE',
               'localhost ras-main         20Oct2026 10:47:15 :  [>eth0] [<eth0]']}
IPS_STATUS = {'last-updated': {'posix': 1792675872000, 'iso-8601': '2026-10-22T08:31-0500'},
              'installed-version': '635267067'}

SMB_OUT = '''
Product Name:                  SVN Foundation
SVN Foundation Version String: R81.10
SVN Foundation Build Number:   996002945
OS Name:                       Gaia Embedded
Appliance SN:
Appliance Name:                Check Point 1590
@@hostname
smb-1590
@@jumbo
@@smb
This is Check Point's 1590 Appliance R81.10.15 - Build 945
@@diag


Current system info
-----------------------------------
Current image name: R81_996002945_10_15
Current image version: 945
Boot status: Normal
HW version: 028
Serial number: CP0000123456
HW MAC address: 00:1C:7F:00:00:01
Unit model: V4
-----------------------------------
'''


class GwInventoryHarness(GwInventory):
    """Canned runcmd replies keyed on the gateway IP in the command."""

    def __init__(self, replies, sms=False):
        Generator.__init__(self)
        self.sms = sms
        self.replies = replies
        self.commands = []

    def runcmd(self, cmd, **kwargs):
        self.commands.append(cmd)
        if 'show ips-status' in cmd:
            return json.dumps(IPS_STATUS)
        for ip, reply in self.replies.items():
            if f'-server {ip} ' in cmd:
                if isinstance(reply, BaseException):
                    raise reply
                return reply
        raise AssertionError(f'unexpected command {cmd}')


class ParseTests(unittest.TestCase):
    def test_gaia(self):
        self.assertEqual(parse_gateway(GAIA_OUT), {
            'os-name': 'gw',
            'appliance-sn': '1730BA4305', 'appliance-model': 'Check Point 3100',
            'os-version': 'R82', 'build-number': '998000729', 'jumbo-version': '130',
            'external-interface': 'eth1', 'external-ip': '203.0.113.70',
            'threat': {'IPS_Enabled': 'No', 'IPS_Profile': '', 'IPS_Version': '',
                       'Anti-Virus_Anti-Bot_Enabled': 'No', 'Access_Policy': 'Standard',
                       'Access_Policy_Installed': 'Oct 22, 2026 8:12 AM', 'Threat_Policy': '',
                       'Threat_Policy_Installed': ''}})

    def test_threat_blades_on(self):
        self.assertEqual(parse_threat(GW1_THREAT), {
            'IPS_Enabled': 'Yes', 'IPS_Profile': 'Optimized', 'IPS_Version': '635267067',
            'Anti-Virus_Anti-Bot_Enabled': 'Yes', 'Access_Policy': 'ras-main',
            'Access_Policy_Installed': 'Oct 20, 2026 10:47 AM', 'Threat_Policy': 'ras-main',
            'Threat_Policy_Installed': 'Oct 21, 2026 4:08 PM'})

    def test_unparsed_install_time_is_kept_as_it_is(self):
        from gwinventory import install_time
        self.assertEqual(install_time('soon', ('%d%b%Y %H:%M:%S',)), 'soon')

    def test_threat_one_blade_and_no_ips_stat(self):
        amw = {'amw': ['Anti Bot: Disabled', 'Anti Virus: Enabled', 'IPS: Enabled']}
        self.assertEqual(parse_threat(amw), {
            'IPS_Enabled': 'Yes', 'IPS_Profile': '', 'IPS_Version': '',
            'Anti-Virus_Anti-Bot_Enabled': 'Anti-Virus only', 'Access_Policy': '',
            'Access_Policy_Installed': '', 'Threat_Policy': '', 'Threat_Policy_Installed': ''})
        self.assertEqual(parse_threat({})['Anti-Virus_Anti-Bot_Enabled'], '')

    def test_no_hostname_leaves_os_name_empty(self):
        self.assertEqual(parse_gateway(GAIA_OUT.replace('@@hostname\ngw\n', ''))['os-name'], '')

    def test_no_route_means_no_external_interface(self):
        found = parse_gateway(GAIA_OUT.replace('dev eth1 src 203.0.113.70',
                                               'RTNETLINK answers: Network is unreachable'))
        self.assertEqual((found['external-interface'], found['external-ip']), ('', ''))

    def test_smb_firmware_and_serial_from_clish(self):
        found = parse_gateway(SMB_OUT)
        self.assertEqual(found['jumbo-version'], 'R81.10.15')
        self.assertEqual(found['appliance-sn'], 'CP0000123456')
        self.assertEqual(found['appliance-model'], 'Check Point 1590')
        self.assertEqual(found['os-name'], 'smb-1590')

    def test_diag_serial_wins_over_cpstat(self):
        text = SMB_OUT.replace('Appliance SN:\n', 'Appliance SN:   OTHER123\n')
        self.assertEqual(parse_gateway(text)['appliance-sn'], 'CP0000123456')

    def test_gaia_without_show_diag_keeps_cpstat_serial(self):
        # 'show diag' ran (no /pfrm2.0 needed) but Gaia clish has no such command
        text = GAIA_OUT + "@@diag\nCLINFR0329  Invalid command:'show diag'.\n"
        self.assertEqual(parse_gateway(text)['appliance-sn'], '1730BA4305')

    def test_open_server_has_no_serial_or_jumbo(self):
        text = GAIA_OUT.replace('1730BA4305', '').split('@@jumbo')[0]
        found = parse_gateway(text)
        self.assertEqual((found['appliance-sn'], found['jumbo-version']), ('', ''))

    def test_no_cpstat_output_is_an_error(self):
        with self.assertRaises(ValueError):
            parse_gateway('(NULL BUF)\n@@hostname\n@@jumbo\n')


class StageTests(unittest.TestCase):
    def make(self, replies, sms=False):
        g = GwInventoryHarness(replies, sms)
        g.allgws = {'192.0.2.1': ['10.0.0.1', '10.0.0.2', '10.0.0.3'],
                    '192.0.2.2': ['10.0.0.4', '10.0.0.1']}
        g.inventory = {'192.0.2.1': ['10.0.0.1', '10.0.0.3'], '192.0.2.2': ['10.0.0.4']}
        g.failures = {'10.0.0.2': 'Check connectivity : 10.0.0.2 : Port 18208'}
        g.devtype = {'10.0.0.1': 'Gaia', '10.0.0.2': 'Gaia Embedded', '10.0.0.3': 'Gaia',
                     '10.0.0.4': 'Gaia VSX'}
        g.gwobjects = {'10.0.0.1': {'name': 'gw1'}, '10.0.0.2': {'name': 'smb1'},
                       '10.0.0.3': {'name': 'gw3'}, '10.0.0.4': {'name': 'vsx1'}}
        g.management = {'System Data': {'MDM1': {'ipv4-address': '192.0.2.9', 'type': 'MDM'}},
                        'D1': {'cma1': {'ipv4-address': '192.0.2.1', 'type': 'CMA'},
                               'clm1': {'ipv4-address': '192.0.2.5', 'type': 'CLM'}},
                        'D2': {'cma2': {'ipv4-address': '192.0.2.2', 'type': 'CMA'}}}
        g.domainlist = ['192.0.2.1', '192.0.2.2']
        return g

    def test_every_gateway_once_with_its_domain(self):
        g = self.make({'10.0.0.1': GAIA_OUT, '10.0.0.3': GAIA_OUT,
                       '10.0.0.4': CommandError('cprid_util', 1, stdout='(NULL BUF)')})
        with self.assertLogs(gwinventory_module.logger, level='WARNING'):
            g.gwinventory()
        rows = {r['gw-ip']: r for r in g.gwinventory_rows}
        self.assertEqual(sorted(rows), ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4'])
        self.assertEqual(rows['10.0.0.1'], {
            'gw-ip': '10.0.0.1', 'name': 'gw1', 'os-name': 'gw',
            'domain-name': 'D1', 'domain-ip': '192.0.2.1', 'appliance-sn': '1730BA4305',
            'appliance-model': 'Check Point 3100', 'os-version': 'R82',
            'jumbo-version': '130', 'build-number': '998000729', 'status': 'ok'})
        # os-name is what the appliance calls itself, not the object name or OS
        self.assertEqual((rows['10.0.0.3']['name'], rows['10.0.0.3']['os-name']), ('gw3', 'gw'))
        self.assertNotIn('sic-name', rows['10.0.0.1'])
        # unreachable: listed, never asked
        self.assertEqual(rows['10.0.0.2']['status'],
                         'Check connectivity : 10.0.0.2 : Port 18208')
        self.assertEqual(rows['10.0.0.2']['appliance-sn'], '')
        self.assertFalse(any('-server 10.0.0.2 ' in c for c in g.commands))
        # a CPRID failure is the row's status and a failure
        self.assertEqual(rows['10.0.0.4']['status'], 'CPRID Error : (NULL BUF)')
        # not read: no hostname
        self.assertEqual((rows['10.0.0.4']['domain-name'], rows['10.0.0.4']['os-name']),
                         ('D2', ''))
        self.assertIn('gwinventory:10.0.0.4', g.failures)
        # external interface of every gateway read, never of a VSX member
        self.assertEqual(g.external, {
            '10.0.0.1': {'name': 'gw1', 'ip': '203.0.113.70', 'interface': 'eth1',
                         'cluster': '', 'vip': ''},
            '10.0.0.3': {'name': 'gw3', 'ip': '203.0.113.70', 'interface': 'eth1',
                         'cluster': '', 'vip': ''}})

    def test_cluster_member_gets_the_vip_of_its_external_interface(self):
        g = self.make({'10.0.0.1': GAIA_OUT, '10.0.0.3': GAIA_OUT, '10.0.0.4': GAIA_OUT})
        g.clustermembers = {
            '10.0.0.1': {'cluster': 'cl', 'vips': {'eth0': '192.0.2.10',
                                                   'eth1': '203.0.113.72'}},
            '10.0.0.3': {'cluster': 'cl2', 'vips': {'eth0': '192.0.2.11'}}}
        g.gwinventory()
        self.assertEqual((g.external['10.0.0.1']['cluster'], g.external['10.0.0.1']['vip']),
                         ('cl', '203.0.113.72'))
        # no VIP on the interface the route leaves from: none listed
        self.assertEqual((g.external['10.0.0.3']['cluster'], g.external['10.0.0.3']['vip']),
                         ('cl2', ''))

    def test_vsx_member_has_no_external_interface(self):
        g = self.make({'10.0.0.1': GAIA_OUT, '10.0.0.3': GAIA_OUT, '10.0.0.4': GAIA_OUT})
        g.gwinventory()
        self.assertNotIn('10.0.0.4', g.external)
        self.assertEqual(sorted(g.external), ['10.0.0.1', '10.0.0.3'])

    def test_external_topology_text(self):
        self.assertEqual(report_module.external_text({
            '10.0.0.3': {'name': 'gw-b', 'ip': '203.0.113.3', 'interface': 'eth5'},
            '10.0.0.1': {'name': 'gw-a', 'ip': '203.0.113.1', 'interface': 'eth1'}}),
            '# gw-a\n203.0.113.1 #eth1\n# gw-b\n203.0.113.3 #eth5\n')

    def test_external_topology_text_lists_each_cluster_vip_once(self):
        member = lambda name, ip: {'name': name, 'ip': ip, 'interface': 'eth1',
                                   'cluster': 'CL', 'vip': '203.0.113.10'}
        self.assertEqual(report_module.external_text({
            '10.0.0.2': member('CL2', '203.0.113.2'),
            '10.0.0.1': member('CL1', '203.0.113.1'),
            '10.0.0.9': {'name': 'gw', 'ip': '198.51.100.1', 'interface': 'eth0',
                         'cluster': '', 'vip': ''}}),
            '# CL\n203.0.113.10 #eth1 VIP\n'
            '# CL1\n203.0.113.1 #eth1\n# CL2\n203.0.113.2 #eth1\n'
            '# gw\n198.51.100.1 #eth0\n')

    def test_mdm_runs_in_the_domain_context(self):
        g = self.make({'10.0.0.1': GAIA_OUT, '10.0.0.3': GAIA_OUT, '10.0.0.4': GAIA_OUT})
        g.gwinventory()
        cmd = next(c for c in g.commands if '-server 10.0.0.4 ' in c)
        self.assertTrue(cmd.startswith('mdsenv 192.0.2.2\ncprid_util -server 10.0.0.4 '
                                       '-verbose rexec -rcmd /bin/bash -c '))

    def test_sms_has_no_mdsenv_and_is_named_after_the_host(self):
        g = self.make({'10.0.0.1': GAIA_OUT, '10.0.0.3': TimeoutExpired('cprid_util', 120),
                       '10.0.0.4': GAIA_OUT}, sms=True)
        with patch.object(gwinventory_module.socket, 'gethostname', return_value='sms1'),              self.assertLogs(gwinventory_module.logger, level='WARNING'):
            g.gwinventory()
        self.assertTrue(all(c.startswith('cprid_util ') for c in g.commands
                            if 'show ips-status' not in c))
        rows = {r['gw-ip']: r for r in g.gwinventory_rows}
        self.assertEqual(rows['10.0.0.1']['domain-name'], 'sms1')
        self.assertEqual(rows['10.0.0.3']['status'], 'timeout')

    def test_threat_rows_carry_the_domain_ips_update(self):
        g = self.make({'10.0.0.1': GAIA_OUT, '10.0.0.3': GAIA_OUT, '10.0.0.4': GAIA_OUT})
        g.gwinventory()
        rows = {r['IP']: r for r in g.threat_rows}
        self.assertEqual(sorted(rows), ['10.0.0.1', '10.0.0.3', '10.0.0.4'])   # read ones only
        self.assertEqual(rows['10.0.0.1'], {
            'Name': 'gw1', 'IP': '10.0.0.1', 'Version': 'R82', 'IPS_Enabled': 'No',
            'IPS_Profile': '', 'IPS_Version': '', 'IPS_Last_Update': '',   # IPS off
            'Anti-Virus_Anti-Bot_Enabled': 'No', 'Access_Policy': 'Standard',
            'Access_Policy_Installed': 'Oct 22, 2026 8:12 AM', 'Threat_Policy': '',
            'Threat_Policy_Installed': ''})
        g2 = self.make({'10.0.0.1': GAIA_OUT.replace('IPS Blade is disabled', 'IPS Status: Enabled'),
                        '10.0.0.3': GAIA_OUT, '10.0.0.4': GAIA_OUT})
        g2.gwinventory()
        self.assertEqual(next(r for r in g2.threat_rows if r['IP'] == '10.0.0.1')['IPS_Last_Update'],
                         funcs_module.nice_time(datetime.fromtimestamp(1792675872)))
        # one 'show ips-status' per domain
        self.assertEqual(sum(1 for c in g.commands if 'show ips-status' in c), 2)
        self.assertEqual(sorted(rows['10.0.0.1']), sorted(THREAT_COLUMNS))

    def test_csv_columns_and_order(self):
        g = self.make({'10.0.0.1': GAIA_OUT, '10.0.0.3': GAIA_OUT, '10.0.0.4': GAIA_OUT})
        g.gwinventory()
        r = Report()
        Generator.__init__(r)
        r.gwinventory_rows = g.gwinventory_rows
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(report_module, 'fout', directory):
            r._gwinventoryfile()
            with open(Path(directory, 'topology', 'gateway_inventory.csv'), newline='',
                      encoding='utf-8') as f:
                rows = list(csv.reader(f))
        self.assertEqual(rows[0], INVENTORY_COLUMNS)
        # by domain, then name
        self.assertEqual([(row[3], row[1]) for row in rows[1:]],
                         [('D1', 'gw1'), ('D1', 'gw3'), ('D1', 'smb1'), ('D2', 'vsx1')])


if __name__ == '__main__':
    unittest.main()
