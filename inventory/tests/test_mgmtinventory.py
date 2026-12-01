"""Management inventory (topology/management_inventory, objects/inventory_mgmt): the stage."""
import sys
import unittest
from pathlib import Path
from subprocess import TimeoutExpired

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import mgmtinventory as mgmtinventory_module
from funcs import CommandError
from inventory import Generator
from mgmtinventory import MGMT_INVENTORY_COLUMNS, MgmtInventory, mgmtinventory_order

# lab MLM1 (R82.10 Jumbo 50, a VM), as MGMT_REMOTE prints it
MLM_OUT = '''
Product Name:                  SVN Foundation
SVN Foundation Version String: R82.10
SVN Foundation Build Number:   999000157
SVN Foundation Status:         OK
OS Name:                       Gaia
OS Version Level:
Appliance SN:
Appliance Name:                Standard PC (i440FX + PIIX, 1996)
Appliance Manufacturer:        Other

@@hostname
MLM1
@@jumbo
\tHOTFIX_R82_10_JUMBO_HF_MAIN\tTake:  50
@@diag
CLINFR0329  Invalid command:'show diag'.
'''

MANAGEMENT = {
    'System Data': {'MDM1': {'ipv4-address': '192.0.2.231', 'type': 'MDM'},
                    'MLM1': {'ipv4-address': '192.0.2.233', 'type': 'MLM'}},
    'Global': {'SmartEvent': {'ipv4-address': '192.0.2.235', 'type': 'SmartEvent'}},
    'HOME': {'H1': {'ipv4-address': '192.0.2.236', 'type': 'CMA', 'mds': 'MDM1'},
             'H3': {'ipv4-address': '192.0.2.238', 'type': 'CLM', 'mds': 'MLM1'},
             'LogH': {'ipv4-address': '192.0.2.50', 'type': 'Log Server'}},
    'RAS': {'R2': {'ipv4-address': '192.0.2.242', 'type': 'CMA', 'mds': 'MDM2'},
            'LogR': {'ipv4-address': '192.0.2.60', 'type': 'Log Server'}},
}


class MgmtInventoryHarness(MgmtInventory):
    """Canned runcmd replies keyed on the server IP in the command; the
    CPRID port answers unless the IP is in closed."""

    def __init__(self, replies, closed=(), sms=False):
        Generator.__init__(self)
        self.sms = sms
        self.replies = replies
        self.closed = closed
        self.commands = []
        self.management = MANAGEMENT
        self.domainlist = ['192.0.2.236']   # RAS has no CMA on this MDS

    def testconn(self, domain, ip):
        if ip in self.closed:
            self.failures[ip] = f'Check connectivity : {ip} : Port 18208'

    def runcmd(self, cmd, **kwargs):
        self.commands.append(cmd)
        if 'MDSIp' in cmd:
            return '192.0.2.231\n'
        for ip, reply in self.replies.items():
            if f'-server {ip} ' in cmd:
                if isinstance(reply, BaseException):
                    raise reply
                return reply
        raise AssertionError(f'unexpected command {cmd}')


class StageTests(unittest.TestCase):
    def test_every_server_once_in_its_cprid_context(self):
        m = MgmtInventoryHarness({'192.0.2.231': MLM_OUT, '192.0.2.233': MLM_OUT,
                                  '192.0.2.50': CommandError('cprid_util', 1,
                                                             stdout='(NULL BUF)')},
                                 closed=('192.0.2.235',))
        with self.assertLogs(mgmtinventory_module.logger, level='WARNING'):
            m.mgmtinventory()
        rows = {r['mgmt-ip']: r for r in m.mgmtinventory_rows}
        # no CMA / CLM, and no host of a domain without a CMA on this MDS
        self.assertEqual(sorted(rows), ['192.0.2.231', '192.0.2.233', '192.0.2.235',
                                        '192.0.2.50'])
        self.assertEqual(rows['192.0.2.233'], {
            'mgmt-ip': '192.0.2.233', 'name': 'MLM1', 'os-name': 'MLM1', 'type': 'MLM',
            'domain-name': 'System Data', 'domain-ip': '192.0.2.231', 'appliance-sn': '',
            'appliance-model': 'Standard PC (i440FX + PIIX, 1996)', 'os-version': 'R82.10',
            'jumbo-version': '50', 'build-number': '999000157', 'status': 'ok'})
        self.assertEqual(rows['192.0.2.235']['status'],
                         'Check connectivity : 192.0.2.235 : Port 18208')
        self.assertEqual(rows['192.0.2.50']['status'], 'CPRID Error : (NULL BUF)')
        self.assertIn('mgmtinventory:192.0.2.50', m.failures)
        # the MDS level and Global run where the shell starts; a domain host from its CMA
        self.assertEqual(m.allmgmt, {'192.0.2.231': ['192.0.2.231', '192.0.2.233',
                                                     '192.0.2.235'],
                                     '192.0.2.236': ['192.0.2.50']})
        self.assertEqual(m.inventory_mgmt, {'192.0.2.231': ['192.0.2.231', '192.0.2.233'],
                                            '192.0.2.236': ['192.0.2.50']})
        cmd = next(c for c in m.commands if '-server 192.0.2.233 ' in c)
        self.assertTrue(cmd.startswith('cprid_util -server 192.0.2.233 -verbose rexec '))
        cmd = next(c for c in m.commands if '-server 192.0.2.50 ' in c)
        self.assertTrue(cmd.startswith('mdsenv 192.0.2.236\ncprid_util -server 192.0.2.50 '))

    def test_sms_reads_every_host_from_the_sms(self):
        m = MgmtInventoryHarness({'192.0.2.231': MLM_OUT, '192.0.2.233': TimeoutExpired('x', 1),
                                  '192.0.2.235': MLM_OUT, '192.0.2.50': MLM_OUT,
                                  '192.0.2.60': MLM_OUT}, sms=True)
        m.domainlist = ['192.0.2.1']
        with self.assertLogs(mgmtinventory_module.logger, level='WARNING'):
            m.mgmtinventory()
        self.assertEqual(list(m.inventory_mgmt), ['192.0.2.1'])
        self.assertEqual(len(m.inventory_mgmt['192.0.2.1']), 5)
        self.assertFalse(any(c.startswith('mdsenv') or 'MDSIp' in c for c in m.commands))
        rows = {r['mgmt-ip']: r for r in m.mgmtinventory_rows}
        self.assertEqual(rows['192.0.2.233']['status'], 'timeout')

    def test_no_mds_ip_still_reads_the_domain_hosts(self):
        m = MgmtInventoryHarness({'192.0.2.50': MLM_OUT})
        m._mds_ip = lambda: (_ for _ in ()).throw(CommandError('x', 1))
        with self.assertLogs(mgmtinventory_module.logger, level='ERROR'):
            m.mgmtinventory()
        self.assertEqual(m.inventory_mgmt, {'192.0.2.236': ['192.0.2.50']})
        self.assertIn('mgmtinventory:mds', m.failures)

    def test_the_connectivity_test_alone_reads_nothing(self):
        # what -g runs: inventory_mgmt from the CPRID port, no cprid_util, no rows
        m = MgmtInventoryHarness({}, closed=('192.0.2.235',))
        with self.assertLogs(mgmtinventory_module.logger, level='INFO'):
            m.mgmtconnectivity()
        self.assertEqual(m.inventory_mgmt, {'192.0.2.231': ['192.0.2.231', '192.0.2.233'],
                                            '192.0.2.236': ['192.0.2.50']})
        self.assertEqual(m.mgmtinventory_rows, [])
        self.assertEqual(m.commands, ['$MDSVERUTIL MDSIp'])
        self.assertIn('192.0.2.235', m.failures)

    def test_the_read_after_the_test_does_not_test_again(self):
        m = MgmtInventoryHarness({'192.0.2.231': MLM_OUT, '192.0.2.233': MLM_OUT,
                                  '192.0.2.50': MLM_OUT})
        tested = []
        m.testconn = lambda domain, ip: tested.append(ip)
        with self.assertLogs(mgmtinventory_module.logger, level='INFO'):
            m.mgmtconnectivity()
            m.mgmtinventory()
        self.assertEqual(sorted(tested), ['192.0.2.231', '192.0.2.233', '192.0.2.235',
                                          '192.0.2.50'])
        self.assertEqual(len(m.mgmtinventory_rows), 4)
        self.assertEqual(sum(len(v) for v in m.allmgmt.values()), 4)   # listed once

    def test_rows_order_mds_level_global_then_domains(self):
        row = lambda domain, name: dict(dict.fromkeys(MGMT_INVENTORY_COLUMNS, ''),
                                        **{'domain-name': domain, 'name': name})
        rows = [row('A', 'x'), row('Global', 'se'), row('System Data', 'MLM1'),
                row('System Data', 'MDM1')]
        self.assertEqual([(r['domain-name'], r['name'])
                          for r in sorted(rows, key=mgmtinventory_order)],
                         [('System Data', 'MDM1'), ('System Data', 'MLM1'), ('Global', 'se'),
                          ('A', 'x')])


if __name__ == '__main__':
    unittest.main()
