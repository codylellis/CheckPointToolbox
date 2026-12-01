"""Build id, per-section timing, the narrowed -g and the staging swap of output/.

    python -m unittest discover -s tests -v      (from projects/inventory)
"""
import io
import json
import os
import re
import sys
import tempfile
import unittest
import zipfile
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import args as args_module
import funcs as funcs_module
import inventory as main_module
import mail as mail_module
import mgmtinventory as mgmtinventory_module
import pdf as pdf_module
import report as report_module
import test_inventory as base
import test_mgmtinventory as mi
import version
from args import Arguments
from funcs import State, swap_dirs, timing_text
from inventory import Generator
from mail import Mail
from management import FW_MGMT_SMS_TYPES, FW_MGMT_TYPES, reported_management
from report import Report


def report_state():
    """A ReportHarness filled the way ReportTests fills it."""
    return base.ReportTests('test_writefiles_produces_every_artifact').make()


def patched(directory):
    """Every module-level path of one run pointed at directory: the output folder
    is directory/output, as it is on the server."""
    out = Path(directory, 'output')
    stack = ExitStack()
    for module in (funcs_module, report_module, mail_module):
        stack.enter_context(patch.object(module, 'fout', str(out)))
    stack.enter_context(patch.object(report_module, 'invf', str(Path(directory, 'inventory.json'))))
    stack.enter_context(patch.object(report_module, 'devt', str(Path(directory, 'devtype.json'))))
    stack.enter_context(patch.object(report_module, 'fw_feed', str(Path(directory, 'feed.txt'))))
    return stack, out


class BuildTests(unittest.TestCase):
    def test_build_is_eight_hex_chars(self):
        self.assertRegex(version.BUILD, r'^[0-9a-f]{8}$')

    def test_the_summary_shows_the_build_in_html_and_text(self):
        m = base.MailHarness()
        self.assertFalse(hasattr(m, '_output_bodies'))   # one mail only: no Output mail
        for text, html in (m._bodies('a.zip'),):
            self.assertIn(f'Build: {version.BUILD}\n', text)
            self.assertIn(f'Build: {version.BUILD}</p>', html)
            # the Run time paragraph is as it was
            self.assertRegex(html, r'<p style="margin:0 0 4px 0">Run time: <b>[^<]+</b></p>')
            self.assertRegex(text, r'Run time: [^\n]+\nBuild: ')

    def test_run_json_mail_json_and_pdf_carry_the_build(self):
        with tempfile.TemporaryDirectory() as directory:
            stack, out = patched(directory)
            with stack:
                report_state().writefiles()
            run = json.loads((out / 'objects' / 'run.json').read_text())
            self.assertEqual(run['build'], version.BUILD)
            mail = json.loads((out / 'mail' / 'mail.json').read_text())
            self.assertEqual(mail['build'], version.BUILD)
            pdf = base.pdf_text((out / 'mail' / 'inventory.pdf').read_bytes())
            self.assertTrue(any(f'build {version.BUILD}' in s for s in pdf))

    def resend(self, extra):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory, 'mail')
            folder.mkdir()
            (folder / 'a.zip').write_bytes(b'x')
            (folder / 'mail.json').write_text(json.dumps(
                dict({'archive': 'a.zip', 'started': '2026-10-20T10:00:00',
                      'finished': '2026-10-20T10:47:30', 'target': 'all', 'mode': 'MDM'},
                     **extra)))
            m = base.MailHarness()
            m.resend = True
            with patch.object(mail_module, 'fout', directory), \
                 patch.object(Mail, 'ugotmail'):
                m.remail()
            return m

    def test_resend_shows_the_build_of_the_run_that_made_the_data(self):
        m = self.resend({'build': 'feedbeef'})
        self.assertNotEqual(version.BUILD, 'feedbeef')
        text, html = m._bodies('a.zip')
        self.assertIn('Build: feedbeef\n', text)
        self.assertIn('Build: feedbeef</p>', html)

    def test_resend_of_an_older_run_has_no_build_and_still_works(self):
        m = self.resend({})
        text, html = m._bodies('a.zip')
        self.assertIn('Build: unknown', text)
        self.assertIn('Build: unknown', html)
        self.assertNotIn(version.BUILD, text)

    def test_version_flag_prints_the_build_and_exits(self):
        out = io.StringIO()
        with patch.object(args_module, 'setup_logger'), \
             patch.object(sys, 'argv', ['inventory.py', '-V']), \
             redirect_stdout(out), self.assertRaises(SystemExit) as raised:
            base.ArgumentHarness().args()
        self.assertEqual(raised.exception.code, 0)
        self.assertIn(version.BUILD, out.getvalue())

    def test_start_line_in_the_log_has_the_build(self):
        fake = SimpleNamespace(failures={}, allgws={}, gw2domain={}, inventory={}, objects=[],
                               run=lambda: None, resend=False)
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(main_module, 'timingfile', str(Path(directory, 't.txt'))), \
             patch.object(main_module, 'Generator', return_value=fake), \
             patch.object(main_module, 'setup_logger'), \
             self.assertLogs(funcs_module.logger, level='INFO') as logs:
            main_module.main()
        self.assertTrue(any(f'Build: {version.BUILD}  Start Time: ' in line
                            for line in logs.output))


class TimingTests(unittest.TestCase):
    def test_a_section_that_raises_is_timed_and_the_error_goes_on(self):
        state = State()
        with self.assertRaisesRegex(RuntimeError, 'boom'):
            with state.section('groups'):
                raise RuntimeError('boom')
        seconds, note = state.timings['groups']
        self.assertGreaterEqual(seconds, 0)
        self.assertEqual(note, '')

    def test_a_section_run_twice_adds_up_and_a_self_skipped_one_stays_skipped(self):
        state = State()
        with state.section('vpn'):
            pass
        first = state.timings['vpn'][0]
        with state.section('vpn'):
            pass
        self.assertGreaterEqual(state.timings['vpn'][0], first)
        with state.section('write_swap'):
            state.skip('write_swap', 'no staging directory')
        self.assertEqual(state.timings['write_swap'], (None, 'no staging directory'))

    def test_timing_text_lists_every_section_skipped_and_not_run_ones_too(self):
        timings = {'setup': (0.04, ''), 'management': (3725.0, ''), 'groups': (None, '-g'),
                   'write_files': (2.74, '')}
        lines = timing_text('abcd1234', '-g -nu', 'target=all mode=MDM scope=fw-mgmt',
                            1000.0, 1000.0 + 3800, timings, status=2)
        text = '\n'.join(lines)
        self.assertIn('Build:    abcd1234', text)
        self.assertIn('Command:  -g -nu', text)
        self.assertIn('Scope:    target=all mode=MDM scope=fw-mgmt', text)
        self.assertIn('Started:  ', text)
        self.assertIn('Finished: ', text)
        self.assertIn('Exit:     2', text)
        labels = tuple(label for _, label in funcs_module.TIMED_SECTIONS)
        by_label = dict(l.split('  ', 1) for l in lines if l.startswith(labels))
        # one aligned column: every value starts where the longest label ends
        width = max(len(label) for label in labels) + 2
        self.assertTrue(all(l[width:width + 1].strip() for l in lines if l.startswith(labels)))
        self.assertEqual(len(by_label), len(funcs_module.TIMED_SECTIONS))
        self.assertEqual(by_label['args / setup'].strip(), '00h 00m 00s (0.0s)')
        self.assertEqual(by_label['management servers'].strip(), '01h 02m 05s')
        self.assertEqual(by_label['groups'].strip(), 'skipped (-g)')
        self.assertEqual(by_label['write: output files'].strip(), '00h 00m 03s (2.7s)')
        self.assertEqual(by_label['write: upload'].strip(), 'not run')
        self.assertTrue(lines[-1].startswith('total'))
        self.assertTrue(lines[-1].endswith('01h 03m 20s'))

    def test_the_summary_sits_next_to_the_log_and_outside_output(self):
        self.assertEqual(Path(funcs_module.timingfile).parent, Path(funcs_module.logfile).parent)
        self.assertEqual(Path(funcs_module.timingfile).name, 'timing.txt')
        self.assertNotIn(funcs_module.fout, funcs_module.timingfile)

    def run_generator(self, fwmgmt=False, novpn=False, **stage_patches):
        gen = Generator()
        gen.fwmgmt, gen.novpn = fwmgmt, novpn
        stack = ExitStack()
        for name in ('args', 'createdir', 'cleanup', 'targets', 'mgmtservers', 'mgmtconnectivity', 'mgmtinventory',
                     'gwinventory', 'exportgroups', 'exportobjects', 'exportvpn', 'writefiles'):
            stack.enter_context(patch.object(Generator, name, **stage_patches.get(name, {})))
        with stack:
            gen.run()
        return gen

    def test_run_times_each_stage_and_lists_g_skips(self):
        gen = self.run_generator(fwmgmt=True)
        for key in ('setup', 'management', 'mgmt_connectivity'):
            self.assertIsNotNone(gen.timings[key][0], key)
        for key in ('mgmtinventory', 'gwinventory', 'groups', 'objects', 'vpn'):
            self.assertEqual(gen.timings[key], (None, '-g'))

    def test_a_full_run_tests_then_reads_the_management_servers(self):
        gen = self.run_generator()
        for key in ('mgmt_connectivity', 'mgmtinventory', 'gwinventory', 'groups'):
            self.assertIsNotNone(gen.timings[key][0], key)

    def test_run_lists_nv_as_skipped(self):
        gen = self.run_generator(novpn=True)
        self.assertEqual(gen.timings['vpn'], (None, '-nv'))
        self.assertIsNotNone(gen.timings['groups'][0])

    def test_a_failing_stage_is_still_timed_and_still_just_a_failure(self):
        with self.assertLogs(funcs_module.logger, level='ERROR'):
            gen = self.run_generator(mgmtservers={'side_effect': RuntimeError('boom')})
        self.assertIn('boom', gen.failures['run:management'])
        self.assertIsNotNone(gen.timings['management'][0])
        self.assertIsNotNone(gen.timings['gwinventory'][0])   # the run went on

    def test_targets_are_timed_in_their_three_parts(self):
        gen = Generator()
        gen.targetdomain = 'd1'
        gen.domains = lambda: None
        gen.gateways = lambda domain: gen.inventory.__setitem__(domain, ['10.0.0.1'])
        gen.testconn = lambda domain, ip: None
        gen.domainlist = ['d1']
        gen.targets()
        for key in ('targets_domains', 'targets_gateways', 'targets_connectivity'):
            self.assertIsNotNone(gen.timings[key][0], key)

    def test_run_times_each_target_part_once_without_overlap(self):
        import time as time_module
        gen = Generator()
        gen.targetdomain = 'd1'
        gen.domainlist = ['d1']

        def gateways(domain):
            time_module.sleep(0.2)
            gen.inventory[domain] = ['10.0.0.1']

        gen.domains = lambda: time_module.sleep(0.1)
        gen.gateways = gateways
        gen.testconn = lambda domain, ip: time_module.sleep(0.3)
        for name in ('args', 'cleanup', 'createdir', 'mgmtservers', 'mgmtconnectivity', 'mgmtinventory',
                     'gwinventory', 'exportgroups', 'exportobjects', 'exportvpn', 'writefiles'):
            setattr(gen, name, lambda: None)
        gen.fwmgmt = True
        gen.resend = False
        gen.run()
        dom, gws, conn = (gen.timings[k][0] for k in
                          ('targets_domains', 'targets_gateways', 'targets_connectivity'))
        self.assertAlmostEqual(dom, 0.1, delta=0.08)
        self.assertAlmostEqual(gws, 0.2, delta=0.08)
        self.assertAlmostEqual(conn, 0.3, delta=0.08)
        self.assertLess(dom + gws + conn, 0.6 + 0.15)    # parts do not overlap
        self.assertNotIn('run:targets', gen.failures)

    def test_a_target_part_that_raises_is_timed_and_keeps_the_failure_key(self):
        gen = Generator()
        gen.targetdomain = 'd1'
        gen.domainlist = ['d1']

        def domains():
            raise RuntimeError('boom')

        gen.domains = domains
        with self.assertLogs(funcs_module.logger, level='ERROR'):
            gen._stage('targets', None, gen.targets)
        self.assertEqual(gen.failures['run:targets'], '[targets] : Error : boom')
        self.assertIsNotNone(gen.timings['targets_domains'][0])
        self.assertNotIn('targets_gateways', gen.timings)

    def test_the_pdf_management_title_drops_cma_clm_under_g_only(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'topology').mkdir()
            Path(directory, 'objects').mkdir()
            Path(directory, 'topology', 'management.json').write_text('{}')
            title = lambda: next(t for t, _, _ in pdf_module.load_sections(directory))
            self.assertIn('CMA / CLM', title())
            Path(directory, 'objects', 'run.json').write_text('{"scope": "fw-mgmt"}')
            self.assertNotIn('CMA', title())
            self.assertIn('MDM / MLM / SmartEvent', title())
            # after a -g run output/ has the full run's run.json: mail.json is the last run
            Path(directory, 'objects', 'run.json').write_text('{"scope": "all"}')
            Path(directory, 'mail').mkdir()
            Path(directory, 'mail', 'mail.json').write_text('{"scope": "fw-mgmt"}')
            self.assertNotIn('CMA', title())
            # the run says it outright while it writes into staging (no mail.json yet)
            first = lambda fwmgmt: next(t for t, _, _ in pdf_module.load_sections(directory, fwmgmt))
            self.assertIn('CMA / CLM', first(False))

    def main_with(self, fake, argv, existing=None):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'timing.txt')
            if existing is not None:
                path.write_text(existing)
            with patch.object(main_module, 'timingfile', str(path)), \
                 patch.object(main_module, 'Generator', return_value=fake), \
                 patch.object(main_module, 'setup_logger'), \
                 patch.object(sys, 'argv', ['inventory.py'] + argv), \
                 self.assertLogs(funcs_module.logger, level='INFO') as logs:
                try:
                    code = main_module.main()
                except SystemExit as e:
                    code = ('exit', e.code)
            text = path.read_text() if path.exists() else None
            leftovers = [p.name for p in Path(directory).iterdir() if p.name.startswith('.')]
            return code, text, logs.output, leftovers

    def fake(self, run=lambda: None, **extra):
        return SimpleNamespace(
            failures={}, allgws={}, gw2domain={}, inventory={}, objects=[], run=run,
            resend=False, targetdomain='all', sms=False, fwmgmt=True, build='abcd1234',
            timings={'setup': (1.0, ''), 'groups': (None, '-g')}, **extra)

    def test_main_writes_the_summary_and_logs_the_same_lines(self):
        code, text, log, leftovers = self.main_with(self.fake(), ['-g', '-nu'])
        self.assertEqual(code, 0)
        self.assertIn('Build:    abcd1234', text)
        self.assertIn('Command:  -g -nu', text)
        self.assertIn('scope=fw-mgmt', text)
        self.assertIn('skipped (-g)', text)
        self.assertIn('Exit:     0', text)
        self.assertEqual(leftovers, [])
        for line in text.splitlines():
            if line:
                self.assertIn(f'[timing] {line}', '\n'.join(log))

    def test_main_writes_the_summary_when_the_run_fails(self):
        def boom():
            raise RuntimeError('nope')
        code, text, log, _ = self.main_with(self.fake(run=boom), [])
        self.assertEqual(code, 1)
        self.assertIn('Exit:     1', text)
        self.assertIn('(no flags)', text)
        # and a partial failure
        fake = self.fake()
        fake.failures = {'gw': 'down'}
        code, text, _, _ = self.main_with(fake, [])
        self.assertEqual(code, 2)
        self.assertIn('Exit:     2', text)

    def test_a_resend_or_a_usage_exit_leaves_the_last_summary_alone(self):
        fake = self.fake()
        fake.resend = True
        code, text, _, _ = self.main_with(fake, ['-r'], existing='last real run')
        self.assertEqual((code, text), (0, 'last real run'))

        def usage():
            raise SystemExit(0)
        code, text, _, _ = self.main_with(self.fake(run=usage), ['-V'], existing='last real run')
        self.assertEqual((code, text), (('exit', 0), 'last real run'))

    def test_a_timing_file_that_cannot_be_written_does_not_change_the_result(self):
        with patch.object(main_module, 'timingfile', str(Path('no', 'such', 'dir', 't.txt'))), \
             patch.object(main_module, 'Generator', return_value=self.fake()), \
             patch.object(main_module, 'setup_logger'), \
             patch.object(sys, 'argv', ['inventory.py']), \
             self.assertLogs(funcs_module.logger, level='ERROR'):
            self.assertEqual(main_module.main(), 0)

    def test_the_write_phase_sections_are_timed_and_skips_listed(self):
        with tempfile.TemporaryDirectory() as directory:
            stack, out = patched(directory)
            r = report_state()
            r.email = False
            with stack:
                r.writefiles()
        for key in ('write_files', 'write_pdf', 'write_mail'):
            self.assertIsNotNone(r.timings[key][0], key)
        self.assertEqual(r.timings['write_mailsend'], (None, '-ne'))
        self.assertEqual(r.timings['write_upload'][0], None)
        self.assertEqual(r.timings['write_swap'], (None, 'no staging directory'))


class FwMgmtFilterTests(unittest.TestCase):
    MANAGEMENT = {
        'System Data': {'MDM1': {'ipv4-address': '10.9.0.1', 'type': 'MDM'},
                        'MLM1': {'ipv4-address': '10.9.0.3', 'type': 'MLM'}},
        'Global': {'SE': {'ipv4-address': '10.9.0.5', 'type': 'SmartEvent'},
                   'Mgmt': {'ipv4-address': '10.9.0.6', 'type': 'Management'}},
        'd1': {'cma1': {'ipv4-address': '10.9.0.2', 'type': 'CMA', 'mds': 'MDM1'},
               'clm1': {'ipv4-address': '10.9.0.4', 'type': 'CLM'},
               'LogH': {'ipv4-address': '10.9.0.7', 'type': 'Log Server'},
               'Sec': {'ipv4-address': '10.9.0.8', 'type': 'Secondary Management'},
               'Host': {'ipv4-address': '10.9.0.9', 'type': 'Check Point Host'}},
        'd2': {'cma2': {'ipv4-address': '10.9.0.10', 'type': 'CMA'}},
    }

    def names(self, shown):
        return {d: sorted(s) for d, s in shown.items()}

    def test_without_g_nothing_is_dropped(self):
        self.assertIs(reported_management(self.MANAGEMENT, False, False), self.MANAGEMENT)
        self.assertIs(reported_management(self.MANAGEMENT, False, True), self.MANAGEMENT)

    def test_g_keeps_only_mdm_mlm_and_smartevent(self):
        shown = reported_management(self.MANAGEMENT, True, False)
        self.assertEqual(self.names(shown), {'System Data': ['MDM1', 'MLM1'], 'Global': ['SE']})
        self.assertEqual(FW_MGMT_TYPES, ('MDM', 'MLM', 'SmartEvent'))
        # the full view is untouched: the CMAs are still there for the lookups
        self.assertIn('cma1', self.MANAGEMENT['d1'])

    def test_g_with_s_keeps_the_sms_types_too(self):
        shown = reported_management(self.MANAGEMENT, True, True)
        self.assertEqual(self.names(shown), {'System Data': ['MDM1', 'MLM1'],
                                             'Global': ['Mgmt', 'SE'], 'd1': ['Sec']})
        self.assertEqual(set(FW_MGMT_SMS_TYPES) - set(FW_MGMT_TYPES),
                         {'Management', 'Secondary Management'})

    def read_g(self, management, domainlist, sms=False):
        reply = {ip: mi.MLM_OUT for ip in ('192.0.2.231', '192.0.2.233', '192.0.2.235',
                                           '192.0.2.51', '192.0.2.1', '192.0.2.2')}
        m = mi.MgmtInventoryHarness(reply, sms=sms)
        m.fwmgmt = True
        m.management = management
        m.domainlist = domainlist
        with self.assertLogs(mgmtinventory_module.logger, level='INFO'):
            m.mgmtinventory()
        return m

    def test_the_cprid_read_skips_other_types_but_finds_a_domain_hosts_cma(self):
        management = json.loads(json.dumps(mi.MANAGEMENT))
        management['HOME']['SE2'] = {'ipv4-address': '192.0.2.51', 'type': 'SmartEvent'}
        m = self.read_g(management, ['192.0.2.236'])
        self.assertEqual(sorted(r['mgmt-ip'] for r in m.mgmtinventory_rows),
                         ['192.0.2.231', '192.0.2.233', '192.0.2.235', '192.0.2.51'])
        # the SmartEvent in a domain is still read from that domain's CMA
        self.assertEqual(m.inventory_mgmt['192.0.2.236'], ['192.0.2.51'])
        self.assertTrue(any(c.startswith('mdsenv 192.0.2.236\ncprid_util -server 192.0.2.51 ')
                            for c in m.commands))
        # no connection to the log server, the CMA or the CLM
        for ip in ('192.0.2.50', '192.0.2.60', '192.0.2.236', '192.0.2.238'):
            self.assertFalse(any(f'-server {ip} ' in c for c in m.commands), ip)
        self.assertEqual(management, json.loads(json.dumps(management)))
        self.assertIn('H1', m.management['HOME'])        # the CMA entry is still there

    def test_the_cprid_read_of_an_sms_keeps_management_and_secondary(self):
        management = {'192.0.2.1': {
            'SMS': {'ipv4-address': '192.0.2.1', 'type': 'Management'},
            'Sec': {'ipv4-address': '192.0.2.2', 'type': 'Secondary Management'},
            'SE': {'ipv4-address': '192.0.2.235', 'type': 'SmartEvent'},
            'LogH': {'ipv4-address': '192.0.2.50', 'type': 'Log Server'},
            'Host': {'ipv4-address': '192.0.2.60', 'type': 'Check Point Host'}}}
        m = self.read_g(management, ['192.0.2.1'], sms=True)
        self.assertEqual(sorted(r['mgmt-ip'] for r in m.mgmtinventory_rows),
                         ['192.0.2.1', '192.0.2.2', '192.0.2.235'])

    def write(self, r, directory):
        return base.ReportTests('test_writefiles_produces_every_artifact').write(r, directory)

    def report(self):
        r = report_state()
        r.management = json.loads(json.dumps(self.MANAGEMENT))
        return r

    def test_the_outputs_and_counts_list_only_the_g_types(self):
        with tempfile.TemporaryDirectory() as directory:
            r = self.report()
            r.fwmgmt = True
            out, _ = self.write(r, directory)
            data = json.loads((out / 'topology' / 'management.json').read_text())
            self.assertEqual({d: sorted(s) for d, s in data.items()},
                             {'System Data': ['MDM1', 'MLM1'], 'Global': ['SE']})
            feed = (out / 'feeds' / 'chkp-mgmt.txt').read_text()
            self.assertEqual(feed, '10.9.0.1 #MDM1\n10.9.0.3 #MLM1\n10.9.0.5 #SE\n')
            self.assertEqual(r.counts['Management Servers'], 3)
            self.assertEqual(len(r.management['d1']), 5)     # kept in memory
            mail = json.loads((out / 'mail' / 'mail.json').read_text())
            self.assertEqual(mail['counts']['Management Servers'], 3)
            self.assertEqual(mail['scope'], 'fw-mgmt')

    def test_the_outputs_without_g_list_everything(self):
        with tempfile.TemporaryDirectory() as directory:
            r = self.report()
            out, _ = self.write(r, directory)
            data = json.loads((out / 'topology' / 'management.json').read_text())
            self.assertEqual(data, self.MANAGEMENT)
            self.assertEqual(r.counts['Management Servers'], 10)

    def test_g_with_s_lists_the_sms_types(self):
        with tempfile.TemporaryDirectory() as directory:
            r = self.report()
            r.fwmgmt = r.sms = True
            out, _ = self.write(r, directory)
            data = json.loads((out / 'topology' / 'management.json').read_text())
            self.assertEqual(sorted(data['Global']), ['Mgmt', 'SE'])
            self.assertEqual(sorted(data['d1']), ['Sec'])
            self.assertEqual(r.counts['Management Servers'], 5)

    def test_the_mail_sections_and_header_match_the_scope(self):
        def mail(fwmgmt, sms):
            m = base.MailHarness()
            m.fwmgmt, m.sms = fwmgmt, sms
            m.targetdomain, m.domainlist = 'all', ['d1']
            return [s[0] for s in m._sections()], m._header('Inventory')[0]
        titles, header = mail(False, False)
        self.assertEqual(titles, ['Totals', 'Management Inventory', 'Gateway Inventory',
                                  'Threat Prevention (IPS / Anti-Virus / Anti-Bot)', 'Failures'])
        self.assertNotIn('-g', header)
        # -g reads nothing over CPRID: no empty inventory tables
        titles, header = mail(True, False)
        self.assertEqual(titles, ['Totals', 'Failures'])
        self.assertIn('-g: gateways and MDM / MLM / SmartEvent servers', header)
        self.assertIn("the others are the last full run's", header)
        self.assertNotIn('Secondary Management', header)
        self.assertIn('Secondary Management', mail(True, True)[1])
        m = base.MailHarness()
        m.fwmgmt = False
        note = next(s for s in m._sections() if s[0] == 'Management Inventory')[4]
        self.assertTrue(note.startswith('Every MDM / MLM / SmartEvent / log server'))

    def test_g_help_and_epilog_describe_the_narrowing(self):
        out = io.StringIO()
        with patch.object(args_module, 'setup_logger'), \
             patch.object(sys, 'argv', ['inventory.py', '-h']), \
             redirect_stdout(out), self.assertRaises(SystemExit):
            base.ArgumentHarness().args()
        text = out.getvalue()
        self.assertIn('MDM / MLM / SmartEvent', text)
        self.assertIn('Timing:', text)
        self.assertIn('.staging', text)


class StagingTests(unittest.TestCase):
    def make_generator(self):
        gen = Generator()
        gen.__dict__.update(report_state().__dict__)
        gen.email = True
        return gen

    def previous_run(self, out):
        for name, text in (('objects/stale.json', 'old'), ('topology/management.json', 'old'),
                           ('mail/mail.json', '{"build": "old"}')):
            (out / name).parent.mkdir(parents=True, exist_ok=True)
            (out / name).write_text(text)

    def test_a_good_run_replaces_the_output_and_leaves_no_stale_file(self):
        with tempfile.TemporaryDirectory() as directory:
            stack, out = patched(directory)
            with stack:
                self.previous_run(out)
                gen = self.make_generator()
                gen.cleanup()
                gen.createdir()
                staging = Path(directory, 'output.staging')
                self.assertEqual(gen.outdir, str(staging))
                # untouched and readable while the run works
                self.assertEqual((out / 'objects' / 'stale.json').read_text(), 'old')
                sent = []
                with patch.object(Report, 'ugotmail', lambda s, archive: sent.append(archive)), \
                     self.assertLogs(funcs_module.logger, level='INFO') as logs:
                    gen.writefiles()
            self.assertFalse((out / 'objects' / 'stale.json').exists())
            self.assertFalse(staging.exists())
            self.assertFalse(Path(directory, 'output.old').exists())
            self.assertIsNone(gen.outdir)
            mail = json.loads((out / 'mail' / 'mail.json').read_text())
            self.assertEqual(mail['build'], version.BUILD)
            self.assertTrue((out / 'topology' / 'management.json').read_text().startswith('{'))
            # the mail and the upload read the final path
            self.assertEqual(sent, [out / 'mail' / mail['archive']])
            self.assertTrue(sent[0].is_file())
            self.assertIsNotNone(gen.timings['write_swap'][0])
            # nothing written during the run names the staging directory
            self.assertNotIn('staging', mail['archive'])
            with zipfile.ZipFile(sent[0]) as bundle:
                names = bundle.namelist()
            self.assertTrue(names)
            self.assertFalse(any('staging' in n for n in names))
            self.assertFalse(any('staging' in line for line in logs.output), logs.output)
            self.assertFalse(any('staging' in v for v in gen.failures.values()))

    def test_the_upload_reads_the_final_output(self):
        with tempfile.TemporaryDirectory() as directory:
            stack, out = patched(directory)
            seen = []

            def tree(root):
                seen.append((root, (Path(root) / 'mail' / 'mail.json').is_file()))
                return {}
            with stack:
                gen = self.make_generator()
                gen.email = False
                gen.upload = True
                gen.cleanup()
                gen.createdir()
                with patch.object(report_module, 'Uploader') as uploader, \
                     patch.object(report_module, 'tree', tree):
                    uploader.return_value.publish.return_value = (0, [])
                    gen.writefiles()
            self.assertEqual(seen, [(str(out), True)])

    def test_a_run_that_dies_in_the_write_phase_keeps_the_previous_output(self):
        with tempfile.TemporaryDirectory() as directory:
            stack, out = patched(directory)
            with stack:
                self.previous_run(out)
                gen = self.make_generator()
                gen.cleanup()
                gen.createdir()
                with patch.object(Report, 'mailfiles', side_effect=RuntimeError('disk full')), \
                     patch.object(Report, 'ugotmail') as ugotmail, \
                     self.assertLogs(funcs_module.logger, level='ERROR') as logs, \
                     self.assertRaisesRegex(RuntimeError, 'disk full'):
                    gen.writefiles()
                ugotmail.assert_not_called()
                self.assertIn('previous outputs', '\n'.join(logs.output))
                # as the previous run left it
                self.assertEqual((out / 'objects' / 'stale.json').read_text(), 'old')
                self.assertEqual((out / 'mail' / 'mail.json').read_text(), '{"build": "old"}')
                self.assertEqual(sorted(p.name for p in out.iterdir()),
                                 ['mail', 'objects', 'topology'])
                staging = Path(directory, 'output.staging')
                self.assertTrue((staging / 'objects' / 'failures.json').is_file())
                # the next run removes it and says the outputs were kept
                with self.assertLogs(funcs_module.logger, level='INFO') as logs:
                    self.make_generator().cleanup()
                self.assertFalse(staging.exists())
                self.assertTrue(any('previous outputs' in l and 'kept' in l for l in logs.output))
                self.assertEqual((out / 'objects' / 'stale.json').read_text(), 'old')

    def test_a_failed_stage_or_pdf_is_not_fatal_and_is_swapped_in(self):
        with tempfile.TemporaryDirectory() as directory:
            stack, out = patched(directory)
            with stack:
                self.previous_run(out)
                gen = self.make_generator()
                gen.failures['run:vpn'] = '[vpn] : Error : boom'
                gen.cleanup()
                gen.createdir()
                with patch.object(Report, 'ugotmail'), \
                     patch.object(report_module, 'write_pdf', side_effect=OSError('no pdf')), \
                     self.assertLogs(funcs_module.logger, level='ERROR'):
                    gen.writefiles()
            failures = json.loads((out / 'objects' / 'failures.json').read_text())
            self.assertIn('run:vpn', failures)
            self.assertIn('pdf', failures)
            self.assertFalse((out / 'objects' / 'stale.json').exists())

    def full_run_left(self, out):
        """What a full run leaves that a -g run has no part in, and -g files it replaces."""
        files = {'objects/hosts.json': 'full', 'objects/run.json': '{"scope": "all"}',
                 'objects/groups.json': 'full', 'vpn/vpn_communities.json': 'full',
                 'topology/gateway_inventory.json': json.dumps(
                     [{'gw-ip': '10.0.0.1', 'os-name': 'gw1-host'}]),
                 'topology/management_inventory.json': 'full',
                 'topology/external_topology.json': 'full',
                 'objects/inventory.json': 'full', 'topology/management.json': 'full',
                 'informational/cluster_vip.json': 'full', 'informational/cluster_vip.csv': 'full',
                 'mail/inventory_1.zip': 'full', 'mail/mail.json': '{"build": "full"}'}
        for name, text in files.items():
            (out / name).parent.mkdir(parents=True, exist_ok=True)
            (out / name).write_text(text)

    def g_generator(self):
        gen = self.make_generator()
        gen.fwmgmt, gen.email = True, False
        gen.objects, gen.groupresult, gen.groups_unsupported = [], {}, {}
        gen.extmanaged, gen.interop, gen.interop_topology = {}, {}, []
        gen.vpn_raw, gen.vpn_communities, gen.vpn_gateways = {}, {}, {}
        gen.mgmtinventory_rows, gen.gwinventory_rows, gen.threat_rows = [], [], []
        gen.external, gen.clustervips = {}, {}
        return gen

    def test_a_g_run_replaces_only_its_own_files_and_uploads_only_those(self):
        with tempfile.TemporaryDirectory() as directory:
            stack, out = patched(directory)
            with stack:
                self.full_run_left(out)
                gen = self.g_generator()
                gen.upload = True
                gen.cleanup()
                gen.createdir()
                with patch.object(report_module, 'Uploader') as uploader, \
                     self.assertLogs(funcs_module.logger, level='INFO'):
                    uploader.return_value.publish.return_value = (0, [])
                    gen.writefiles()
            # the full run's files a -g run has no part in stay as they were
            for name in ('objects/hosts.json', 'objects/groups.json', 'vpn/vpn_communities.json',
                         'topology/management_inventory.json', 'topology/external_topology.json'):
                self.assertEqual((out / name).read_text(), 'full', name)
            self.assertEqual((out / 'objects' / 'run.json').read_text(), '{"scope": "all"}')
            # its own are replaced, and the ones it had nothing for (no cluster) removed
            self.assertNotEqual((out / 'objects' / 'inventory.json').read_text(), 'full')
            self.assertNotEqual((out / 'topology' / 'management.json').read_text(), 'full')
            self.assertTrue((out / 'objects' / 'inventory_mgmt.json').is_file())
            self.assertFalse((out / 'informational' / 'cluster_vip.json').exists())
            self.assertFalse((out / 'informational' / 'cluster_vip.csv').exists())
            mail = json.loads((out / 'mail' / 'mail.json').read_text())
            self.assertEqual(mail['scope'], 'fw-mgmt')
            self.assertEqual([p.name for p in out.glob('mail/*.zip')], [mail['archive']])
            self.assertFalse(Path(directory, 'output.staging').exists())
            # the blackbox host_name is still the gateway's own, from the full run
            bb = json.loads((out / 'blackbox' / 'blackbox_main_converted.json').read_text())
            self.assertEqual(next(t['labels']['host_name'] for t in bb
                                  if t['targets'] == ['10.0.0.1']), 'gw1-host')
            # the upload: what it wrote, deleting only stale -g files on nginx
            folder, files, owned = uploader.return_value.publish.call_args[0]
            self.assertEqual(sorted(files), gen.written)
            self.assertIn('objects/inventory.json', files)
            self.assertIn('mail/mail.json', files)
            self.assertNotIn('objects/hosts.json', files)
            self.assertNotIn('objects/run.json', files)
            self.assertIs(owned, report_module.fw_mgmt_owned)
            self.assertTrue(all(Path(p).is_file() and Path(p).parent.parent == out
                                for p in files.values()))

    def test_a_full_run_still_replaces_everything_and_uploads_all_of_it(self):
        with tempfile.TemporaryDirectory() as directory:
            stack, out = patched(directory)
            with stack:
                self.full_run_left(out)
                gen = self.make_generator()
                gen.email, gen.upload = False, True
                gen.cleanup()
                gen.createdir()
                with patch.object(report_module, 'Uploader') as uploader:
                    uploader.return_value.publish.return_value = (0, [])
                    gen.writefiles()
            self.assertFalse((out / 'vpn' / 'vpn_communities.json').read_text() == 'full')
            self.assertFalse((out / 'topology' / 'management_inventory.json').read_text() == 'full')
            self.assertFalse((out / 'mail' / 'inventory_1.zip').exists())
            _, files, owned = uploader.return_value.publish.call_args[0]
            self.assertIsNone(owned)
            self.assertIn('objects/run.json', files)

    def test_merge_dirs_of_a_first_g_run_makes_the_output(self):
        with tempfile.TemporaryDirectory() as directory:
            final, staging = Path(directory, 'output'), Path(directory, 'output.staging')
            (staging / 'objects').mkdir(parents=True)
            (staging / 'objects' / 'inventory.json').write_text('{}')
            self.assertEqual(funcs_module.merge_dirs(staging, final, lambda rel: True),
                             ['objects/inventory.json'])
            self.assertTrue((final / 'objects' / 'inventory.json').is_file())
            self.assertFalse(staging.exists())

    def test_merge_dirs_drops_folders_it_empties(self):
        with tempfile.TemporaryDirectory() as directory:
            final, staging = Path(directory, 'output'), Path(directory, 'output.staging')
            (final / 'informational').mkdir(parents=True)
            (final / 'informational' / 'cluster_vip.json').write_text('old')
            (final / 'objects').mkdir()
            (final / 'objects' / 'hosts.json').write_text('keep')
            staging.mkdir()
            funcs_module.merge_dirs(staging, final, report_module.fw_mgmt_owned)
            self.assertEqual(sorted(p.relative_to(final).as_posix() for p in final.rglob('*')),
                             ['objects', 'objects/hosts.json'])

    def test_the_pdf_failure_text_never_names_the_staging_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            staging = Path(directory, 'output.staging')
            staging.mkdir()
            with self.assertRaises(FileNotFoundError) as raised:
                pdf_module.write_pdf(staging, shown=Path(directory, 'output'))
            self.assertNotIn('staging', str(raised.exception))
            self.assertIn('output', str(raised.exception))

    def test_a_first_run_has_no_output_to_replace(self):
        with tempfile.TemporaryDirectory() as directory:
            stack, out = patched(directory)
            with stack:
                gen = self.make_generator()
                gen.email = False
                gen.cleanup()
                gen.createdir()
                gen.writefiles()
            self.assertTrue((out / 'mail' / 'mail.json').is_file())
            self.assertFalse(Path(directory, 'output.staging').exists())

    def test_swap_dirs_rolls_back_when_the_second_rename_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            final, staging = Path(directory, 'output'), Path(directory, 'output.staging')
            final.mkdir()
            (final / 'keep.json').write_text('previous')
            staging.mkdir()
            (staging / 'new.json').write_text('new')
            real, calls = os.rename, []

            def flaky(src, dst):
                calls.append((str(src), str(dst)))
                if len(calls) == 2:
                    raise OSError('rename refused')
                real(src, dst)
            with patch.object(funcs_module.os, 'rename', flaky), \
                 self.assertRaisesRegex(OSError, 'rename refused'):
                swap_dirs(staging, final)
            self.assertEqual(len(calls), 3)               # out, in (fails), back
            self.assertEqual((final / 'keep.json').read_text(), 'previous')
            self.assertFalse((final / 'new.json').exists())
            self.assertTrue((staging / 'new.json').is_file())
            self.assertFalse(Path(directory, 'output.old').exists())

    def test_swap_dirs_replaces_everything(self):
        with tempfile.TemporaryDirectory() as directory:
            final, staging = Path(directory, 'output'), Path(directory, 'output.staging')
            (final / 'a' / 'b').mkdir(parents=True)
            (final / 'a' / 'b' / 'stale.json').write_text('old')
            (staging / 'a').mkdir(parents=True)
            (staging / 'a' / 'new.json').write_text('new')
            Path(directory, 'output.old').mkdir()          # a leftover is cleared too
            swap_dirs(staging, final)
            self.assertEqual([p.relative_to(final).as_posix() for p in sorted(final.rglob('*'))],
                             ['a', 'a/new.json'])
            self.assertEqual(sorted(p.name for p in Path(directory).iterdir()), ['output'])

    def test_cleanup_puts_back_an_output_a_crash_left_as_output_old(self):
        with tempfile.TemporaryDirectory() as directory:
            old = Path(directory, 'output.old')
            old.mkdir()
            (old / 'x.json').write_text('previous')
            with patch.object(funcs_module, 'fout', str(Path(directory, 'output'))), \
                 self.assertLogs(funcs_module.logger, level='INFO'):
                base.FuncsHarness().cleanup()
            self.assertEqual(Path(directory, 'output', 'x.json').read_text(), 'previous')
            self.assertFalse(old.exists())

    def test_createdir_makes_an_empty_staging_dir_and_points_the_writers_at_it(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory, 'output')
            with patch.object(funcs_module, 'fout', str(out)):
                harness = base.FuncsHarness()
                harness.outdir = None
                harness.createdir()
            self.assertEqual(harness.outdir, str(Path(directory, 'output.staging')))
            self.assertEqual(list(Path(harness.outdir).iterdir()), [])
            self.assertFalse(out.exists())

    def test_the_writers_default_to_the_module_fout_without_a_staging_dir(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(report_module, 'fout', directory), \
                 patch.object(mail_module, 'fout', directory):
                r = base.ReportHarness()
                self.assertEqual(r._rout(), Path(directory))
                self.assertEqual(r._out(), Path(directory))
                r.outdir = str(Path(directory, 'x'))
                self.assertEqual(r._rout(), Path(directory, 'x'))
                self.assertEqual(r._out(), Path(directory, 'x'))


if __name__ == '__main__':
    unittest.main()
