"""Unit tests that run anywhere (no Check Point binaries needed).

    python -m unittest discover -s tests -v      (from projects/inventory)
"""
import csv
import io
import json
import logging
import os
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from subprocess import TimeoutExpired
from types import SimpleNamespace
from unittest.mock import patch

# the modules under test live one level up, in projects/inventory/
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import args as args_module
import checkpoint as checkpoint_module
import funcs as funcs_module
import groups as groups_module
import inventory as main_module
import mail as mail_module
import management as management_module
import objects as objects_module
import output as output_module
import pdf as pdf_module
import report as report_module
import upload as upload_module
import vpn as vpn_module
from args import Arguments
from checkpoint import Checkpoint
from funcs import CommandError, Funcs
from groups import GP, Groups
from gwinventory import INVENTORY_COLUMNS
from inventory import Generator
from mail import Mail, html_table, text_table
from management import Management, host_type
from objects import Objects, is_local
from output import Output
from report import Report


def fresh_state(obj):
    """Give a harness the same empty result containers Generator.__init__ creates."""
    Generator.__init__(obj)
    return obj


class FuncsHarness(Funcs):
    sms = True


class ArgumentHarness(Arguments):
    pass


class CheckpointHarness(Checkpoint):
    """Feed canned runcmd responses: dicts are returned as JSON, strings as-is."""
    sms = True

    def __init__(self, responses):
        fresh_state(self)
        self.sms = True
        self.responses = list(responses)
        self.commands = []
        self.kwargs = []

    def runcmd(self, cmd, **kwargs):
        self.commands.append(cmd)
        self.kwargs.append(kwargs)
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r if isinstance(r, str) else json.dumps(r)


class OutputHarness(Output):
    def __init__(self):
        fresh_state(self)


class ReportHarness(Report):
    def __init__(self):
        fresh_state(self)


class MailHarness(Mail):
    def __init__(self):
        fresh_state(self)
        self.subject = 'test subject'
        self.targetdomain = 'all'
        self.domainlist = ['d1', 'd2']
        self.counts = {'Gateways': 1, 'Interoperable Devices': 2}
        self.failures = {'gwinventory:10.0.0.1': '[gwinventory] : timeout'}


class GroupsHarness(Groups):
    """Serve 'show groups' from a listing and group/cluster lookups from a
    {('name'|'uid', reference): object} table, recording every lookup."""

    def __init__(self, listing=(), objects=None, clusters=None, fetch_group=None,
                 exclusions=(), cluster_members=None):
        fresh_state(self)
        self.listing = list(listing)
        self.objects = objects or {}
        self.clusters = clusters or {}
        self.cluster_members = cluster_members or {}
        self.fetch_group = fetch_group
        self.exclusions = list(exclusions)
        self.calls = []

    def _list_objects(self, domain, object_type, *extra, **kwargs):
        if object_type != 'groups':
            return Groups._list_objects(self, domain, object_type, *extra, **kwargs)
        return self.listing

    def _show_group(self, reference, domain, by_uid=False, sensitive_output=False):
        self.calls.append((reference, domain, by_uid))
        if self.fetch_group is not None:
            return self.fetch_group(reference, domain, by_uid=by_uid)
        return self.objects[('uid' if by_uid else 'name', reference)]

    def _show_cluster(self, reference, domain, by_uid=False, sensitive_output=False):
        self.calls.append(('cluster', reference, domain, by_uid))
        return self.clusters[('uid' if by_uid else 'name', reference)]

    def _show_cluster_member(self, reference, domain, by_uid=False, sensitive_output=False):
        self.calls.append(('cluster-member', reference, domain, by_uid))
        return self.cluster_members[('uid' if by_uid else 'name', reference)]

    def _list_groups_with_exclusion(self, domain):
        return {obj['name']: obj for obj in self.exclusions}

    def _show_group_with_exclusion(self, reference, domain, by_uid=False, sensitive_output=False):
        self.calls.append(('exclusion', reference, domain, by_uid))
        key = 'uid' if by_uid else 'name'
        return next(obj for obj in self.exclusions if obj.get(key) == reference)

    def _show_group_with_exclusion_definition(self, reference, domain, by_uid=False, sensitive_output=False):
        self.calls.append(('exclusion-definition', reference, domain, by_uid))
        key = 'uid' if by_uid else 'name'
        obj = next(obj for obj in self.exclusions if obj.get(key) == reference)
        return obj['_definition']


def group(name, *members, uid=None):
    value = {'name': name, 'type': 'group', 'members': list(members)}
    if uid is not None:
        value['uid'] = uid
    return value


def host(name, address):
    return {'name': name, 'type': 'host', 'ipv4-address': address}


def address_range(name, first, last):
    return {'name': name, 'type': 'address-range',
            'ipv4-address-first': first, 'ipv4-address-last': last}


def network(name, subnet, mask):
    return {'name': name, 'type': 'network', 'subnet4': subnet, 'mask-length4': mask}


def network6(name, subnet, mask):
    return {'name': name, 'type': 'network', 'subnet6': subnet, 'mask-length6': mask}


def exclusion(name, ipv4=(), ipv6=(), uid=None, others=(), excluded_others=(),
              except_object=None):
    value = {
        'name': name,
        'type': 'group-with-exclusion',
        'ranges': {
            'ipv4': [{'start': start, 'end': end} for start, end in ipv4],
            'ipv6': [{'start': start, 'end': end} for start, end in ipv6],
            'others': list(others),
            'excluded-others': list(excluded_others),
        },
    }
    if uid is not None:
        value['uid'] = uid
    if except_object is not None:
        value['_definition'] = {
            'name': name,
            'uid': uid,
            'type': 'group-with-exclusion',
            'except': except_object,
        }
    return value


class FakeGroups:
    def __init__(self, objects):
        self.objects = objects
        self.calls = []

    def __call__(self, reference, domain, by_uid=False):
        self.calls.append((reference, domain, by_uid))
        return self.objects[('uid' if by_uid else 'name', reference)]


def no_cluster(*args, **kwargs):
    raise AssertionError('no cluster lookup expected')


GW = {'name': 'gw1', 'ipv4-address': '10.0.0.1', 'os-name': 'Gaia',
      'externally-managed': False,
      'interfaces': [{'name': 'eth0', 'ipv4-address': '10.0.0.1',
                      'ipv4-network-mask': '255.255.255.0'}]}
GW_EXT = {'name': 'ext', 'ipv4-address': '10.0.0.9', 'os-name': 'Gaia',
          'externally-managed': True, 'interfaces': []}
SMB = {'name': 'smb1', 'ipv4-address': '10.0.0.2', 'os-name': 'Gaia Embedded',
       'externally-managed': False, 'interfaces': []}
CLUSTER = {'name': 'cl1', 'os-name': 'Gaia Embedded', 'ipv4-address': '10.0.1.10',
           'cluster-members': [
    {'name': 'cl1_m1', 'ip-address': '10.0.1.1',
     'interfaces': [{'name': 'eth1', 'ipv4-address': '10.0.1.1',
                     'ipv4-network-mask': '255.255.255.0'}]},
    {'name': 'cl1_m2', 'ip-address': '10.0.1.2', 'interfaces': [{'name': 'eth1'}]},
]}
VSX_OUT = ('Object Name: vsx_a\n    mgmt_ip: 10.0.2.1\n    other: x\n'
           'Object Name: vsx_b\n    mgmt_ip: 10.0.2.2\n')
INTEROP = {'name': 'peer1', 'type': 'interop', 'ipv4-address': '203.0.113.5',
           'interfaces': [{'name': 'eth0', 'ipv4-address': '203.0.113.5',
                           'ipv4-network-mask': '255.255.255.0'}]}
NO_INTEROP = {'objects': [], 'total': 0}


class FuncsTests(unittest.TestCase):
    def test_runcmd_passes_argv_to_bash(self):
        completed = SimpleNamespace(returncode=0, stdout="ok\n", stderr="")
        with patch.object(funcs_module, "run_bash", return_value=completed) as run:
            result = FuncsHarness().runcmd("echo ok")
        self.assertEqual(result, "ok\n")
        argv = run.call_args.args[0]
        self.assertEqual(argv[:2], ["/bin/bash", "-c"])
        self.assertIn("source /etc/profile.d/CP.sh\necho ok", argv[2])
        self.assertFalse(run.call_args.kwargs.get("shell", False))

    def test_runcmd_raises_on_nonzero_exit(self):
        completed = SimpleNamespace(returncode=3, stdout="", stderr="failed")
        with patch.object(funcs_module, "run_bash", return_value=completed):
            with self.assertRaises(CommandError) as raised:
                FuncsHarness().runcmd("false")
        self.assertEqual(raised.exception.returncode, 3)

    def test_runcmd_can_hide_sensitive_stdout_from_debug_log(self):
        completed = SimpleNamespace(
            returncode=0, stdout='{"sid": "session-secret"}\n', stderr='')
        with patch.object(funcs_module, 'run_bash', return_value=completed), \
             self.assertLogs(funcs_module.logger, level='DEBUG') as logs:
            FuncsHarness().runcmd('mgmt_cli login', sensitive_output=True)
        output = '\n'.join(logs.output)
        self.assertNotIn('session-secret', output)
        self.assertIn('[redacted]', output)

    def test_runcmd_error_falls_back_to_stdout(self):
        # mgmt_cli --format json writes API errors to stdout, not stderr
        payload = '{"code": "generic_err_invalid_parameter", "message": "bad filter"}'
        completed = SimpleNamespace(returncode=1, stdout=payload, stderr='')
        with patch.object(funcs_module, 'run_bash', return_value=completed), \
             self.assertLogs(funcs_module.logger, level='ERROR') as logs, \
             self.assertRaises(CommandError) as raised:
            FuncsHarness().runcmd('mgmt_cli -r true show logs --format json')
        self.assertIn('bad filter', str(raised.exception))
        self.assertIn('bad filter', '\n'.join(logs.output))

    def test_redact_hides_mgmt_cli_credentials(self):
        self.assertEqual(
            funcs_module.redact("mgmt_cli -m h -u api -p 's3 cret' --port 1 show logs"),
            "mgmt_cli -m h -u api -p *** --port 1 show logs")
        self.assertEqual(funcs_module.redact('mgmt_cli -m h --api-key KEY show logs'),
                         'mgmt_cli -m h --api-key *** show logs')
        self.assertEqual(funcs_module.redact('mgmt_cli login api-key KEY -m h'),
                         'mgmt_cli login api-key *** -m h')
        self.assertEqual(funcs_module.redact('mgmt_cli --session-id SID show logs'),
                         'mgmt_cli --session-id *** show logs')
        self.assertEqual(funcs_module.redact('mgmt_cli -r true -d 10.0.0.1 show groups'),
                         'mgmt_cli -r true -d 10.0.0.1 show groups')

    def test_runcmd_error_log_hides_password(self):
        completed = SimpleNamespace(returncode=1, stdout='', stderr='login failed')
        with patch.object(funcs_module, 'run_bash', return_value=completed), \
             self.assertLogs(funcs_module.logger, level='ERROR') as logs, \
             self.assertRaises(CommandError):
            FuncsHarness().runcmd('mgmt_cli -m h -u api -p secret show logs')
        self.assertNotIn('secret', '\n'.join(logs.output))
        self.assertIn('-p ***', '\n'.join(logs.output))

    def test_runcmd_check_false_returns_stdout(self):
        completed = SimpleNamespace(returncode=1, stdout="", stderr="")
        with patch.object(funcs_module, "run_bash", return_value=completed):
            self.assertEqual(FuncsHarness().runcmd("grep x", check=False), "")

    def test_empty_work_and_exception_propagation(self):
        Funcs().mp(lambda v: v, [])
        Funcs().smp(lambda a, b: a, [])

        def fail(_):
            raise RuntimeError("worker failed")

        with self.assertRaisesRegex(RuntimeError, "worker failed"):
            Funcs().mp(fail, [1])

    def test_cleanup_removes_a_leftover_staging_dir_and_keeps_output(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory, 'output')
            (out / 'objects').mkdir(parents=True)
            (out / 'objects' / 'old.json').write_text('{}')
            staging = Path(directory, 'output.staging')
            (staging / 'objects').mkdir(parents=True)
            (staging / 'objects' / 'half.json').write_text('{')
            with patch.object(funcs_module, 'fout', str(out)), \
                 self.assertLogs(funcs_module.logger, level='INFO') as logs:
                FuncsHarness().cleanup()
            self.assertFalse(staging.exists())
            self.assertEqual((out / 'objects' / 'old.json').read_text(), '{}')
            self.assertTrue(any('previous outputs' in line and 'kept' in line
                                for line in logs.output))

    def test_duration_format(self):
        self.assertEqual(funcs_module.duration(0), '00h 00m 00s')
        self.assertEqual(funcs_module.duration(3725.4), '01h 02m 05s')
        self.assertEqual(funcs_module.duration(59.6), '00h 01m 00s')
        self.assertEqual(funcs_module.duration(100 * 3600), '100h 00m 00s')

    def test_nice_time(self):
        from datetime import datetime
        self.assertEqual(funcs_module.nice_time(datetime(2026, 10, 10, 10, 0)), 'Oct 10, 2026 10:00 AM')
        self.assertEqual(funcs_module.nice_time(datetime(2026, 10, 21, 16, 8)), 'Oct 21, 2026 4:08 PM')
        self.assertEqual(funcs_module.nice_time(datetime(2026, 1, 2, 0, 5)), 'Jan 2, 2026 12:05 AM')
        self.assertEqual(funcs_module.nice_time(datetime(2026, 1, 2, 12, 0)), 'Jan 2, 2026 12:00 PM')

    def test_worker_cap(self):
        with patch.object(funcs_module, "max_workers", 4):
            self.assertEqual(Funcs._workers(100), 4)
            self.assertEqual(Funcs._workers(2), 2)
            self.assertEqual(Funcs._workers(0), 1)


class ShowLimitTests(unittest.TestCase):
    """Every mgmt_cli show: show_concurrency at once, show_attempts tries on a timeout."""

    def setUp(self):
        patcher = patch.object(funcs_module, 'show_retry_delay', 0)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_api_verb(self):
        verb = funcs_module.api_verb
        self.assertEqual(verb(['-r', 'true', '-d', 'D', 'show', 'simple-gateways']), 'show')
        self.assertEqual(verb(['--session-id', 'S', '--port', 443, 'show', 'hosts']), 'show')
        self.assertEqual(verb(['login', '-r', 'true', '-d', 'D']), 'login')
        self.assertEqual(verb(['--session-id', 'S', '--port', 443, 'logout']), 'logout')
        self.assertEqual(verb([]), '')

    def test_show_timeout_is_retried(self):
        page = {'objects': [], 'total': 0}
        cp = CheckpointHarness([TimeoutExpired('mgmt_cli', 120),
                                TimeoutExpired('mgmt_cli', 120), page])
        with self.assertLogs(funcs_module.logger, level='WARNING') as logs:
            self.assertEqual(cp._mgmt_cli('D', 'show', 'simple-gateways', 'limit', 500), page)
        self.assertEqual(len(cp.commands), 3)
        self.assertEqual(len(set(cp.commands)), 1)
        self.assertIn('attempt 2/3', '\n'.join(logs.output))

    def test_show_gives_up_after_three_timeouts(self):
        cp = CheckpointHarness([TimeoutExpired('mgmt_cli', 120)] * 4)
        with self.assertLogs(funcs_module.logger, level='WARNING') as logs, \
             self.assertRaises(TimeoutExpired):
            cp._mgmt_cli('D', 'show', 'simple-gateways', 'limit', 500)
        self.assertEqual(len(cp.commands), 3)
        self.assertIn('failed after 3 attempts', '\n'.join(logs.output))

    def test_api_timeout_reply_is_retried(self):
        reply = {'code': 'generic_err_command_timeout', 'message': 'Request timed out'}
        cp = CheckpointHarness([reply, CommandError('mgmt_cli', 1, stdout='Timeout while '
                                                    'waiting for the server'), GW])
        with self.assertLogs(funcs_module.logger, level='WARNING'):
            self.assertEqual(cp._mgmt_cli('D', 'show', 'simple-gateway', 'name', 'gw1'), GW)
        self.assertEqual(len(cp.commands), 3)

    def test_other_errors_are_not_retried(self):
        cp = CheckpointHarness([CommandError('mgmt_cli', 1, stdout='bad filter'), GW])
        with self.assertRaises(CommandError):
            cp._mgmt_cli('D', 'show', 'simple-gateway', 'name', 'gw1')
        self.assertEqual(len(cp.commands), 1)

    def test_login_is_not_retried(self):
        cp = CheckpointHarness([TimeoutExpired('mgmt_cli', 120), {'sid': 'x'}])
        with self.assertRaises(TimeoutExpired):
            cp._mgmt_json('login', '-r', 'true', '-d', 'D', sensitive_output=True)
        self.assertEqual(len(cp.commands), 1)

    def test_list_objects_page_is_retried(self):
        page = {'objects': [{'name': 'gw1'}], 'total': 1}
        cp = CheckpointHarness([TimeoutExpired('mgmt_cli', 120), page])
        with self.assertLogs(funcs_module.logger, level='WARNING'):
            self.assertEqual(cp._list_objects('D', 'simple-gateways'), [{'name': 'gw1'}])
        self.assertEqual(len(cp.commands), 2)

    def test_no_more_than_five_shows_at_once(self):
        lock = threading.Lock()
        active = peak = 0
        calls = []

        class Slow(Funcs):
            def runcmd(self, cmd, **kwargs):
                nonlocal active, peak
                with lock:
                    active += 1
                    peak = max(peak, active)
                    calls.append(cmd)
                time.sleep(0.05)
                with lock:
                    active -= 1
                return json.dumps({'objects': [], 'total': 0})

        with patch.object(funcs_module, 'show_slots', threading.BoundedSemaphore(5)):
            threads = [threading.Thread(target=Slow()._mgmt_cli,
                                        args=(f'D{i}', 'show', 'hosts'))
                       for i in range(20)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(len(calls), 20)
        self.assertEqual(peak, 5)

    def test_runcmd_timeout_names_the_redacted_command(self):
        with patch.object(funcs_module, 'run_bash',
                          side_effect=TimeoutExpired(['/bin/bash', '-c', 'x'], 120)), \
             self.assertLogs(funcs_module.logger, level='WARNING') as logs, \
             self.assertRaises(TimeoutExpired) as raised:
            FuncsHarness().runcmd('mgmt_cli --session-id SID --port 443 show hosts')
        self.assertEqual(raised.exception.cmd, 'mgmt_cli --session-id *** --port 443 show hosts')
        self.assertNotIn('SID', str(raised.exception) + '\n'.join(logs.output))

    def test_default_limits(self):
        self.assertEqual(funcs_module.show_concurrency, 5)
        self.assertEqual(funcs_module.show_attempts, 3)

    @unittest.skipUnless(os.name == 'posix', 'process groups are POSIX only')
    def test_run_bash_timeout_kills_what_bash_started(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / 'still_running'
            script = f'sleep 2\ntouch {marker}\n'
            with self.assertRaises(TimeoutExpired):
                funcs_module.run_bash(['/bin/bash', '-c', script], 0.5)
            time.sleep(2.5)
            self.assertFalse(marker.exists())

    def test_run_bash_returns_output(self):
        if os.name != 'posix':
            self.skipTest('needs /bin/bash')
        r = funcs_module.run_bash(['/bin/bash', '-c', 'echo out; echo err >&2; exit 3'], 10)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (3, 'out\n', 'err\n'))


class ArgumentTests(unittest.TestCase):
    def parse(self, argv, mail_to=("ops@example.com",)):
        with patch.object(args_module, "setup_logger"), \
             patch.object(args_module, "mail_to", list(mail_to)), \
             patch.object(args_module, "mail_from", "inv@example.com"), \
             patch.object(args_module, "mail_server", "smtp.example.com"), \
             patch.object(sys, "argv", ["inventory.py"] + argv), \
             patch("builtins.print"):
            parsed = ArgumentHarness()
            parsed.args()
        return parsed

    def log_calls(self, argv):
        """setup_logger calls of args() for argv: ([truncate flags], exit code or None)."""
        code = None
        with patch.object(args_module, "setup_logger") as setup, \
             patch.object(args_module, "mail_to", ["ops@example.com"]), \
             patch.object(args_module, "mail_from", "inv@example.com"), \
             patch.object(args_module, "mail_server", "smtp.example.com"), \
             patch.object(sys, "argv", ["inventory.py"] + argv), \
             patch.object(sys, "stderr", io.StringIO()), \
             patch("builtins.print"):
            try:
                ArgumentHarness().args()
            except SystemExit as exc:
                code = exc.code
        return [c.kwargs.get("truncate", True) for c in setup.call_args_list], code

    def test_the_log_is_replaced_only_after_the_command_line_is_good(self):
        flags, code = self.log_calls(["-m", "all"])
        self.assertEqual((flags, code), ([False, True], None))      # attached, then fresh
        flags, code = self.log_calls(["-m", "all", "-s"])           # -s needs one SMS IP
        self.assertEqual((flags, code), ([False], 2))               # a usage error: never fresh
        flags, code = self.log_calls(["--bogus"])
        self.assertEqual((flags, code), ([], 2))                    # argparse stops before any call

    def test_a_resend_never_replaces_the_log(self):
        flags, code = self.log_calls(["-r"])
        self.assertEqual((flags, code), ([False], None))

    def test_all_domains(self):
        parsed = self.parse(["-m", "all"])
        self.assertFalse(parsed.sms)
        self.assertEqual(parsed.targetdomain, "all")
        self.assertFalse(parsed.debug)

    def test_domain_list(self):
        parsed = self.parse(["-m", "192.0.2.1, 192.0.2.2", "-d"])
        self.assertEqual(parsed.targetdomain, "192.0.2.1,192.0.2.2")
        self.assertTrue(parsed.debug)

    def test_domain_list_drops_repeated_targets(self):
        parsed = self.parse(["-m", "192.0.2.1,192.0.2.2, 192.0.2.1"])
        self.assertEqual(parsed.targetdomain, "192.0.2.1,192.0.2.2")

    def test_sms_flag_with_single_ip(self):
        parsed = self.parse(["-s", "-m", "192.0.2.1"])
        self.assertTrue(parsed.sms)
        self.assertEqual(parsed.targetdomain, "192.0.2.1")

    def test_skip_flags_are_gone(self):
        # every run does every stage (-nu is back since 2026-11: no upload to nginx)
        for flag in ('-ng', '-nr'):
            with self.assertRaises(SystemExit) as raised:
                self.parse(['-m', 'all', flag])
            self.assertEqual(raised.exception.code, 2)

    def test_vpn_on_by_default_and_skipped_with_nv(self):
        self.assertFalse(self.parse(['-m', 'all']).novpn)
        self.assertTrue(self.parse(['-m', 'all', '-nv']).novpn)

    def test_sms_flag_rejects_all(self):
        with self.assertRaises(SystemExit) as raised:
            self.parse(["-s", "-m", "all"])
        self.assertEqual(raised.exception.code, 2)

    def test_invalid_ip_rejected(self):
        with self.assertRaises(SystemExit) as raised:
            self.parse(["-m", "not-an-ip"])
        self.assertEqual(raised.exception.code, 2)

    def test_no_arguments_means_every_domain(self):
        self.assertEqual(self.parse([]).targetdomain, 'all')

    def test_email_on_by_default_with_config_subject(self):
        parsed = self.parse(["-m", "all"])
        self.assertTrue(parsed.email)
        self.assertEqual(parsed.subject, args_module.mail_subject)

    def test_old_email_flag_still_works_and_subject(self):
        # cron lines from the opt-in days still pass -e
        parsed = self.parse(["-m", "all", "-e", "-sub", "Custom"])
        self.assertTrue(parsed.email)
        self.assertEqual(parsed.subject, "Custom")

    def test_no_email_needs_no_mail_config(self):
        for flag in ("-ne", "--no-email"):
            self.assertFalse(self.parse(["-m", "all", flag], mail_to=()).email)
        for argv in (["-ne", "-e"], ["-ne", "-r"]):
            with self.assertRaises(SystemExit) as raised, patch("sys.stderr"):
                self.parse(argv)
            self.assertEqual(raised.exception.code, 2)

    def test_resend_flag(self):
        self.assertFalse(self.parse([]).resend)
        with patch.object(args_module, "mail_to", ["ops@example.com"]), \
             patch.object(args_module, "mail_from", "inv@example.com"), \
             patch.object(args_module, "mail_server", "smtp.example.com"):
            self.assertTrue(self.parse(["-r"]).resend)
            self.assertTrue(self.parse(["--resend", "-sub", "Again"]).resend)
            for argv in (["-r", "-m", "192.0.2.1"], ["-r", "-s"]):
                with self.assertRaises(SystemExit) as raised:
                    self.parse(argv)
                self.assertEqual(raised.exception.code, 2)
        with self.assertRaises(SystemExit), patch("sys.stderr"):
            self.parse(["-r"], mail_to=())      # nowhere to send it

    def test_email_requires_config(self):
        with self.assertRaises(SystemExit) as raised, patch("sys.stderr"):
            self.parse(["-m", "all"], mail_to=())
        self.assertEqual(raised.exception.code, 2)

    def test_fw_mgmt_flag(self):
        self.assertFalse(self.parse([]).fwmgmt)
        for flag in ("-g", "--fw-mgmt"):
            self.assertTrue(self.parse([flag]).fwmgmt)
        self.assertTrue(self.parse(["-g", "-s", "-m", "192.0.2.1"]).fwmgmt)
        # a resend mails the last run as it was
        with self.assertRaises(SystemExit) as raised, patch("sys.stderr"):
            self.parse(["-r", "-g"])
        self.assertEqual(raised.exception.code, 2)


class CheckpointTests(unittest.TestCase):
    def test_domains_all_filters_excluded(self):
        cp = CheckpointHarness(["10.0.0.1\n10.0.0.2\n10.0.0.3\n"])
        cp.targetdomain = "all"
        with patch.object(sys.modules["checkpoint"], "exclude_domains", ["10.0.0.2"]):
            cp.domains()
        self.assertEqual(cp.domainlist, ["10.0.0.1", "10.0.0.3"])
        self.assertIn("mdsstat", cp.commands[0])

    def test_domains_list_splits_and_strips(self):
        cp = CheckpointHarness([])
        cp.targetdomain = "10.0.0.1, 10.0.0.2"
        cp.domains()
        self.assertEqual(cp.domainlist, ["10.0.0.1", "10.0.0.2"])

    def test_management_api_lists_are_paginated(self):
        cp = CheckpointHarness([
            {'objects': [{'name': 'one'}], 'total': 2},
            {'objects': [{'name': 'two'}], 'total': 2},
        ])
        objects = cp._list_objects('192.0.2.1', 'simple-gateways')
        self.assertEqual([o['name'] for o in objects], ['one', 'two'])
        self.assertIn('offset 0', cp.commands[0])
        self.assertIn('offset 1', cp.commands[1])

    def test_api_error_is_raised(self):
        cp = CheckpointHarness([{'code': 'generic_error', 'message': 'boom'}])
        with self.assertRaisesRegex(RuntimeError, 'boom'):
            cp._list_objects('192.0.2.1', 'simple-gateways')

    def test_vsx_members_single_call_pairs_name_and_ip(self):
        cp = CheckpointHarness([VSX_OUT])
        self.assertEqual(cp._vsx_members('192.0.2.1'),
                         {'10.0.2.1': 'vsx_a', '10.0.2.2': 'vsx_b'})
        self.assertEqual(len(cp.commands), 1)
        self.assertIn('queryDB_util', cp.commands[0])
        self.assertNotIn('mdsenv', cp.commands[0])  # sms harness

    def test_vsx_members_mdm_prefixes_mdsenv(self):
        cp = CheckpointHarness([''])
        cp.sms = False
        self.assertEqual(cp._vsx_members('192.0.2.1'), {})
        self.assertTrue(cp.commands[0].startswith('mdsenv 192.0.2.1 || exit 1\n'))

    def test_gateways_records_every_object_kind(self):
        cp = CheckpointHarness([
            {'objects': [{'name': 'gw1'}, {'name': 'ext'}, {'name': 'smb1'}], 'total': 3},
            GW, GW_EXT, SMB,
            {'objects': [{'name': 'cl1'}], 'total': 1},
            CLUSTER,
            VSX_OUT,
            {'objects': [{'name': 'peer1'}], 'total': 1},
            INTEROP,
        ])
        cp.gateways('192.0.2.1')

        self.assertEqual(cp.inventory, {'192.0.2.1': [
            '10.0.0.1', '10.0.0.2', '10.0.1.1', '10.0.1.2', '10.0.2.1', '10.0.2.2']})
        self.assertEqual(cp.gwscount, ['10.0.0.1'])
        self.assertEqual(cp.clcount, [])                       # cluster is Embedded
        self.assertEqual(cp.smbcount, ['10.0.0.2', '10.0.1.1', '10.0.1.2'])  # IPs, never OS names
        self.assertEqual(cp.vscount, ['10.0.2.1', '10.0.2.2'])
        self.assertEqual(cp.blackboxmain, {'10.0.0.1': 'gw1', '10.0.2.1': 'vsx_a', '10.0.2.2': 'vsx_b'})
        self.assertEqual(cp.blackboxsmb, {'10.0.0.2': 'smb1', '10.0.1.1': 'cl1_m1', '10.0.1.2': 'cl1_m2'})
        self.assertEqual(cp.fwfeed, {                         # never 'ext'
            'gw1': {'10.0.0.1': 'eth0'}, 'smb1': {'10.0.0.2': 'main'},
            'cl1_m1': {'10.0.1.1': 'eth1'}, 'cl1_m2': {'10.0.1.2': 'main'},
            'cl1': {'10.0.1.10': 'VIP'},
            'vsx_a': {'10.0.2.1': 'mgmt'}, 'vsx_b': {'10.0.2.2': 'mgmt'}})
        # the cluster VIP is kept apart, never in the inventory or the counts
        self.assertEqual(cp.clustervips, {'192.0.2.1': {'cl1': '10.0.1.10'}})
        self.assertNotIn('10.0.1.10', cp.devtype)
        self.assertEqual(cp.devtype['10.0.2.1'], 'Gaia VSX')
        self.assertEqual(cp.devtype['10.0.1.2'], 'Gaia Embedded')
        self.assertEqual(cp.topology, [
            ['gw1', 'eth0', '10.0.0.1', '255.255.255.0'],
            ['cl1_m1', 'eth1', '10.0.1.1', '255.255.255.0'],
            ['cl1_m2', 'eth1', '', ''],                        # missing keys do not abort
        ])
        self.assertEqual(cp.failures, {})
        # externally managed gateway is tracked separately, never in the exporters
        self.assertNotIn('10.0.0.9', cp.devtype)
        self.assertNotIn('10.0.0.9', cp.inventory['192.0.2.1'])
        self.assertEqual(cp.extmanaged, {'192.0.2.1': {'ext': {'ipv4-address': '10.0.0.9'}}})
        # interoperable devices: name -> ip, plus their interfaces
        self.assertEqual(cp.interop, {'192.0.2.1': {'peer1': {'ipv4-address': '203.0.113.5'}}})
        self.assertEqual(cp.interop_topology, [['peer1', 'eth0', '203.0.113.5', '255.255.255.0']])
        self.assertIn('show interoperable-devices', cp.commands[-2])
        self.assertIn('show interoperable-device name peer1', cp.commands[-1])
        # no log checks here: no 'show logs'
        self.assertFalse(any('show logs' in c for c in cp.commands))
        # object and SIC name for gateway_inventory
        self.assertEqual(cp.gwobjects['10.0.0.1'], {'name': 'gw1'})

    def test_cluster_members_know_their_cluster_and_its_interface_vips(self):
        interfaces = {'total': 3, 'objects': [
            {'name': 'eth0', 'ipv4-address': '192.0.2.10'},
            {'name': 'eth1', 'ipv6-address': '2001:db8::10', 'ipv4-address': '203.0.113.10'},
            {'name': 'sync'}]}                                  # no VIP: left out
        cp = CheckpointHarness([
            {'objects': [], 'total': 0},
            {'objects': [{'name': 'cl1'}], 'total': 1},
            dict(CLUSTER, interfaces=interfaces),
            '', NO_INTEROP])
        cp.gateways('192.0.2.1')
        vips = {'eth0': '192.0.2.10', 'eth1': '203.0.113.10'}   # IPv4 only
        self.assertEqual(cp.clustermembers, {'10.0.1.1': {'cluster': 'cl1', 'vips': vips},
                                             '10.0.1.2': {'cluster': 'cl1', 'vips': vips}})

    def test_cluster_without_a_vip_is_left_out_of_clustervips(self):
        cp = CheckpointHarness([
            {'objects': [], 'total': 0},
            {'objects': [{'name': 'aws'}], 'total': 1},
            dict(CLUSTER, name='aws', **{'ipv4-address': '0.0.0.0'}),
            '', NO_INTEROP])
        cp.gateways('192.0.2.1')
        self.assertEqual(cp.clustervips, {})
        self.assertEqual(cp.inventory, {'192.0.2.1': ['10.0.1.1', '10.0.1.2']})

    def test_domain_without_ext_or_interop_leaves_those_sets_empty(self):
        cp = CheckpointHarness([
            {'objects': [{'name': 'gw1'}], 'total': 1}, GW,
            {'objects': [], 'total': 0},
            '',
            NO_INTEROP,
        ])
        cp.gateways('192.0.2.1')
        self.assertEqual(cp.inventory, {'192.0.2.1': ['10.0.0.1']})
        self.assertEqual(cp.extmanaged, {})
        self.assertEqual(cp.interop, {})
        self.assertEqual(cp.failures, {})

    def test_fw_mgmt_reads_no_interop_and_keeps_no_externally_managed(self):
        cp = CheckpointHarness([
            {'objects': [{'name': 'gw1'}, {'name': 'ext'}], 'total': 2}, GW, GW_EXT,
            {'objects': [], 'total': 0},
            '',
        ])
        cp.fwmgmt = True
        cp.gateways('192.0.2.1')
        self.assertEqual(cp.inventory, {'192.0.2.1': ['10.0.0.1']})
        self.assertNotIn('10.0.0.9', cp.devtype)               # still never an exporter target
        self.assertEqual((cp.extmanaged, cp.interop, cp.interop_topology), ({}, {}, []))
        self.assertFalse(any('interoperable' in c for c in cp.commands))
        self.assertEqual(cp.failures, {})

    def test_interop_failure_does_not_touch_inventory(self):
        cp = CheckpointHarness([
            {'objects': [{'name': 'gw1'}], 'total': 1}, GW,
            {'objects': [], 'total': 0},
            '',
            {'code': 'generic_error', 'message': 'unsupported command'},
        ])
        cp.gateways('192.0.2.1')
        self.assertEqual(cp.inventory, {'192.0.2.1': ['10.0.0.1']})
        self.assertEqual(cp.interop, {})
        self.assertIn('unsupported command', cp.failures['interop:192.0.2.1'])
        self.assertNotIn('domain:192.0.2.1', cp.failures)

    def test_gateways_failure_is_recorded_per_domain(self):
        cp = CheckpointHarness([CommandError('mgmt_cli', 1, stderr='login failed'),
                                NO_INTEROP])
        cp.gateways('192.0.2.1')
        self.assertEqual(cp.inventory, {})
        self.assertIn('login failed', cp.failures['domain:192.0.2.1'])
        self.assertNotIn('interop:192.0.2.1', cp.failures)  # interop still ran cleanly

    def test_vsx_members_pair_by_object_block(self):
        out = ('Object Name: vsx_a\n    other: x\n'           # no mgmt_ip
               'Object Name: vsx_b\n    mgmt_ip: 10.0.2.2\n')
        cp = CheckpointHarness([out])
        with self.assertLogs(funcs_module.logger, level='WARNING'):
            self.assertEqual(cp._vsx_members('192.0.2.1'), {'10.0.2.2': 'vsx_b'})

    def test_vsx_password_is_masked_in_the_log(self):
        completed = SimpleNamespace(returncode=0, stdout='', stderr='')
        cp = CheckpointHarness([])
        cp.runcmd = Checkpoint.runcmd.__get__(cp)  # the real runcmd
        with patch.object(checkpoint_module, 'querydb_password', 's3cret'), \
             patch.object(funcs_module, 'run_bash', return_value=completed), \
             self.assertLogs(funcs_module.logger, level='DEBUG') as logs:
            cp._vsx_members('192.0.2.1')
        self.assertNotIn('s3cret', '\n'.join(logs.output))

    def test_list_objects_passes_sensitive_output_only_when_asked(self):
        page = {'objects': [], 'total': 0}
        cp = CheckpointHarness([page, page])
        cp._list_objects('D', 'simple-gateways')
        cp._list_objects('D', 'simple-gateways', sensitive_output=True)
        self.assertEqual([k.get('sensitive_output') for k in cp.kwargs], [False, True])

    def test_gateway_stage_answers_never_reach_the_debug_log(self):
        secret = 'PSK-from-the-answer-1234'
        gw = dict(GW, preSharedSecret=secret)
        cluster = {'name': 'cl1', 'os-name': 'Gaia', 'preSharedSecret': secret,
                   'cluster-members': [{'name': 'cl1_m1', 'ip-address': '10.0.3.1'}]}
        device = {'name': 'peer', 'ipv4-address': '10.9.9.9', 'interfaces': [],
                  'preSharedSecret': secret}
        answers = [
            {'objects': [dict(name='gw1', preSharedSecret=secret)], 'total': 1}, gw,
            {'objects': [dict(name='cl1', preSharedSecret=secret)], 'total': 1}, cluster,
            '',
            {'objects': [dict(name='peer', preSharedSecret=secret)], 'total': 1}, device,
        ]
        cp = CheckpointHarness([])
        cp.runcmd = Checkpoint.runcmd.__get__(cp)  # the real runcmd

        def run_bash(argv, timeout):
            reply = answers.pop(0)
            return SimpleNamespace(returncode=0, stderr='', stdout=(
                reply if isinstance(reply, str) else json.dumps(reply)))
        previous = funcs_module.logger.level
        funcs_module.logger.setLevel(logging.DEBUG)
        try:
            with patch.object(funcs_module, 'run_bash', side_effect=run_bash),                  self.assertLogs(funcs_module.logger, level='DEBUG') as logs:
                cp.gateways('192.0.2.1')
        finally:
            funcs_module.logger.setLevel(previous)
        text = '\n'.join(logs.output)
        self.assertEqual(answers, [])               # every call was made
        self.assertIn('[redacted]', text)           # and its answer was hidden
        self.assertNotIn(secret, text)
        self.assertEqual(cp.inventory, {'192.0.2.1': ['10.0.0.1', '10.0.3.1']})

    def test_vsx_failure_keeps_the_rest_of_the_domain(self):
        cp = CheckpointHarness([
            {'objects': [{'name': 'gw1'}], 'total': 1}, GW,
            {'objects': [], 'total': 0},
            CommandError('queryDB_util', 1, stderr='mdsenv failed'),
            NO_INTEROP,
        ])
        cp.gateways('192.0.2.1')
        self.assertEqual(cp.inventory, {'192.0.2.1': ['10.0.0.1']})
        self.assertIn('mdsenv failed', cp.failures['vsx:192.0.2.1'])
        self.assertNotIn('domain:192.0.2.1', cp.failures)

    def test_gateway_without_ipv4_is_skipped_not_the_domain(self):
        v6only = {'name': 'gw6', 'ipv6-address': '2001:db8::6', 'os-name': 'Gaia',
                  'externally-managed': False, 'interfaces': []}
        cluster = {'name': 'cl2', 'os-name': 'Gaia', 'cluster-members': [
            {'name': 'cl2_m1'}, {'name': 'cl2_m2', 'ip-address': '10.0.3.2'}]}
        cp = CheckpointHarness([
            {'objects': [{'name': 'gw6'}, {'name': 'gw1'}], 'total': 2}, v6only, GW,
            {'objects': [{'name': 'cl2'}], 'total': 1}, cluster,
            '',
            NO_INTEROP,
        ])
        cp.gateways('192.0.2.1')
        self.assertEqual(cp.inventory, {'192.0.2.1': ['10.0.0.1', '10.0.3.2']})
        self.assertIn('no IPv4 address', cp.failures['gateway:192.0.2.1:gw6'])
        self.assertIn('no IP address', cp.failures['gateway:192.0.2.1:cl2_m1'])
        self.assertNotIn('domain:192.0.2.1', cp.failures)

    def test_duplicate_ip_is_counted_once(self):
        member_of_gw = {'name': 'cl3', 'os-name': 'Gaia', 'cluster-members': [
            {'name': 'cl3_m1', 'ip-address': '10.0.0.1'}]}         # same IP as GW
        cp = CheckpointHarness([
            {'objects': [{'name': 'gw1'}], 'total': 1}, GW,
            {'objects': [{'name': 'cl3'}], 'total': 1}, member_of_gw,
            'Object Name: vsx_a\n    mgmt_ip: 10.0.0.1\n',
            NO_INTEROP,
        ])
        with self.assertLogs(funcs_module.logger, level='WARNING'):
            cp.gateways('192.0.2.1')
        self.assertEqual(cp.inventory, {'192.0.2.1': ['10.0.0.1']})
        self.assertEqual(cp.gwscount, ['10.0.0.1'])
        self.assertEqual(cp.clcount, [])
        self.assertEqual(cp.vscount, [])
        self.assertEqual(cp.devtype, {'10.0.0.1': 'Gaia'})
        self.assertEqual(len(cp.topology), 1)


class OutputTests(unittest.TestCase):
    def test_unreachable_gateway_is_a_failure(self):
        out = OutputHarness()
        with patch.object(output_module, 'create_connection',
                          side_effect=ConnectionRefusedError(111, 'refused')):
            out.testconn('192.0.2.1', '10.0.0.1')
        self.assertEqual(out.failures, {'10.0.0.1': 'Check connectivity : 10.0.0.1 : Port 18208'})

    def test_reachable_gateway_is_not_a_failure(self):
        out = OutputHarness()
        with patch.object(output_module, 'create_connection') as connect:
            out.testconn('192.0.2.1', '10.0.0.1')
        connect.assert_called_once_with(('10.0.0.1', 18208),
                                        timeout=output_module.conn_timeout)
        self.assertEqual(out.failures, {})

    def test_ipv6_gateway_is_probed(self):
        out = OutputHarness()
        with patch.object(output_module, 'create_connection') as connect:
            out.testconn('192.0.2.1', '2001:db8::1')
        self.assertEqual(connect.call_args.args[0], ('2001:db8::1', 18208))
        self.assertEqual(out.failures, {})

    def test_unexpected_error_is_a_failure(self):
        out = OutputHarness()
        with patch.object(output_module, 'create_connection', side_effect=ValueError('bad ip')):
            out.testconn('192.0.2.1', '10.0.0.1')
        self.assertIn('bad ip', out.failures['10.0.0.1'])


class ReportTests(unittest.TestCase):
    def make(self):
        r = ReportHarness()
        r.allgws = {'d1': ['10.0.0.1', '10.0.0.2'], 'd2': ['10.0.2.1']}
        r.inventory = {'d1': ['10.0.0.1'], 'd2': ['10.0.2.1']}
        r.failures = {'10.0.0.2': 'Check connectivity : 10.0.0.2 : Port 18208',
                      'domain:d3': '[gateways] : Error : boom'}
        r.devtype = {'10.0.0.1': 'Gaia', '10.0.0.2': 'Gaia Embedded', '10.0.2.1': 'Gaia VSX'}
        r.blackboxmain = {'10.0.0.1': 'gw1', '10.0.2.1': 'vsx_a'}
        r.blackboxsmb = {'10.0.0.2': 'smb1'}
        r.gwscount = ['10.0.0.1']
        r.smbcount = ['10.0.0.2']
        r.vscount = ['10.0.2.1']
        r.topology = [['gw1', 'eth0', '10.0.0.1', '255.255.255.0']]
        r.extmanaged = {'d1': {'ext-gw': {'ipv4-address': '10.0.0.9'}}}
        r.interop = {'d2': {'peer1': {'ipv4-address': '203.0.113.5'},
                            'peer2': {'ipv4-address': '203.0.113.6'}}}
        r.targetdomain = 'all'
        r.domainlist = ['d1', 'd2']
        r.objects = [{'domain': 'd1', 'type': 'host', 'name': 'h1', 'uid': 'uid-h1',
                      'address': '10.0.0.5', 'comments': '', 'object': {'ipv4-address': '10.0.0.5'},
                      'tags': []}]
        r.interop_topology = [['peer1', 'eth0', '203.0.113.5', '255.255.255.0']]
        r.management = {'System Data': {'MDM1': {'ipv4-address': '10.9.0.1', 'type': 'MDM'}},
                        'd1': {'cma1': {'ipv4-address': '10.9.0.2', 'type': 'CMA',
                                        'mds': 'MDM1', 'active': True}}}
        r.groupresult = {'d1': {'A': {'server': '192.0.2.4', 'pool': ('192.0.2.10', '192.0.2.20')},
                                'Empty': {}},
                         'd2': {}}
        r.groups_unsupported = {'d1': ['A: skipped unsupported member x of type y'], 'd2': []}
        r.vpn_raw = {'d1': {'meshed': {'from': 1, 'to': 1, 'total': 1, 'objects': [
            {'name': 'mesh1', 'gateways': [{'name': 'gw1'}]}]}}}
        r.vpn_communities = {'d1': {'mesh1': {
            'domain': 'd1', 'community': 'mesh1', 'type': 'meshed', 'owner_domain': 'd1',
            'gateways': ['gw1'], 'shared_secrets_configured': 0,
            **{c: None for c in vpn_module.COMMUNITY_COLUMNS
               if c not in ('domain', 'community', 'type', 'owner_domain', 'gateways',
                            'shared_secrets_configured')}}}}
        r.vpn_gateways = {'d1': {'mesh1': {'gw1': {
            'role': 'member', 'type': 'simple-gateway', 'ip': '10.0.0.1',
            'externally_managed': False, 'vpn_domain_type': 'manual', 'vpn_domain': 'net1',
            'networks': '10.1.0.0/16', 'note': '',
            'resolved': [{'name': 'net1', 'type': 'network', 'value': '10.1.0.0/16',
                          'excluded': False}]}}}}
        r.external = {'10.0.0.1': {'name': 'gw1', 'ip': '203.0.113.1', 'interface': 'eth1'}}
        r.gwobjects = {'10.0.0.1': {'name': 'gw1'}, '10.0.0.2': {'name': 'smb1'},
                       '10.0.2.1': {'name': 'vsx_a'}}
        r.inventory_mgmt = {'10.9.0.1': ['10.9.0.1']}
        r.mgmtinventory_rows = [{'mgmt-ip': '10.9.0.1', 'name': 'MDM1', 'os-name': 'mdm1',
                                 'type': 'MDM', 'domain-name': 'System Data',
                                 'domain-ip': '10.9.0.1', 'appliance-sn': '',
                                 'appliance-model': 'VM', 'os-version': 'R82.10',
                                 'jumbo-version': '50', 'build-number': '999000157',
                                 'status': 'ok'}]
        return r

    def test_writefiles_produces_every_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory, 'output')
            out.mkdir()
            with patch.object(report_module, 'fout', str(out)), \
                 patch.object(mail_module, 'fout', str(out)), \
                 patch.object(report_module, 'invf', str(Path(directory, 'inventory.json'))), \
                 patch.object(report_module, 'devt', str(Path(directory, 'devtype.json'))), \
                 patch.object(report_module, 'fw_feed', str(Path(directory, 'feed.txt'))):
                r = self.make()
                r_objects = [dict(o) for o in r.objects]
                r.writefiles()

            files = sorted(p.relative_to(out).as_posix() for p in out.rglob('*') if p.is_file())
            pairs = lambda folder, *names: [f'{folder}/{n}.{x}' for n in names
                                            for x in ('csv', 'json')]
            archive = next(out.glob('mail/inventory_*.zip'))
            self.assertEqual(files, sorted(
                # all_firewall_topology: no feed addresses here (FeedTests), so no file
                pairs('blackbox', 'blackbox_all_converted', 'blackbox_main_converted',
                      'blackbox_smb_converted')
                # gateway_inventory: no gateway read here, so no file
                + pairs('topology', 'all_gateway_topology', 'external_topology', 'management',
                        'management_inventory')
                # feeds/ holds the .txt only
                + ['feeds/chkp-mgmt.txt', 'feeds/chkp-fw_external.txt']
                # cluster_count: no cluster members, so no file
                + pairs('informational', 'device_type', 'gateway_count', 'gateway_to_domain',
                        'smb_count', 'total_object_count', 'vsx_count')
                # cluster_vip: nothing to write
                + pairs('objects', 'externally_managed', 'failures', 'groups',
                        'groups_unsupported', 'interoperable_device', 'interop_topology',
                        'inventory', 'inventory_mgmt',
                        'hosts', 'run', 'main_fw', 'smb_fw', 'all_fw')
                # vpn/: raw/ is the API's answer, one file per domain and type
                + pairs('vpn', 'vpn_communities', 'vpn_gateways')
                + ['vpn/raw/vpn_meshed_d1.json']
                # mail/: what the mail is made of
                + ['mail/inventory.pdf', 'mail/mail.json',
                   archive.relative_to(out).as_posix()]))
            self.assertTrue((out / 'mail' / 'inventory.pdf').read_bytes()
                            .startswith(b'%PDF-1.4'))
            # the archive: every report folder, never the pdf (it goes with the Summary)
            with zipfile.ZipFile(archive) as bundle:
                self.assertEqual(sorted(bundle.namelist()),
                                 [f for f in files if not f.startswith('mail/')])
            mail = json.loads((out / 'mail' / 'mail.json').read_text())
            self.assertEqual((mail['archive'], mail['target'], mail['mode'], mail['domains']),
                             (archive.name, 'all', 'MDM', ['d1', 'd2']))
            self.assertEqual(mail['counts'], r.counts)
            self.assertEqual(mail['management_inventory'], r.mgmtinventory_rows)
            self.assertEqual(mail['failures'], r.failures)
            bb, topo, feeds = out / 'blackbox', out / 'topology', out / 'feeds'
            info, objs = out / 'informational', out / 'objects'
            read_csv = lambda path: list(csv.reader(path.open(newline='', encoding='utf-8')))

            self.assertEqual(json.loads((objs / 'externally_managed.json').read_text()),
                             {'d1': {'ext-gw': {'ipv4-address': '10.0.0.9'}}})
            self.assertEqual(read_csv(objs / 'externally_managed.csv'),
                             [['domain', 'gateway', 'ipv4-address'], ['d1', 'ext-gw', '10.0.0.9']])
            self.assertEqual(json.loads((objs / 'interoperable_device.json').read_text()),
                             {'d2': {'peer1': {'ipv4-address': '203.0.113.5'},
                                     'peer2': {'ipv4-address': '203.0.113.6'}}})
            # what downstream tools read
            # one file per object type, none for a type without objects
            self.assertEqual(json.loads((objs / 'hosts.json').read_text()), r_objects)
            self.assertFalse((objs / 'networks.json').exists())
            run = json.loads((objs / 'run.json').read_text())
            self.assertEqual((run['target'], run['mode'], run['domains']),
                             ('all', 'MDM', ['d1', 'd2']))
            self.assertLessEqual(run['started'], run['finished'])   # -r's run time
            self.assertIn(['domains', '["d1", "d2"]'], read_csv(objs / 'run.csv'))
            self.assertEqual(run['object_files'], {
                'network': 'networks', 'host': 'hosts', 'service-tcp': 'services_tcp',
                'service-udp': 'services_udp'})
            self.assertEqual(read_csv(objs / 'hosts.csv'), [
                ['domain', 'name', 'address', 'ipv4-address', 'ipv6-address', 'color',
                 'comments', 'tags', 'uid'],
                ['d1', 'h1', '10.0.0.5', '10.0.0.5', '', '', '', '', 'uid-h1']])
            self.assertEqual(json.loads((topo / 'management.json').read_text()), {
                'System Data': {'MDM1': {'ipv4-address': '10.9.0.1', 'type': 'MDM'}},
                'd1': {'cma1': {'ipv4-address': '10.9.0.2', 'type': 'CMA',
                                'mds': 'MDM1', 'active': True}}})
            self.assertEqual(read_csv(topo / 'management.csv'), [
                ['domain', 'server', 'ipv4-address', 'type', 'mds', 'active'],
                ['System Data', 'MDM1', '10.9.0.1', 'MDM', '', ''],
                ['d1', 'cma1', '10.9.0.2', 'CMA', 'MDM1', 'True']])
            # the cprid context -> responsive servers, like inventory
            self.assertEqual(json.loads((objs / 'inventory_mgmt.json').read_text()),
                             {'10.9.0.1': ['10.9.0.1']})
            self.assertEqual(read_csv(objs / 'inventory_mgmt.csv'),
                             [['domain', 'server'], ['10.9.0.1', '10.9.0.1']])
            self.assertEqual(read_csv(topo / 'management_inventory.csv')[1],
                             ['10.9.0.1', 'MDM1', 'mdm1', 'MDM', 'System Data', '10.9.0.1', '',
                              'VM', 'R82.10', '50', '999000157', 'ok'])
            self.assertEqual((feeds / 'chkp-mgmt.txt').read_text(),
                             '10.9.0.1 #MDM1\n10.9.0.2 #cma1\n')
            self.assertEqual(read_csv(objs / 'interop_topology.csv'), [
                ['device', 'interface', 'ip', 'mask'],
                ['peer1', 'eth0', '203.0.113.5', '255.255.255.0']])
            self.assertEqual(read_csv(objs / 'failures.csv')[0], ['object', 'reason'])

            # every domain's groups in one json + one csv
            self.assertEqual(json.loads((objs / 'groups.json').read_text()), {
                'd1': {'A': {'pool': ['192.0.2.10', '192.0.2.20'], 'server': '192.0.2.4'},
                       'Empty': {}},
                'd2': {}})
            self.assertEqual(read_csv(objs / 'groups.csv'), [
                ['domain', 'group', 'object', 'value'],
                ['d1', 'A', 'pool', '["192.0.2.10", "192.0.2.20"]'],
                ['d1', 'A', 'server', '"192.0.2.4"'],
                ['d1', 'Empty', '', '']])
            # a domain with nothing skipped is left out
            self.assertEqual(json.loads((objs / 'groups_unsupported.json').read_text()),
                             {'d1': ['A: skipped unsupported member x of type y']})

            # gateway_to_domain is populated before it is written (an earlier version wrote {})
            self.assertEqual(json.loads((info / 'gateway_to_domain.json').read_text()),
                             {'10.0.0.1': 'd1', '10.0.0.2': 'd1', '10.0.2.1': 'd2'})

            # exporter format (no gateway read here, so host_name falls back to the
            # object name, like sic_name); the csv has one row per target
            smb = json.loads((bb / 'blackbox_smb_converted.json').read_text())
            self.assertEqual(smb, [{'targets': ['10.0.0.2'],
                                    'labels': {'host_name': 'smb1', 'sic_name': 'smb1', 'domain': 'd1',
                                               'OS': 'Gaia Embedded', 'IP': '10.0.0.2'}}])
            self.assertEqual(read_csv(bb / 'blackbox_smb_converted.csv'), [
                ['target', 'host_name', 'sic_name', 'domain', 'OS', 'IP'],
                ['10.0.0.2', 'smb1', 'smb1', 'd1', 'Gaia Embedded', '10.0.0.2']])
            allx = json.loads((bb / 'blackbox_all_converted.json').read_text())
            self.assertEqual([e['targets'][0] for e in allx], ['10.0.0.1', '10.0.2.1', '10.0.0.2'])

            # objects/: gateway IP -> name, all_fw is main_fw + smb_fw
            main_fw = json.loads((objs / 'main_fw.json').read_text())
            smb_fw = json.loads((objs / 'smb_fw.json').read_text())
            self.assertEqual(smb_fw, {'10.0.0.2': 'smb1'})
            self.assertEqual(list(main_fw), ['10.0.0.1', '10.0.2.1'])
            self.assertEqual(json.loads((objs / 'all_fw.json').read_text()), {**main_fw, **smb_fw})
            self.assertEqual(read_csv(objs / 'smb_fw.csv'), [['gateway', 'name'], ['10.0.0.2', 'smb1']])

            self.assertEqual((feeds / 'chkp-fw_external.txt').read_text(),
                             '# gw1\n203.0.113.1 #eth1\n')
            self.assertEqual(read_csv(topo / 'external_topology.csv'), [
                ['gateway', 'gateway_ip', 'ip', 'interface', 'cluster', 'vip'],
                ['gw1', '10.0.0.1', '203.0.113.1', 'eth1', '', '']])

            # every gateway found, with its interfaces (allgws + topology)
            self.assertEqual(json.loads((topo / 'all_gateway_topology.json').read_text()), {
                'd1': {'10.0.0.1': {'name': 'gw1', 'responsive': True, 'interfaces': [
                           {'interface': 'eth0', 'ip': '10.0.0.1', 'mask': '255.255.255.0'}]},
                       '10.0.0.2': {'name': 'smb1', 'responsive': False, 'interfaces': []}},
                'd2': {'10.0.2.1': {'name': 'vsx_a', 'responsive': True, 'interfaces': []}}})
            self.assertEqual(read_csv(topo / 'all_gateway_topology.csv'), [
                ['domain', 'gateway', 'gateway_ip', 'responsive', 'interface', 'ip', 'mask'],
                ['d1', 'gw1', '10.0.0.1', 'True', 'eth0', '10.0.0.1', '255.255.255.0'],
                ['d1', 'smb1', '10.0.0.2', 'False', '', '', ''],
                ['d2', 'vsx_a', '10.0.2.1', 'True', '', '', '']])

            self.assertEqual(read_csv(info / 'total_object_count.csv'), [
                ['object', 'count'],
                ['Blackbox Main Gateways', '2'], ['Blackbox SMB Gateways', '1'],
                ['Gateways', '1'], ['Cluster Members', '0'], ['VSX Gateways', '1'],
                ['SMB Gateways', '1'], ['All Gateways', '3'],
                ['Gateways Inventoried (gateway_inventory)', '0'],
                ['Gateways With An External Interface', '1'],
                ['Externally Managed Gateways', '1'], ['Interoperable Devices', '2'],
                ['Management Servers', '2'],
                ['Management Servers Inventoried (management_inventory)', '1'],
                ['Network Groups', '2'], ['Objects', '1'],
                ['Networks', '0'], ['Hosts', '1'], ['TCP Services', '0'], ['UDP Services', '0'],
                ['VPN Communities', '1']])
            self.assertEqual(json.loads((info / 'total_object_count.json').read_text())['Hosts'], 1)
            self.assertEqual(read_csv(info / 'smb_count.csv'), [['ip'], ['10.0.0.2']])
            self.assertEqual(json.loads((info / 'smb_count.json').read_text()), ['10.0.0.2'])

            # symlink targets refreshed from the responsive inventory
            self.assertEqual(json.loads(Path(directory, 'inventory.json').read_text()),
                             {'d1': ['10.0.0.1'], 'd2': ['10.0.2.1']})
            self.assertTrue(Path(directory, 'devtype.json').exists())

    def test_writefiles_mails_only_when_asked(self):
        for email in (False, True):
            with tempfile.TemporaryDirectory() as directory:
                out = Path(directory, 'output')
                out.mkdir()
                r = self.make()
                r.email = email
                with patch.object(report_module, 'fout', str(out)), \
                     patch.object(mail_module, 'fout', str(out)), \
                     patch.object(report_module, 'invf', str(Path(directory, 'inventory.json'))), \
                     patch.object(report_module, 'devt', str(Path(directory, 'devtype.json'))), \
                     patch.object(report_module, 'fw_feed', str(Path(directory, 'feed.txt'))), \
                     patch.object(Report, 'ugotmail') as ugotmail:
                    r.writefiles()
                # mail/ is written either way, so -r can send it later
                archive = next(out.glob('mail/inventory_*.zip'))
                self.assertTrue((out / 'mail' / 'mail.json').is_file())
                self.assertEqual(ugotmail.called, email)
                if email:
                    ugotmail.assert_called_once_with(archive)
                self.assertEqual(r.counts['Interoperable Devices'], 2)

    def write(self, r, directory, previous=None):
        out = Path(directory, 'output')
        out.mkdir(exist_ok=True)
        invf = Path(directory, 'inventory.json')
        if previous is not None:
            invf.write_text(json.dumps(previous), encoding='utf-8')
        with patch.object(report_module, 'fout', str(out)), \
             patch.object(mail_module, 'fout', str(out)), \
             patch.object(report_module, 'invf', str(invf)), \
             patch.object(report_module, 'devt', str(Path(directory, 'devtype.json'))), \
             patch.object(report_module, 'fw_feed', str(Path(directory, 'feed.txt'))):
            r.writefiles()
        return out, invf

    def test_exporter_targets_kept_when_most_gateways_are_lost(self):
        with tempfile.TemporaryDirectory() as directory:
            previous = {'d1': [f'10.0.0.{i}' for i in range(1, 11)]}
            out, invf = self.write(self.make(), directory, previous)   # 2 of 10
            self.assertEqual(json.loads(invf.read_text()), previous)
            self.assertFalse(Path(directory, 'devtype.json').exists())
            failures = json.loads((out / 'objects' / 'failures.json').read_text())
            self.assertIn('left unchanged', failures['targets'])

    def test_exporter_targets_kept_when_nothing_answered(self):
        with tempfile.TemporaryDirectory() as directory:
            r = self.make()
            r.inventory = {}
            out, invf = self.write(r, directory)
            self.assertFalse(invf.exists())
            self.assertIn('targets', json.loads((out / 'objects' / 'failures.json').read_text()))

    def test_exporter_targets_refreshed_within_ratio(self):
        with tempfile.TemporaryDirectory() as directory:
            previous = {'d1': ['10.0.0.1', '10.0.0.2', '10.0.0.3']}
            out, invf = self.write(self.make(), directory, previous)   # 2 of 3
            self.assertEqual(json.loads(invf.read_text()),
                             {'d1': ['10.0.0.1'], 'd2': ['10.0.2.1']})
            self.assertNotIn('targets', json.loads((out / 'objects' / 'failures.json').read_text()))
            self.assertEqual(list(Path(directory).glob('.*.tmp')), [])

    def test_ip_in_two_domains_keeps_the_first(self):
        with tempfile.TemporaryDirectory() as directory:
            r = self.make()
            r.allgws = {'d1': ['10.0.0.1'], 'd2': ['10.0.0.1']}
            with self.assertLogs(funcs_module.logger, level='WARNING'):
                out, _ = self.write(r, directory)
            self.assertEqual(json.loads((out / 'informational' / 'gateway_to_domain.json')
                                        .read_text()), {'10.0.0.1': 'd1'})

    def test_pdf_failure_reaches_failures_json(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(report_module, 'write_pdf', side_effect=RuntimeError('no pdf')):
            out, _ = self.write(self.make(), directory)
            self.assertIn('no pdf', json.loads((out / 'objects' / 'failures.json').read_text())['pdf'])

    def test_exporter_host_name_is_the_gateway_hostname(self):
        # host_name: what the box calls itself; sic_name: the object name.
        # A gateway that was not read (empty os-name) keeps the object name.
        with tempfile.TemporaryDirectory() as directory:
            r = self.make()
            r.gwinventory_rows = [
                {**dict.fromkeys(INVENTORY_COLUMNS, ''),
                 'gw-ip': '10.0.0.2', 'name': 'smb1', 'os-name': 'smb-1590', 'status': 'ok'},
                {**dict.fromkeys(INVENTORY_COLUMNS, ''),
                 'gw-ip': '10.0.0.1', 'name': 'gw1', 'status': 'timeout'}]
            out, _ = self.write(r, directory)
            labels = {e['targets'][0]: e['labels'] for e in
                      json.loads((out / 'blackbox' / 'blackbox_all_converted.json').read_text())}
            self.assertEqual((labels['10.0.0.2']['host_name'], labels['10.0.0.2']['sic_name']),
                             ('smb-1590', 'smb1'))
            self.assertEqual((labels['10.0.0.1']['host_name'], labels['10.0.0.1']['sic_name']),
                             ('gw1', 'gw1'))
            with (out / 'blackbox' / 'blackbox_smb_converted.csv').open(newline='', encoding='utf-8') as f:
                self.assertEqual(list(csv.reader(f))[1],
                                 ['10.0.0.2', 'smb-1590', 'smb1', 'd1', 'Gaia Embedded', '10.0.0.2'])

    def g_state(self):
        """make() as a -g run leaves it: nothing read over CPRID, no objects."""
        r = self.make()
        r.fwmgmt = True
        r.objects, r.groupresult, r.groups_unsupported = [], {}, {}
        r.extmanaged, r.interop, r.interop_topology = {}, {}, []
        r.vpn_raw, r.vpn_communities, r.vpn_gateways = {}, {}, {}
        r.mgmtinventory_rows, r.gwinventory_rows, r.threat_rows, r.external = [], [], [], {}
        return r

    def test_fw_mgmt_run_writes_only_its_own_files_and_no_run_json(self):
        with tempfile.TemporaryDirectory() as directory:
            r = self.g_state()
            out, _ = self.write(r, directory)
            objs = out / 'objects'
            # the full run's run.json describes the objects a -g run keeps
            self.assertFalse((objs / 'run.json').exists())
            for name in ('hosts', 'groups', 'externally_managed', 'interoperable_device'):
                self.assertFalse((objs / f'{name}.json').exists(), name)
            for name in ('main_fw', 'all_fw', 'inventory', 'inventory_mgmt'):
                self.assertTrue((objs / f'{name}.json').exists(), name)
            self.assertTrue((out / 'blackbox' / 'blackbox_all_converted.json').exists())
            self.assertFalse((out / 'vpn').exists())
            for name in ('management_inventory', 'gateway_inventory', 'threat_IPS_AV_AB_report',
                         'external_topology'):
                self.assertFalse((out / 'topology' / f'{name}.json').exists(), name)
            for label in report_module.FW_MGMT_NO_COUNTS + ('Objects', 'Hosts', 'VPN Communities'):
                self.assertNotIn(label, r.counts)
            self.assertIn('All Gateways', r.counts)
            self.assertIn('firewall / management only (-g', r._header('Inventory')[0])
            self.assertEqual(json.loads((out / 'mail' / 'mail.json').read_text())['scope'],
                             'fw-mgmt')
            # every file it wrote is one a -g run owns, so a later -g run replaces it
            written = [p.relative_to(out).as_posix() for p in out.rglob('*') if p.is_file()]
            self.assertEqual([f for f in written if not report_module.fw_mgmt_owned(f)], [])

    def test_fw_mgmt_blackbox_host_names_come_from_the_last_full_run(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory, 'output')
            (out / 'topology').mkdir(parents=True)
            (out / 'topology' / 'gateway_inventory.json').write_text(json.dumps(
                [{'gw-ip': '10.0.0.1', 'os-name': 'gw1-host'}, {'gw-ip': '10.0.2.1', 'os-name': ''}]))
            r = self.g_state()
            with patch.object(report_module, 'fout', str(out)):
                self.assertEqual(r._hostnames(), {'10.0.0.1': 'gw1-host'})
                r.fwmgmt = False                                 # a full run reads its own
                self.assertEqual(r._hostnames(), {})

    def test_full_run_json_has_scope_all_and_object_files(self):
        with tempfile.TemporaryDirectory() as directory:
            out, _ = self.write(self.make(), directory)
            run = json.loads((out / 'objects' / 'run.json').read_text())
            self.assertEqual(run['scope'], 'all')
            self.assertIn('hosts', run['object_files'].values())


class FeedTests(unittest.TestCase):
    def test_feed_collects_every_interface_and_vip(self):
        gw = {'name': 'gw1', 'ipv4-address': '10.0.0.1', 'ipv6-address': '2001:db8::1',
              'os-name': 'Gaia', 'externally-managed': False,
              'interfaces': [{'name': 'eth0', 'ipv4-address': '10.0.0.1', 'ipv6-address': ''},
                             {'name': 'eth1', 'ipv4-address': '172.16.0.1'},
                             {'name': 'eth2', 'ipv4-address': '0.0.0.0'}]}
        cluster = {'name': 'cxl', 'os-name': 'Gaia', 'ipv4-address': '10.0.1.10',
                   'interfaces': {'objects': [
                       {'name': 'eth0', 'ipv4-address': '10.0.1.10'},
                       {'name': 'eth1', 'ipv4-address': '172.16.1.1', 'ipv6-address': ''},
                       {'name': 'sync', 'ipv4-address': ''}], 'total': 3},
                   'cluster-members': [
                       {'name': 'cxl1', 'ip-address': '10.0.1.1',
                        'interfaces': [{'name': 'eth0', 'ipv4-address': '10.0.1.1'},
                                       {'name': 'eth1', 'ipv4-address': '172.16.1.2'}]}]}
        cloud = {'name': 'aws', 'os-name': 'Gaia', 'ipv4-address': '0.0.0.0',
                 'interfaces': {'objects': [], 'total': 0},
                 'cluster-members': [{'name': 'aws1', 'ip-address': '198.51.100.18',
                                      'interfaces': []}]}
        cp = CheckpointHarness([
            {'objects': [{'name': 'gw1'}], 'total': 1}, gw,
            {'objects': [{'name': 'cxl'}, {'name': 'aws'}], 'total': 2}, cluster, cloud,
            'Object Name: vsx_a\n    mgmt_ip: 10.0.2.1\n', NO_INTEROP])
        cp.gateways('192.0.2.1')
        self.assertEqual(cp.fwfeed, {
            'gw1': {'10.0.0.1': 'eth0', '2001:db8::1': 'main', '172.16.0.1': 'eth1'},
            'cxl1': {'10.0.1.1': 'eth0', '172.16.1.2': 'eth1'},
            'cxl': {'10.0.1.10': 'eth0', '172.16.1.1': 'eth1'},
            'aws1': {'198.51.100.18': 'main'},
            'aws': {},                                     # 0.0.0.0 and nothing else
            'vsx_a': {'10.0.2.1': 'mgmt'}})
        self.assertIn('show simple-cluster name cxl limit-interfaces 10000', cp.commands[3])
        self.assertEqual(cp.failures, {})
        self.assertEqual(report_module.feed_text(cp.fwfeed),
                         '#aws1\n198.51.100.18 # main\n'
                         '#cxl\n10.0.1.10 # eth0\n172.16.1.1 # eth1\n'
                         '#cxl1\n10.0.1.1 # eth0\n172.16.1.2 # eth1\n'
                         '#gw1\n10.0.0.1 # eth0\n2001:db8::1 # main\n172.16.0.1 # eth1\n'
                         '#vsx_a\n10.0.2.1 # mgmt\n')

    def test_cluster_with_unread_interfaces_is_a_failure(self):
        cluster = {'name': 'big', 'os-name': 'Gaia', 'ipv4-address': '10.0.1.10',
                   'interfaces': {'objects': [{'name': 'eth0', 'ipv4-address': '10.0.1.10'}],
                                  'total': 2},
                   'cluster-members': []}
        cp = CheckpointHarness([{'objects': [], 'total': 0},
                                {'objects': [{'name': 'big'}], 'total': 1}, cluster,
                                '', NO_INTEROP])
        cp.gateways('192.0.2.1')
        self.assertIn('has 2 interfaces, only 1 read', cp.failures['cluster:192.0.2.1:big'])
        self.assertEqual(cp.fwfeed, {'big': {'10.0.1.10': 'eth0'}})

    def test_same_name_in_two_domains_is_one_entry(self):
        cp = CheckpointHarness([])
        cp._feed('gw1', ('10.0.0.1', '10.0.0.1', 'not-an-ip', None))
        cp._feed('gw1', ('10.0.0.2',), [{'name': 'eth3', 'ipv4-address': '10.0.0.1'}])
        # each IP once, keeping the first label it was given
        self.assertEqual(cp.fwfeed, {'gw1': {'10.0.0.1': 'main', '10.0.0.2': 'main'}})

    def test_management_text(self):
        # management order; a repeated IP or a server without one is left out
        self.assertEqual(report_module.management_text({
            'System Data': {'MDM1': {'ipv4-address': '192.168.1.231', 'type': 'MDM'},
                            'MDM2': {'ipv4-address': '192.168.1.232', 'type': 'MDM'}},
            'Global': {'nameless': {'type': 'SmartEvent'}},
            'HOME': {'H1': {'ipv4-address': '192.168.1.236', 'type': 'CMA'},
                     'again': {'ipv4-address': '192.168.1.231', 'type': 'Log Server'}}}),
            '192.168.1.231 #MDM1\n192.168.1.232 #MDM2\n192.168.1.236 #H1\n')
        self.assertEqual(report_module.management_text({}), '')

    def test_feed_file_and_refresh(self):
        r = ReportTests().make()
        r.fwfeed = {'gw1': {'10.0.0.1': 'eth0'}, 'cl': {'10.0.1.10': 'VIP'}}
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory, 'output')
            out.mkdir()
            served = Path(directory, 'feed.txt')
            with patch.object(report_module, 'fout', str(out)), \
                 patch.object(mail_module, 'fout', str(out)), \
                 patch.object(report_module, 'invf', str(Path(directory, 'inventory.json'))), \
                 patch.object(report_module, 'devt', str(Path(directory, 'devtype.json'))), \
                 patch.object(report_module, 'fw_feed', str(Path(directory, 'feed.txt'))), \
                 patch.object(report_module, 'fw_feed', str(served)):
                r.writefiles()
                text = '#cl\n10.0.1.10 # VIP\n#gw1\n10.0.0.1 # eth0\n'
                self.assertEqual(sorted(p.name for p in (out / 'feeds').iterdir()),
                                 ['chkp-fw_all.txt', 'chkp-fw_external.txt',
                                  'chkp-mgmt.txt'])
                self.assertTrue((out / 'topology' / 'all_firewall_topology.csv').exists())
                self.assertTrue((out / 'topology' / 'all_firewall_topology.json').exists())
                self.assertEqual((out / 'feeds' / 'chkp-fw_all.txt').read_text(), text)
                self.assertEqual(served.read_text(), text)

                # a run that lost most gateways leaves the served feed alone
                r.inventory = {}
                r.fwfeed = {'gw1': {'10.0.0.1': 'eth0'}}
                r.writefiles()
                self.assertEqual((out / 'feeds' / 'chkp-fw_all.txt').read_text(),
                                 '#gw1\n10.0.0.1 # eth0\n')
                self.assertEqual(served.read_text(), text)
                self.assertIn('feed.txt left unchanged', r.failures['targets'])

    def test_feed_over_the_object_limit_is_a_failure(self):
        r = ReportHarness()
        r.fwfeed = {'gw1': {'10.0.0.1': 'a', '10.0.0.2': 'b', '10.0.0.3': 'c'}}
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(report_module, 'fout', directory), \
             patch.object(report_module, 'FEED_MAX_IPS', 2):
            r._feedfile()
        self.assertIn('3 addresses', r.failures['report:feed_size'])


class MailTests(unittest.TestCase):
    def test_totals_leave_out_the_blackbox_and_external_counts(self):
        m = MailHarness()
        m.counts = {'Blackbox Main Gateways': 4, 'Blackbox SMB Gateways': 0, 'Gateways': 2,
                    'Gateways With An External Interface': 4, 'Hosts': 45}
        totals = next(s for s in m._sections() if s[0] == 'Totals')
        self.assertEqual(totals[2], [(2, 'Gateways'), (45, 'Hosts')])
        self.assertIn('out-of-the-box', totals[4])

    def test_totals_is_the_first_table(self):
        m = MailHarness()
        self.assertEqual([s[0] for s in m._sections()],
                         ['Totals', 'Management Inventory', 'Gateway Inventory',
                          'Threat Prevention (IPS / Anti-Virus / Anti-Bot)',
                          'Failures'])        # no VPN communities (skipped / none): no table

    def test_threat_table_headers_have_no_underscores(self):
        m = MailHarness()
        threat = next(s for s in m._sections() if s[0].startswith('Threat Prevention'))
        self.assertIn('IPS Last Update', threat[1])
        self.assertIn('Threat Policy Installed', threat[1])
        self.assertFalse(any('_' in h for h in threat[1]))

    def test_empty_sections_say_none(self):
        self.assertIn('>none<', html_table(('A', 'B'), []))
        self.assertIn('<tr><td colspan="2"', html_table(('A', 'B'), []))
        self.assertEqual(text_table(('A', 'B'), []), '  none\n')
        self.assertEqual(text_table(('Count', 'Object'), [(1, 'Gateways'), (12, 'x')]),
                         '  Count  Object\n  -----  --------\n  1      Gateways\n  12     x\n')

    def test_attachment_bundles_output_tree_and_body_summarises(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'count.txt').write_text('1 : Gateways\n')
            Path(directory, 'interop.json').write_text('{}')
            Path(directory, 'sub').mkdir()   # nested files keep their relative path
            Path(directory, 'sub', 'groups.csv').write_text('domain,group,object,value\n')
            Path(directory, 'mail').mkdir()
            Path(directory, 'mail', 'inventory.pdf').write_bytes(b'%PDF-1.4')
            with patch.object(mail_module, 'fout', directory), \
                 patch.object(mail_module, 'mail_to', ['ops@example.com']), \
                 patch.object(mail_module, 'mail_cc', ['cc@example.com']), \
                 patch.object(mail_module, 'mail_server', 'smtp.example.com'), \
                 patch.object(mail_module, 'ProgressSMTP') as smtp:
                server = smtp.return_value.__enter__.return_value
                server.esmtp_features = {'size': '52428800'}
                server.send_message.return_value = {}
                m = MailHarness()
                archive = m.mailfiles()
                m.ugotmail(archive)

            self.assertEqual(archive.parent, Path(directory, 'mail'))
            # the report tree; the pdf is attached to the Summary instead
            with zipfile.ZipFile(archive) as bundle:
                self.assertEqual(sorted(bundle.namelist()),
                                 ['count.txt', 'interop.json', 'sub/groups.csv'])
            # one mail, the Summary: the files go to nginx, never in a mail
            self.assertEqual(smtp.call_count, 1)
            smtp.assert_called_with('smtp.example.com', timeout=mail_module.mail_timeout)
            sent, = [c.args[0] for c in server.send_message.call_args_list]
            self.assertEqual(sent['Subject'], 'test subject - Summary')
            self.assertEqual(sent['To'], 'ops@example.com')
            self.assertEqual(sent['Cc'], 'cc@example.com')
            pdf, = sent.iter_attachments()          # the pdf only, never the zip
            self.assertEqual(pdf.get_content_type(), 'application/pdf')
            self.assertEqual(pdf.get_filename(), 'inventory.pdf')
            self.assertEqual(pdf.get_content(), b'%PDF-1.4')
            self.assertIn('Attached: inventory.pdf, the reports as tables.',
                          sent.get_body(preferencelist=('plain',)).get_content())

            # html part for Outlook / Thunderbird, plain text fallback underneath
            html = sent.get_body(preferencelist=('html',)).get_content()
            text = sent.get_body(preferencelist=('plain',)).get_content()
            self.assertIn('<table', html)
            self.assertIn('>Totals (2)<', html)
            self.assertIn('out-of-the-box', html)
            self.assertIn('  These counts are of the objects defined in SmartConsole', text)
            self.assertIn('>1<', html)
            self.assertIn('>Gateways<', html)
            self.assertIn('>Gateway Inventory (0)<', html)
            # Totals comes first
            self.assertLess(html.index('>Totals ('), html.index('>Management Inventory ('))
            self.assertIn('<td style="', html)
            self.assertNotIn('rule base', html)   # no rule base sections
            self.assertIn('>Failures (1)<', html)
            self.assertIn('>gwinventory:10.0.0.1<', html)
            self.assertIn('&lt;', html_table(('h',), [('<x>',)]))  # values are escaped
            self.assertIn('Target all (MDM), 2 domains, started ', text)
            # no upload in this run (upload off): the files are in output/ on the server
            self.assertIn(f'Files can be found in {directory} on ', text)
            self.assertIn(f'(not uploaded: off); all of them in one zip: mail/{archive.name}.', text)
            self.assertNotIn('Output', text)
            self.assertRegex(text, r'Run time: \d\dh \d\dm \d\ds\n')
            self.assertRegex(html, r'Run time: <b>\d\dh \d\dm \d\ds</b>')
            self.assertIn('[Totals]', text)
            self.assertIn('[gwinventory] : timeout', text)

    def test_message_over_the_server_limit_is_not_sent(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(mail_module, 'fout', directory), \
             patch.object(mail_module, 'mail_to', ['ops@example.com']), \
             patch.object(mail_module, 'mail_server', 'smtp.example.com'), \
             patch.object(mail_module, 'ProgressSMTP') as smtp, \
             self.assertLogs(funcs_module.logger, level='INFO') as logs:
            server = smtp.return_value.__enter__.return_value
            server.esmtp_features = {'size': '100'}
            Path(directory, 'a.json').write_text('{}')
            m = MailHarness()
            with self.assertRaisesRegex(RuntimeError, 'takes at most 100 B'):
                m.ugotmail(m.mailfiles())
            server.send_message.assert_not_called()
        self.assertTrue(any('takes at most 100 B' in line and 'failed at size check' in line
                            for line in logs.output))

    def test_limit_is_only_logged_when_a_message_is_over_it(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(mail_module, 'fout', directory), \
             patch.object(mail_module, 'mail_to', ['ops@example.com']), \
             patch.object(mail_module, 'mail_server', 'smtp.example.com'), \
             patch.object(mail_module, 'ProgressSMTP') as smtp, \
             self.assertLogs(funcs_module.logger, level='INFO') as logs:
            server = smtp.return_value.__enter__.return_value
            server.esmtp_features = {'size': '26214400'}
            server.send_message.return_value = {}
            Path(directory, 'a.json').write_text('{}')
            m = MailHarness()
            m.ugotmail(m.mailfiles())
            self.assertEqual(server.send_message.call_count, 1)
        self.assertFalse(any('size limit' in line or 'takes at most' in line
                             or 'mail_max_size' in line for line in logs.output))

    def test_message_over_mail_max_size_is_not_sent_or_connected(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(mail_module, 'fout', directory), \
             patch.object(mail_module, 'mail_to', ['ops@example.com']), \
             patch.object(mail_module, 'mail_server', 'smtp.example.com'), \
             patch.object(mail_module, 'mail_max_size', 100), \
             patch.object(mail_module, 'ProgressSMTP') as smtp, \
             self.assertLogs(funcs_module.logger, level='INFO') as logs:
            Path(directory, 'a.json').write_text('{}')
            m = MailHarness()
            with self.assertRaisesRegex(RuntimeError, 'mail_max_size is 100 B'):
                m.ugotmail(m.mailfiles())
            smtp.assert_not_called()
        self.assertTrue(any('failed at size check' in line for line in logs.output))

    def test_a_large_archive_never_holds_back_the_summary(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(mail_module, 'fout', directory), \
             patch.object(mail_module, 'mail_to', ['ops@example.com']), \
             patch.object(mail_module, 'mail_server', 'smtp.example.com'), \
             patch.object(mail_module, 'ProgressSMTP') as smtp, \
             self.assertLogs(funcs_module.logger, level='INFO'):
            server = smtp.return_value.__enter__.return_value
            server.send_message.return_value = {}
            Path(directory, 'big.bin').write_bytes(os.urandom(200000))   # does not compress
            m = MailHarness()
            archive = m.mailfiles()
            self.assertGreater(archive.stat().st_size, 100000)
            # room for the summary, not for the archive: the archive is never attached
            server.esmtp_features = {'size': '100000'}
            m.ugotmail(archive)
            sent, = [c.args[0] for c in server.send_message.call_args_list]
            self.assertEqual(sent['Subject'], 'test subject - Summary')
            # no pdf this run (write_pdf failed): the Summary goes without one
            self.assertEqual(list(sent.iter_attachments()), [])
            self.assertNotIn('Attached:', sent.get_body(preferencelist=('plain',)).get_content())

    def test_summary_links_the_nginx_page_of_every_upload_target(self):
        m = MailHarness()
        m.upload = True
        with patch.object(upload_module, 'upload_url',
                          'https://reports.example.com/inventory-upload/'), \
             patch.object(upload_module, 'upload_mirrors',
                          [('https://mirror.example.net/inventory-upload/', 't')]), \
             patch.object(upload_module.socket, 'gethostname', return_value='MDM1'):
            text, html = m._bodies('inventory_1.zip', 'inventory.pdf')
            # plain text: the urls; html: each link reads inventory (+ its host, two hosts)
            self.assertIn('Files can be found at https://reports.example.com/inventory/#MDM1/ and '
                          'https://mirror.example.net/inventory/#MDM1/.', text)
            self.assertIn('Files can be found at <a href="https://reports.example.com/inventory/#MDM1/" '
                          f'style="{mail_module.LINK}">inventory</a> (reports.example.com) and '
                          '<a href="https://mirror.example.net/inventory/#MDM1/" '
                          f'style="{mail_module.LINK}">inventory</a> (mirror.example.net).',
                          html)
            # the upload failed: the files are where the run left them
            m.failures['upload'] = '[upload] : Error : boom'
            text, html = m._bodies('a.zip')
            self.assertIn(' on MDM1 (the upload to nginx failed, see Failures); all of them in one '
                          'zip: mail/a.zip.', text)
            self.assertNotIn('<a href', html)
            # a resend uploads nothing: the last full run's upload is linked
            del m.failures['upload']
            m.resend, m.run_finished, m.run_time = True, None, 'unknown'
            text, html = m._bodies('a.zip')
            self.assertIn("Files can be found at https://reports.example.com/inventory/#MDM1/ and "
                          "https://mirror.example.net/inventory/#MDM1/ (the last full run's "
                          "upload) and in ", text)
            # one upload target: the link alone, no host after it
            with patch.object(upload_module, 'upload_mirrors', []):
                _, html = m._bodies('a.zip')
            self.assertIn('Files can be found at <a href="https://reports.example.com/inventory/#MDM1/" '
                          f'style="{mail_module.LINK}">inventory</a> (the last', html)
            # -nu / -m run: not uploaded, and why
            m.resend, m.upload, m.upload_note = False, False, 'off (-nu)'
            text, _ = m._bodies('a.zip')
            self.assertIn('(not uploaded: off (-nu)); all of them in one zip: mail/a.zip.', text)

    def test_resend_sends_the_summary_from_mail_as_it_is(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(mail_module, 'fout', directory), \
             patch.object(mail_module, 'mail_to', ['ops@example.com']), \
             patch.object(mail_module, 'mail_server', 'smtp.example.com'), \
             patch.object(mail_module, 'ProgressSMTP') as smtp:
            server = smtp.return_value.__enter__.return_value
            server.esmtp_features = {}
            Path(directory, 'a.json').write_text('{}')
            MailHarness().mailfiles()
            # only mail/ is needed: the report folders may be gone
            Path(directory, 'a.json').unlink()
            before = sorted(p.name for p in Path(directory, 'mail').iterdir())
            m = MailHarness()
            m.resend = True
            m.remail()
            self.assertEqual(sorted(p.name for p in Path(directory, 'mail').iterdir()), before)
            summary, = [c.args[0] for c in server.send_message.call_args_list]
            archive = next(Path(directory, 'mail').glob('inventory_*.zip'))
            self.assertEqual(summary['Subject'], 'test subject - Summary')
            self.assertEqual(list(summary.iter_attachments()), [])   # no pdf here, never the zip
            self.assertIn('>Failures (1)<',
                          summary.get_body(preferencelist=('html',)).get_content())
            text = summary.get_body(preferencelist=('plain',)).get_content()
            self.assertIn(', resent ', text)
            self.assertIn(archive.name, text)

    def test_large_message_is_uploaded_in_chunks(self):
        server = mail_module.ProgressSMTP()   # no host: nothing connects
        server.sock = SimpleNamespace(sent=[])
        server.sock.sendall = server.sock.sent.append
        data = b'x' * (mail_module.MAIL_CHUNK * 2 + 5)
        with self.assertLogs(funcs_module.logger, level='INFO') as logs:
            server.send(data)
        self.assertEqual([len(c) for c in server.sock.sent],
                         [mail_module.MAIL_CHUNK, mail_module.MAIL_CHUNK, 5])
        self.assertEqual(b''.join(bytes(c) for c in server.sock.sent), data)
        self.assertTrue(any('(100%)' in line for line in logs.output))
        self.assertTrue(any('waiting for the server' in line for line in logs.output))
        server.sock = SimpleNamespace(sent=[])
        server.sock.sendall = server.sock.sent.append
        server.send(b'EHLO x\r\n')   # commands go as they are
        self.assertEqual(server.sock.sent, [b'EHLO x\r\n'])

    def test_resend_reads_the_last_run(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory, 'mail')
            folder.mkdir()
            (folder / 'inventory_1.zip').write_bytes(b'last run')
            (folder / 'mail.json').write_text(json.dumps({
                'archive': 'inventory_1.zip',
                'started': '2026-10-20T10:00:00', 'finished': '2026-10-20T10:47:30',
                'target': 'all', 'mode': 'MDM', 'domains': ['d1', 'd2', 'd3'],
                'counts': {'Gateways': 7},
                'gateway_inventory': [dict.fromkeys(mail_module.INVENTORY_COLUMNS, 'x')],
                'threat': [],
                'failures': {'10.0.0.9': 'Check connectivity'}}))
            m = MailHarness()
            m.resend = True
            with patch.object(mail_module, 'fout', directory), \
                 patch.object(Mail, 'ugotmail') as ugotmail:
                m.remail()
            ugotmail.assert_called_once_with(folder / 'inventory_1.zip')
            self.assertEqual((m.targetdomain, m.sms, m.domainlist), ('all', False, ['d1', 'd2', 'd3']))
            self.assertEqual(m.counts, {'Gateways': 7})
            self.assertEqual(len(m.gwinventory_rows), 1)
            self.assertEqual(m.threat_rows, [])
            self.assertEqual(m.failures, {'10.0.0.9': 'Check connectivity'})
            self.assertEqual(m.run_time, '00h 47m 30s')
            text, html = m._bodies('a.zip')
            self.assertIn('Run time: 00h 47m 30s', text)
            self.assertIn('3 domains, finished Oct 20, 2026 10:47 AM, resent ', text)

    def test_resend_needs_mail_json_but_not_the_archive(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(mail_module, 'fout', directory), \
             patch.object(Mail, 'ugotmail') as ugotmail:
            # a run from before mail/ existed
            Path(directory, 'objects').mkdir()
            Path(directory, 'objects', 'run.json').write_text('{}')
            with self.assertRaisesRegex(RuntimeError, 'nothing to resend: .*mail.json'):
                MailHarness().remail()
            ugotmail.assert_not_called()
            # the zip is only named in the Summary: a resend goes without it
            Path(directory, 'mail').mkdir()
            Path(directory, 'mail', 'mail.json').write_text(
                json.dumps({'archive': 'inventory_1.zip'}))
            m = MailHarness()
            m.remail()
            ugotmail.assert_called_once_with(None)
            self.assertEqual(m.run_time, 'unknown')
            Path(directory, 'mail', 'inventory_1.zip').write_bytes(b'x')
            MailHarness().remail()
            ugotmail.assert_called_with(Path(directory, 'mail', 'inventory_1.zip'))


def pdf_text(data):
    """Every string drawn in a PDF written by pdf.py, in page order."""
    import re
    import zlib
    out = []
    for stream in re.findall(rb'stream\n(.*?)\nendstream', data, re.S):
        for m in re.findall(rb'\(((?:[^()\\]|\\.)*)\) Tj', zlib.decompress(stream)):
            out.append(re.sub(rb'\\(.)', rb'\1', m).decode('cp1252'))
    return out


class PdfTests(unittest.TestCase):
    def test_rows_flatten_every_report_shape(self):
        self.assertEqual(pdf_module.rows({'d1': ['10.0.0.1', '10.0.0.2'], 'd2': []}, 1,
                                         pdf_module.ROWS),
                         [('d1', '10.0.0.1'), ('d1', '10.0.0.2'), ('d2', '')])
        self.assertEqual(pdf_module.rows({'10.0.0.1': 'Gaia'}, 1), [('10.0.0.1', 'Gaia')])
        self.assertEqual(
            pdf_module.rows({'d1': {'ext': {'ipv4-address': '10.0.0.9', 'flag': True}},
                             'd2': {'peer': {'ipv4-address': '10.0.0.8', 'flag': None}}},
                            2, ('ipv4-address', 'flag')),
            [('d1', 'ext', '10.0.0.9', 'True'), ('d2', 'peer', '10.0.0.8', '')])
        # group members: networks as CIDR, address ranges as first - last
        self.assertEqual(
            pdf_module.rows({'d1': {'A': {'pool': ['192.0.2.10', '192.0.2.20'], 'h': '192.0.2.4',
                                          'lan': ['10.10.246.0', 24]},
                                    'Empty': {}}}, 3),
            [('d1', 'A', 'pool', '192.0.2.10 - 192.0.2.20'), ('d1', 'A', 'h', '192.0.2.4'),
             ('d1', 'A', 'lan', '10.10.246.0/24'), ('d1', 'Empty', '')])
        self.assertEqual(pdf_module.cell(['a', 'b', 'c']), '["a", "b", "c"]')
        self.assertEqual(pdf_module.cell(['a', True]), '["a", true]')

    def test_column_widths_shrink_the_widest_to_fit(self):
        widths = pdf_module.column_widths(('a', 'b'), [('x' * 100, 'y' * 20)], 60)
        self.assertEqual(widths, [40, 20])
        self.assertEqual(pdf_module.clip('x' * 100, 40), 'x' * 37 + '...')
        self.assertEqual(pdf_module.pdf_string('a(b)\\c–'), b'(a\\(b\\)\\\\c\x96)')

    def test_write_pdf_makes_one_table_per_report_and_paginates(self):
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            for folder in ('informational', 'objects'):
                (d / folder).mkdir()
            (d / 'informational' / 'total_object_count.json').write_text(json.dumps(
                {'Gateways': 2, 'Interoperable Devices': 1}))
            (d / 'objects' / 'inventory.json').write_text(json.dumps(
                {'d1': [f'10.0.{i // 250}.{i % 250}' for i in range(120)]}))
            (d / 'objects' / 'interoperable_device.json').write_text(json.dumps(
                {'d1': {'peer (1)': {'ipv4-address': '203.0.113.5'}}}))
            (d / 'unrelated.json').write_text('{}')
            path = pdf_module.write_pdf(directory)
            data = path.read_bytes()

        self.assertEqual(path.name, 'inventory.pdf')
        self.assertTrue(data.startswith(b'%PDF-1.4'))
        self.assertTrue(data.endswith(b'%%EOF\n'))
        self.assertEqual(data.count(b'/Type /Page '), 3)   # 120 rows + 2 tables span 3 pages
        text = pdf_text(data)
        self.assertIn('Totals  [informational/total_object_count.json]  (2 rows)', text)
        self.assertIn('Responsive gateways by domain  [objects/inventory.json]  (120 rows)', text)
        self.assertIn('Interoperable devices  [objects/interoperable_device.json]  (1 rows)', text)
        self.assertNotIn('unrelated', ' '.join(text))
        self.assertEqual(text.count('gateway'), 3)          # header repeated on every page
        self.assertIn('10.0.0.119', text)
        self.assertIn('peer (1)', text)
        self.assertIn('203.0.113.5', text)
        self.assertTrue(text[-1].endswith('page 3 of 3'))

    def test_write_pdf_without_reports_is_an_error(self):
        with tempfile.TemporaryDirectory() as directory, \
             self.assertRaisesRegex(FileNotFoundError, 'no report files'):
            pdf_module.write_pdf(directory)

    def test_report_records_pdf_failure_without_aborting(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory, 'output')
            out.mkdir()
            r = ReportTests().make()
            with patch.object(report_module, 'fout', str(out)), \
                 patch.object(mail_module, 'fout', str(out)), \
                 patch.object(report_module, 'invf', str(Path(directory, 'inventory.json'))), \
                 patch.object(report_module, 'devt', str(Path(directory, 'devtype.json'))), \
                 patch.object(report_module, 'fw_feed', str(Path(directory, 'feed.txt'))), \
                 patch.object(report_module, 'write_pdf', side_effect=OSError('disk full')):
                r.writefiles()
            self.assertIn('disk full', r.failures['pdf'])
            self.assertTrue((out / 'objects' / 'groups.json').exists())

    def test_main_writes_to_the_requested_path(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'informational').mkdir()
            Path(directory, 'informational', 'device_type.json').write_text('{"10.0.0.1": "Gaia"}')
            target = Path(directory, 'out.pdf')
            with patch.object(sys, 'argv', ['pdf.py', '-i', directory, '-o', str(target)]), \
                 patch('builtins.print'):
                pdf_module.main()
            self.assertIn('Gaia', pdf_text(target.read_bytes()))


def blades(**on):
    names = ('network-policy-management', 'logging-and-status', 'smart-event-server',
             'smart-event-correlation', 'secondary')
    return {name: on.get(name.replace('-', '_'), False) for name in names}


def cphost(name, ip, domain, **on):
    return {'name': name, 'ipv4-address': ip, 'domain': {'name': domain},
            'management-blades': blades(**on)}


MDSS = {'objects': [
    {'name': 'MLM1', 'ipv4-address': '10.9.0.3', 'server-type': 'multi-domain log server'},
    {'name': 'MDM1', 'ipv4-address': '10.9.0.1', 'server-type': 'multi-domain server'}]}
DOMAINS = {'total': 2, 'objects': [
    {'name': 'RAS', 'servers': [
        {'name': 'R3', 'type': 'log server', 'ipv4-address': '10.9.1.3',
         'multi-domain-server': 'MLM1', 'active': False},
        {'name': 'R1', 'type': 'management server', 'ipv4-address': '10.9.1.1',
         'multi-domain-server': 'MDM1', 'active': True}]},
    {'name': 'OLD', 'servers': [
        {'name': 'O1', 'type': 'management server', 'ipv4-address': '10.9.2.1',
         'multi-domain-server': 'MDM1', 'active': True}]}]}
SMARTEVENT = cphost('SmartEvent', '10.9.0.5', 'Global', logging_and_status=True,
                    smart_event_server=True, smart_event_correlation=True, secondary=True)


class ManagementHarness(Management):
    """Serve mgmt_cli answers from {(domain, 'show <type>'): payload or exception}."""

    def __init__(self, answers, sms=False, domainlist=()):
        fresh_state(self)
        self.sms = sms
        self.domainlist = list(domainlist)
        self.answers = answers
        self.calls = []
        self.kwargs = []

    def _mgmt_cli(self, domain, *words, session=None, **kwargs):
        self.kwargs.append(kwargs)
        self.calls.append((domain, ' '.join(map(str, words))))
        answer = self.answers[(domain, f'{words[0]} {words[1]}')]
        if isinstance(answer, Exception):
            raise answer
        return answer


class ManagementTests(unittest.TestCase):
    def test_host_type_from_management_blades(self):
        self.assertEqual(host_type(SMARTEVENT['management-blades']), 'SmartEvent')
        self.assertEqual(host_type(blades(network_policy_management=True)), 'Management')
        self.assertEqual(host_type(blades(network_policy_management=True, secondary=True)),
                         'Secondary Management')
        self.assertEqual(host_type(blades(logging_and_status=True, secondary=True)),
                         'Log Server')
        self.assertEqual(host_type(None), 'Check Point Host')

    def test_mdm_lists_mds_domain_servers_and_other_hosts(self):
        m = ManagementHarness({
            ('System Data', 'show mdss'): MDSS,
            ('System Data', 'show domains'): DOMAINS,
            ('Global', 'show checkpoint-hosts'): {'total': 1, 'objects': [SMARTEVENT]},
            ('RAS', 'show checkpoint-hosts'): {'total': 4, 'objects': [
                cphost('R1', '10.9.1.1', 'RAS', network_policy_management=True),
                cphost('R3', '10.9.1.3', 'RAS', logging_and_status=True, secondary=True),
                cphost('ras-log', '10.9.1.9', 'RAS', logging_and_status=True, secondary=True),
                SMARTEVENT]},
        })
        with patch.object(management_module, 'exclude_domains', ['10.9.2.1']):
            m.mgmtservers()
        self.assertEqual(m.failures, {})
        self.assertEqual(list(m.management), ['System Data', 'Global', 'OLD', 'RAS'])
        self.assertEqual(m.management, {
            'System Data': {'MDM1': {'ipv4-address': '10.9.0.1', 'type': 'MDM'},
                            'MLM1': {'ipv4-address': '10.9.0.3', 'type': 'MLM'}},
            'Global': {'SmartEvent': {'ipv4-address': '10.9.0.5', 'type': 'SmartEvent'}},
            'OLD': {'O1': {'ipv4-address': '10.9.2.1', 'type': 'CMA', 'mds': 'MDM1',
                           'active': True}},
            # the CMA / CLM objects are not listed twice; the Global host only once
            'RAS': {'R1': {'ipv4-address': '10.9.1.1', 'type': 'CMA', 'mds': 'MDM1',
                           'active': True},
                    'R3': {'ipv4-address': '10.9.1.3', 'type': 'CLM', 'mds': 'MLM1',
                           'active': False},
                    'ras-log': {'ipv4-address': '10.9.1.9', 'type': 'Log Server'}}})
        self.assertEqual(list(m.management['RAS']), ['R1', 'R3', 'ras-log'])
        # an excluded domain is never logged in to; MDS ipv4 needs details-level full
        self.assertNotIn('OLD', [domain for domain, _ in m.calls])
        self.assertIn(('System Data', 'show mdss limit 500 details-level full'), m.calls)

    def test_sms_lists_the_check_point_hosts(self):
        m = ManagementHarness({('10.0.0.5', 'show checkpoint-hosts'): {'total': 2, 'objects': [
            cphost('sms', '10.0.0.5', 'SMC User', network_policy_management=True,
                   logging_and_status=True),
            cphost('sms2', '10.0.0.6', 'SMC User', network_policy_management=True,
                   secondary=True)]}}, sms=True, domainlist=['10.0.0.5'])
        m.mgmtservers()
        self.assertEqual(m.management, {'SMC User': {
            'sms': {'ipv4-address': '10.0.0.5', 'type': 'Management'},
            'sms2': {'ipv4-address': '10.0.0.6', 'type': 'Secondary Management'}}})
        self.assertEqual([call[1].split(' limit')[0] for call in m.calls],
                         ['show checkpoint-hosts'])

    def test_a_failed_listing_costs_only_that_part(self):
        m = ManagementHarness({
            ('System Data', 'show mdss'): RuntimeError('mdss down'),
            ('System Data', 'show domains'): DOMAINS,
            ('Global', 'show checkpoint-hosts'): {'total': 1, 'objects': [SMARTEVENT]},
            ('RAS', 'show checkpoint-hosts'): RuntimeError('RAS down'),
            ('OLD', 'show checkpoint-hosts'): {'total': 0, 'objects': []},
        })
        with self.assertLogs(funcs_module.logger, level='ERROR'):
            m.mgmtservers()
        self.assertIn('mdss down', m.failures['management:mdss'])
        self.assertIn('RAS down', m.failures['management:RAS'])
        self.assertEqual(list(m.management), ['Global', 'OLD', 'RAS'])
        self.assertEqual(sorted(m.management['RAS']), ['R1', 'R3'])


class GeneratorTests(unittest.TestCase):
    def test_targets_removes_unreachable_gateways_but_keeps_allgws(self):
        gen = Generator()
        gen.targetdomain = 'd1,d2'
        gen.gateways = lambda domain: gen.inventory.__setitem__(domain, ['10.0.0.1', '10.0.0.2'])
        gen.testconn = lambda domain, ip: (
            gen.failures.__setitem__(ip, 'down') if ip == '10.0.0.2' else None)
        gen.targets()
        self.assertEqual(gen.allgws, {'d1': ['10.0.0.1', '10.0.0.2'], 'd2': ['10.0.0.1', '10.0.0.2']})
        self.assertEqual(gen.inventory, {'d1': ['10.0.0.1'], 'd2': ['10.0.0.1']})

    def test_targets_raises_when_nothing_discovered(self):
        gen = Generator()
        gen.targetdomain = 'd1'
        gen.gateways = lambda domain: None
        with self.assertRaisesRegex(RuntimeError, 'no gateways'):
            gen.targets()

    def test_exportgroups_runs_once_per_domain(self):
        gen = Generator()
        gen.domainlist = ['d1', 'd2']
        seen = []
        gen.groups = lambda domain: seen.append(domain)
        gen.exportgroups()
        self.assertEqual(sorted(seen), ['d1', 'd2'])

    def test_exportobjects_runs_once_per_domain(self):
        gen = Generator()
        gen.domainlist = ['d1', 'd2']
        seen = []
        gen.domain_objects = lambda domain: seen.append(domain)
        gen.exportobjects()
        self.assertEqual(sorted(seen), ['d1', 'd2'])

    def test_exportvpn_runs_once_per_domain_and_global(self):
        gen = Generator()
        gen.domainlist = ['d1', 'd2']
        gen.targetdomain = 'all'
        seen = []
        gen.vpn = lambda domain: seen.append(domain)
        gen.exportvpn()
        self.assertEqual(sorted(seen), ['Global', 'd1', 'd2'])

    def test_vpn_stage_runs_after_the_objects_and_nv_skips_it(self):
        for novpn in (False, True):
            gen = Generator()
            gen.novpn = novpn
            order = []
            with patch.object(Generator, 'args'), patch.object(Generator, 'createdir'), \
                 patch.object(Generator, 'cleanup'), patch.object(Generator, 'targets'), \
                 patch.object(Generator, 'mgmtservers'), patch.object(Generator, 'mgmtinventory'), \
                 patch.object(Generator, 'mgmtconnectivity'), patch.object(Generator, 'gwinventory'), \
                 patch.object(Generator, 'exportgroups', lambda s: order.append('groups')), \
                 patch.object(Generator, 'exportobjects', lambda s: order.append('objects')), \
                 patch.object(Generator, 'exportvpn', lambda s: order.append('vpn')), \
                 patch.object(Generator, 'writefiles', lambda s: order.append('write')):
                gen.run()
            self.assertEqual(order, ['groups', 'objects', 'write'] if novpn
                             else ['groups', 'objects', 'vpn', 'write'])

    def test_a_failed_vpn_stage_is_recorded_and_the_report_still_goes_out(self):
        gen = Generator()
        written = []
        with patch.object(Generator, 'args'), patch.object(Generator, 'createdir'), \
             patch.object(Generator, 'cleanup'), patch.object(Generator, 'targets'), \
             patch.object(Generator, 'mgmtservers'), patch.object(Generator, 'mgmtinventory'), \
             patch.object(Generator, 'mgmtconnectivity'), \
             patch.object(Generator, 'gwinventory'), patch.object(Generator, 'exportgroups'), \
             patch.object(Generator, 'exportobjects'), \
             patch.object(Generator, 'exportvpn', side_effect=RuntimeError('boom')), \
             patch.object(Generator, 'writefiles', lambda s: written.append(True)), \
             self.assertLogs(funcs_module.logger, level='ERROR'):
            gen.run()
        self.assertEqual(written, [True])
        self.assertIn('boom', gen.failures['run:vpn'])

    def test_run_still_reports_when_nothing_is_discovered(self):
        gen = Generator()
        gen.targetdomain = 'd1'
        gen.domainlist = ['d1']
        gen.gateways = lambda domain: None
        gen.groups = lambda domain: None
        gen.domain_objects = lambda domain: None
        gen.mgmtservers = lambda: None
        written = []
        with patch.object(Generator, 'args'), patch.object(Generator, 'createdir'), \
             patch.object(Generator, 'cleanup'), \
             patch.object(Generator, 'writefiles', lambda self: written.append(True)), \
             self.assertLogs(funcs_module.logger, level='ERROR'):
            gen.run()
        self.assertEqual(written, [True])
        self.assertIn('no gateways', gen.failures['run:targets'])

    def test_fw_mgmt_run_skips_groups_and_objects(self):
        gen = Generator()
        gen.fwmgmt = True
        with patch.object(Generator, 'args'), patch.object(Generator, 'createdir'), \
             patch.object(Generator, 'cleanup'), \
             patch.object(Generator, 'targets') as targets, \
             patch.object(Generator, 'mgmtservers') as mgmtservers, \
             patch.object(Generator, 'mgmtconnectivity') as mgmtconnectivity, \
             patch.object(Generator, 'mgmtinventory') as mgmtinventory, \
             patch.object(Generator, 'gwinventory') as gwinventory, \
             patch.object(Generator, 'exportgroups') as exportgroups, \
             patch.object(Generator, 'exportobjects') as exportobjects, \
             patch.object(Generator, 'exportvpn') as exportvpn, \
             patch.object(Generator, 'writefiles') as writefiles:
            gen.run()
        for stage in (targets, mgmtservers, mgmtconnectivity, writefiles):
            stage.assert_called_once_with()
        # -g reads nothing over CPRID: only the port test (inventory_mgmt) runs
        for stage in (mgmtinventory, gwinventory, exportgroups, exportobjects, exportvpn):
            stage.assert_not_called()

    def test_resend_only_mails(self):
        gen = Generator()
        gen.resend = True
        with patch.object(Generator, 'args'), patch.object(Generator, 'remail') as remail, \
             patch.object(Generator, 'createdir') as createdir, \
             patch.object(Generator, 'cleanup') as cleanup, \
             patch.object(Generator, 'targets') as targets, \
             patch.object(Generator, 'writefiles') as writefiles:
            gen.run()
        remail.assert_called_once_with()
        for skipped in (createdir, cleanup, targets, writefiles):
            skipped.assert_not_called()


class GPTests(unittest.TestCase):
    """Root-group walk."""

    def walk(self, response, fetch_cluster=no_cluster, fetch_cluster_member=None):
        return GP('root', 'D', lambda *a, **k: response, fetch_cluster,
                  fetch_cluster_member)

    def test_flat_group_and_empty_group(self):
        fetch = FakeGroups({('name', 'flat'): group(
            'flat', host('server', '192.0.2.4'),
            address_range('pool', '192.0.2.10', '192.0.2.20'),
            network('lan', '10.0.0.0', 24))})
        parser = GP('flat', 'Domain', fetch, no_cluster)
        self.assertEqual(parser.start(), {
            'server': '192.0.2.4',
            'pool': ('192.0.2.10', '192.0.2.20'),
            'lan': ('10.0.0.0', 24)})
        self.assertEqual(parser.total, ['flat'])
        self.assertEqual(fetch.calls, [('flat', 'Domain', False)])

        empty = GP('empty', 'Domain', lambda *a, **k: group('empty'), no_cluster)
        self.assertEqual(empty.start(), {})
        self.assertEqual(empty.total, ['empty'])

    def test_ipv6_network_host_and_range_are_exported(self):
        response = group(
            'IPv6',
            network6('v6-net', 'e8f8:7f02:3400::d000:0', 128),
            {'name': 'v6-host', 'type': 'host',
             'ipv6-address': '2001:4860:4802:38::35'},
            {'name': 'v6-range', 'type': 'address-range',
             'ipv6-address-first': '2001:db8::10',
             'ipv6-address-last': '2001:db8::20'})
        self.assertEqual(self.walk(response).start(), {
            'v6-net': ('e8f8:7f02:3400::d000:0', 128),
            'v6-host': '2001:4860:4802:38::35',
            'v6-range': ('2001:db8::10', '2001:db8::20')})

    def test_dual_stack_objects_export_one_leaf_per_family(self):
        response = group(
            'dual',
            {'name': 'dual-net', 'type': 'network',
             'subnet4': '192.0.2.0', 'mask-length4': 24,
             'subnet6': '2001:db8::', 'mask-length6': 64},
            {'name': 'dual-host', 'type': 'host',
             'ipv4-address': '192.0.2.7', 'ipv6-address': '2001:db8::7'},
            {'name': 'dual-range', 'type': 'address-range',
             'ipv4-address-first': '192.0.2.10', 'ipv4-address-last': '192.0.2.20',
             'ipv6-address-first': '2001:db8::10', 'ipv6-address-last': '2001:db8::20'},
            {'name': 'dual-gw', 'type': 'simple-gateway',
             'ipv4-address': '192.0.2.254', 'ipv6-address': '2001:db8::254'})
        self.assertEqual(self.walk(response).start(), {
            'dual-net [IPv4]': ('192.0.2.0', 24),
            'dual-net [IPv6]': ('2001:db8::', 64),
            'dual-host [IPv4]': '192.0.2.7',
            'dual-host [IPv6]': '2001:db8::7',
            'dual-range [IPv4]': ('192.0.2.10', '192.0.2.20'),
            'dual-range [IPv6]': ('2001:db8::10', '2001:db8::20'),
            'dual-gw [IPv4]': '192.0.2.254',
            'dual-gw [IPv6]': '2001:db8::254'})

    def test_single_family_objects_keep_their_plain_name(self):
        # Only a dual-stack object is suffixed; an empty field is not an address.
        response = group('mixed',
                         {'name': 'v4-only', 'type': 'host',
                          'ipv4-address': '192.0.2.7', 'ipv6-address': ''},
                         {'name': 'v6-only', 'type': 'host',
                          'ipv6-address': '2001:db8::7'})
        self.assertEqual(self.walk(response).start(),
                         {'v4-only': '192.0.2.7', 'v6-only': '2001:db8::7'})

    def test_dual_stack_cluster_members_export_both_families(self):
        response = group('Firewalls', {
            'name': 'HK-Cluster', 'uid': 'cluster-id', 'type': 'simple-cluster',
            'ipv4-address': '198.51.100.1', 'ipv6-address': '2001:db8::1',
            'cluster-members': [
                {'name': 'EDGE-FW01', 'ip-address': '198.51.100.2',
                 'ipv6-address': '2001:db8::2'},
                # ip-address repeats the IPv4 address: one leaf, not two.
                {'name': 'EDGE-FW02', 'ip-address': '198.51.100.3',
                 'ipv4-address': '198.51.100.3'}]})
        self.assertEqual(self.walk(response).start(), {
            'HK-Cluster [IPv4]': '198.51.100.1',
            'HK-Cluster [IPv6]': '2001:db8::1',
            'EDGE-FW01 [IPv4]': '198.51.100.2',
            'EDGE-FW01 [IPv6]': '2001:db8::2',
            'EDGE-FW02': '198.51.100.3'})

    def test_dual_stack_cluster_member_lookup_exports_both_families(self):
        response = group('ENC_DOMAIN', {'name': 'member', 'uid': 'member-id',
                                        'type': 'cluster-member'})
        parser = self.walk(response, fetch_cluster_member=lambda *a, **k: {
            'name': 'member', 'uid': 'member-id', 'type': 'cluster-member',
            'ip-address': '203.0.113.181', 'ipv6-address': '2001:db8::181'})
        self.assertEqual(parser.start(), {'member [IPv4]': '203.0.113.181',
                                          'member [IPv6]': '2001:db8::181'})

    def test_nested_group_with_exclusion_uses_computed_ipv4_and_ipv6_ranges(self):
        response = group('root', {
            'name': 'excepted', 'uid': 'gwe-id', 'type': 'group-with-exclusion'})
        except_group = group('excluded', host('excluded-host', '192.0.2.44'),
                             uid='excluded-id')
        calls = []

        def fetch_group(reference, domain, by_uid=False):
            return except_group if reference in {'excluded', 'excluded-id'} else response

        def fetch_exclusion(reference, domain, by_uid=False):
            calls.append((reference, domain, by_uid))
            return exclusion(
                'excepted',
                ipv4=(('10.10.10.0', '10.10.10.127'),
                      ('10.10.14.1', '10.10.14.1')),
                ipv6=(('2001:db8::1', '2001:db8::ffff'),),
                uid='gwe-id',
                except_object={'name': 'excluded', 'uid': 'excluded-id',
                               'type': 'group'})

        parser = GP('root', 'D', fetch_group, no_cluster,
                    fetch_exclusion=fetch_exclusion)
        self.assertEqual(parser.start(), {
            'excepted': {
                'Include': {
                    'excepted [IPv4 1]': ('10.10.10.0', '10.10.10.127'),
                    'excepted [IPv4 2]': ('10.10.14.1', '10.10.14.1'),
                    'excepted [IPv6 1]': ('2001:db8::1', '2001:db8::ffff'),
                },
                'Except': {
                    'excluded': {'excluded-host': '192.0.2.44'},
                },
            },
        })
        self.assertEqual(calls, [('gwe-id', 'D', True)])

    def test_simple_gateway_exports_its_main_ipv4_address(self):
        response = group('Firewalls', {'name': 'EDGE-FW', 'type': 'simple-gateway',
                                       'ipv4-address': '192.0.2.254'})
        self.assertEqual(self.walk(response).start(), {'EDGE-FW': '192.0.2.254'})

    def test_simple_cluster_exports_vip_and_cluster_members(self):
        response = group('Firewalls', {
            'name': 'HK-Cluster', 'uid': 'cluster-id', 'type': 'simple-cluster',
            'ipv4-address': '198.51.100.1'})
        calls = []

        def fetch_cluster(reference, domain, by_uid=False):
            calls.append((reference, domain, by_uid))
            return {'name': 'HK-Cluster', 'uid': 'cluster-id', 'type': 'simple-cluster',
                    'cluster-members': [
                        {'name': 'EDGE-FW01', 'ip-address': '198.51.100.2'},
                        {'name': 'EDGE-FW02', 'ipv4-address': '198.51.100.3'}]}

        self.assertEqual(self.walk(response, fetch_cluster).start(), {
            'HK-Cluster': '198.51.100.1',
            'EDGE-FW01': '198.51.100.2',
            'EDGE-FW02': '198.51.100.3'})
        self.assertEqual(calls, [('cluster-id', 'D', True)])

    def test_embedded_cluster_members_need_no_lookup(self):
        response = group('appliances', {
            'name': 'vip', 'type': 'simple-cluster', 'ipv4-address': '198.51.100.1',
            'cluster-members': [{'name': 'm1', 'ip-address': '198.51.100.2'}]})
        self.assertEqual(self.walk(response).start(),
                         {'vip': '198.51.100.1', 'm1': '198.51.100.2'})

    def test_direct_cluster_member_variants(self):
        response = group('Firewalls',
                         {'name': 'm-one', 'type': 'cluster-member', 'ip-address': '203.0.113.14'},
                         {'name': 'm-two', 'type': 'CpmiClusterMember', 'ipv4-address': '203.0.113.15'})
        self.assertEqual(self.walk(response).start(),
                         {'m-one': '203.0.113.14', 'm-two': '203.0.113.15'})

    def test_addressless_cluster_member_is_looked_up(self):
        # 'show group' names a cluster member without any address field.
        response = group('ENC_DOMAIN',
                         {'name': 'BRANCH-FW-01', 'uid': 'member-id',
                          'type': 'cluster-member'},
                         {'name': 'no-uid', 'type': 'cluster-member'})
        calls = []

        def fetch_member(reference, domain, by_uid=False):
            calls.append((reference, domain, by_uid))
            return {'name': reference, 'uid': 'member-id', 'type': 'cluster-member',
                    'ip-address': '203.0.113.181'}

        self.assertEqual(self.walk(response, fetch_cluster_member=fetch_member).start(),
                         {'BRANCH-FW-01': '203.0.113.181',
                          'no-uid': '203.0.113.181'})
        self.assertEqual(calls, [('member-id', 'D', True), ('no-uid', 'D', False)])

    def test_addressless_cluster_member_fails_without_a_lookup(self):
        response = group('ENC_DOMAIN', {'name': 'lonely', 'type': 'cluster-member'})
        parser = self.walk(response)
        with self.assertRaises(ValueError):
            parser.start()
        self.assertEqual(parser.result, {})

    def test_cluster_member_lookup_without_an_address_fails(self):
        response = group('ENC_DOMAIN', {'name': 'lonely', 'type': 'cluster-member'})
        parser = self.walk(response, fetch_cluster_member=lambda *a, **k: {
            'name': 'lonely', 'type': 'cluster-member'})
        with self.assertRaises(ValueError):
            parser.start()
        self.assertEqual(parser.result, {})

    def test_arbitrary_depth_is_flattened_and_uid_is_preferred(self):
        depth = 1500
        objects = {}
        for index in range(depth):
            name = f'g{index}'
            if index + 1 < depth:
                value = group(name, {'name': f'g{index + 1}', 'uid': f'u{index + 1}', 'type': 'group'})
            else:
                value = group(name, host('deep-host', '203.0.113.75'))
            objects[('name', name)] = value
            objects[('uid', f'u{index}')] = value
        fetch = FakeGroups(objects)
        parser = GP('g0', 'D', fetch, no_cluster)
        self.assertEqual(parser.start(), {'deep-host': '203.0.113.75'})
        self.assertEqual(parser.total, [f'g{i}' for i in range(depth)])
        self.assertEqual(fetch.calls[1], ('u1', 'D', True))

    def test_shared_subgroup_and_cycle_are_each_fetched_once(self):
        fetch = FakeGroups({
            ('name', 'root'): group('root',
                                    {'name': 'left', 'uid': 'L', 'type': 'group'},
                                    {'name': 'right', 'uid': 'R', 'type': 'group'}),
            ('uid', 'L'): group('left', {'name': 'shared', 'uid': 'S', 'type': 'group'}),
            ('uid', 'R'): group('right', {'name': 'shared', 'uid': 'S', 'type': 'group'}),
            ('uid', 'S'): group('shared', host('once', '198.51.100.8'),
                                {'name': 'root', 'type': 'group'}),
        })
        parser = GP('root', 'D', fetch, no_cluster)
        self.assertEqual(parser.start(), {'once': '198.51.100.8'})
        self.assertEqual(parser.total, ['root', 'left', 'right', 'shared'])
        self.assertEqual(fetch.calls.count(('S', 'D', True)), 1)
        self.assertEqual(fetch.calls.count(('root', 'D', False)), 1)

    def test_malformed_groups_fail_without_partial_result(self):
        for response in ({'name': 'bad', 'type': 'group'},
                         {'code': 'generic_err_object_not_found', 'message': 'not found'}):
            with self.subTest(response=response):
                parser = self.walk(response)
                with self.assertRaises(ValueError):
                    parser.start()
                self.assertEqual(parser.result, {})

    def test_unsupported_member_is_skipped_and_recorded(self):
        response = group('Geo', host('valid', '192.0.2.1'),
                         {'name': 'Iran', 'type': 'updatable-object'})
        skipped = []
        parser = GP('Geo', 'D', lambda *a, **k: response, no_cluster,
                    progress=(4, 20), unsupported=skipped)
        with self.assertLogs(groups_module.logger, level='WARNING') as captured:
            self.assertEqual(parser.start(), {'valid': '192.0.2.1'})
        self.assertEqual(skipped, [
            "Geo: skipped unsupported member 'Iran' of type 'updatable-object'"])
        self.assertIn('[group 4/20]', captured.output[0])

    def test_missing_ip_fields_fail_atomically(self):
        for invalid in ({'name': 'broken-host', 'type': 'host'},
                        {'name': 'broken-range', 'type': 'address-range', 'ipv4-address-first': '10.0.0.1'},
                        {'name': 'broken-net', 'type': 'network', 'subnet4': '10.0.0.0'}):
            with self.subTest(member=invalid):
                parser = self.walk(group('root', host('valid', '192.0.2.1'), invalid))
                with self.assertRaises(ValueError):
                    parser.start()
                self.assertEqual(parser.result, {})

    def test_duplicate_leaf_names_must_have_the_same_value(self):
        same = group('root', host('dup', '192.0.2.1'), host('dup', '192.0.2.1'))
        self.assertEqual(self.walk(same).start(), {'dup': '192.0.2.1'})

        parser = self.walk(group('root', host('dup', '192.0.2.1'), host('dup', '192.0.2.2'),
                                 host('other', '192.0.2.3')))
        with self.assertLogs(groups_module.logger, level='WARNING'):
            self.assertEqual(parser.start(), {'dup': '192.0.2.1', 'other': '192.0.2.3'})
        self.assertEqual(len(parser.unsupported), 1)
        self.assertIn("'dup'", parser.unsupported[0])


class GroupsTests(unittest.TestCase):
    """Per-domain export stage."""

    def test_show_group_and_cluster_use_full_details(self):
        g = GroupsHarness()
        g.runcmd = lambda cmd, **_: (g.__setattr__('cmd', cmd), '{"name": "x", "members": []}')[1]
        Groups._show_group(g, 'My Group', '192.0.2.1')
        self.assertIn("mgmt_cli -r true -d 192.0.2.1 show group name 'My Group' "
                      "details-level full --format json", g.cmd)
        Groups._show_cluster(g, 'abc', '192.0.2.1', by_uid=True)
        self.assertIn('show simple-cluster uid abc details-level full', g.cmd)
        Groups._show_cluster_member(g, 'abc', '192.0.2.1', by_uid=True)
        self.assertIn('show cluster-member uid abc details-level full', g.cmd)
        Groups._show_group_with_exclusion(g, 'excepted', '192.0.2.1')
        self.assertIn("show group-with-exclusion name excepted details-level full "
                      "show-as-ranges true", g.cmd)
        Groups._show_group_with_exclusion_definition(g, 'excepted', '192.0.2.1')
        self.assertIn('show group-with-exclusion name excepted details-level full', g.cmd)
        self.assertNotIn('show-as-ranges', g.cmd)

        g.runcmd = lambda cmd, **_: (g.__setattr__('cmd', cmd),
                                     '{"objects": [], "total": 0}')[1]
        Groups._list_groups_with_exclusion(g, '192.0.2.1')
        self.assertIn('show groups-with-exclusion limit 5 offset 0 details-level full '
                      'show-as-ranges true', g.cmd)

    def test_lists_group_with_exclusion_as_a_root(self):
        except_group = group(
            'interoperable-S2S',
            network('interoperable', '10.1.10.0', 24),
            network6('ipv6-test-1', '2001:dead:beef::', 128),
            uid='except-id')
        listed = exclusion(
            'groupswe', ipv4=(('10.10.246.0', '10.10.246.255'),), uid='gwe-id',
            excluded_others=(network6('ipv6-test-1', '2001:dead:beef::', 128),),
            except_object={'name': 'interoperable-S2S', 'uid': 'except-id',
                           'type': 'group'})
        g = GroupsHarness(
            listing=[{'name': 'interoperable-S2S', 'uid': 'except-id', 'type': 'group'}],
            objects={('uid', 'except-id'): except_group}, exclusions=[listed])
        g.groups('Domain')
        self.assertEqual(g.failures, {})
        self.assertEqual(g.groupresult['Domain'], {
            'interoperable-S2S': {
                'interoperable': ('10.1.10.0', 24),
                'ipv6-test-1': ('2001:dead:beef::', 128),
            },
            'groupswe': {
                'Include': {
                    'groupswe': ('10.10.246.0', '10.10.246.255'),
                },
                'Except': {
                    'interoperable-S2S': {
                        'interoperable': ('10.1.10.0', 24),
                        'ipv6-test-1': ('2001:dead:beef::', 128),
                    },
                },
            },
        })
        self.assertNotIn(('exclusion', 'groupswe', 'Domain', False), g.calls)

    def test_group_with_exclusion_listing_is_paginated(self):
        g = GroupsHarness()
        pages = iter([{'objects': [{'name': 'a'}], 'total': 2},
                      {'objects': [{'name': 'b'}], 'total': 2}])
        commands = []
        g.runcmd = lambda cmd, **_: (commands.append(cmd), json.dumps(next(pages)))[1]
        self.assertEqual(
            [o['name'] for o in g._list_objects('D', 'groups-with-exclusion',
                                                'details-level', 'full')], ['a', 'b'])
        self.assertIn('limit 500 offset 1 details-level full', commands[1])

    def test_group_with_exclusion_listing_steps_five_at_a_time(self):
        g = GroupsHarness()
        names = [f'gwe-{i}' for i in range(12)]
        commands = []

        def runcmd(cmd, **_):
            commands.append(cmd)
            offset = int(cmd.split(' offset ')[1].split()[0])
            page = [{'name': n, 'uid': n, 'type': 'group-with-exclusion', 'ranges': {}}
                    for n in names[offset:offset + 5]]
            return json.dumps({'objects': page, 'total': len(names)})

        g.runcmd = runcmd
        self.assertEqual(sorted(Groups._list_groups_with_exclusion(g, 'D')), sorted(names))
        offsets = [c.split(' offset ')[1].split()[0] for c in commands]
        self.assertEqual(offsets, ['0', '5', '10'] * 2)
        self.assertTrue(all(' limit 5 offset ' in c for c in commands))

    def test_lists_every_group_and_flattens_by_uid(self):
        listed = [{'name': f'group-{i}', 'uid': f'uid-{i}', 'type': 'group'} for i in range(5)]
        objects = {('uid', f'uid-{i}'): group(f'group-{i}', host(f'host-{i}', f'192.0.2.{i + 1}'))
                   for i in range(5)}
        g = GroupsHarness(listed, objects)
        g.groups('Domain')
        self.assertEqual(g.failures, {})
        self.assertEqual(set(g.groupresult['Domain']), {o['name'] for o in listed})
        self.assertEqual(g.groupresult['Domain']['group-4'], {'host-4': '192.0.2.5'})
        self.assertEqual(g.groups_unsupported, {'Domain': []})
        self.assertEqual(g.calls[0], ('uid-0', 'Domain', True))

    def test_addressless_cluster_members_are_looked_up_once(self):
        listing = [{'name': 'A', 'uid': 'a', 'type': 'group'},
                   {'name': 'B', 'uid': 'b', 'type': 'group'}]
        member = {'name': 'BRANCH-FW-01-102145', 'uid': 'member-id',
                  'type': 'cluster-member'}
        objects = {('uid', 'a'): group('A', member),
                   ('uid', 'b'): group('B', member)}
        g = GroupsHarness(listing, objects, cluster_members={
            ('uid', 'member-id'): dict(member, **{'ip-address': '203.0.113.181'})})
        g.groups('Domain')
        self.assertEqual(g.failures, {})
        self.assertEqual(g.groupresult['Domain'],
                         {'A': {'BRANCH-FW-01-102145': '203.0.113.181'},
                          'B': {'BRANCH-FW-01-102145': '203.0.113.181'}})
        self.assertEqual(g.groups_unsupported, {'Domain': []})
        self.assertEqual(
            g.calls.count(('cluster-member', 'member-id', 'Domain', True)), 1)

    def test_shared_nested_group_is_cached_across_roots(self):
        listing = [{'name': 'A', 'uid': 'a', 'type': 'group'},
                   {'name': 'B', 'uid': 'b', 'type': 'group'}]
        objects = {
            ('uid', 'a'): group('A', {'name': 'Shared', 'uid': 'shared', 'type': 'group'}),
            ('uid', 'b'): group('B', {'name': 'Shared', 'uid': 'shared', 'type': 'group'}),
            ('uid', 'shared'): group('Shared', host('common', '198.51.100.7')),
        }
        g = GroupsHarness(listing, objects)
        g.groups('Domain')
        self.assertEqual(g.groupresult['Domain'], {
            'A': {'common': '198.51.100.7'},
            'B': {'common': '198.51.100.7'}})
        self.assertEqual(g.calls.count(('shared', 'Domain', True)), 1)
        self.assertEqual(len(g.calls), 3)

    def test_independent_roots_are_fetched_concurrently(self):
        listing = [{'name': f'G{i}', 'uid': f'g{i}', 'type': 'group'} for i in range(4)]
        lock = threading.Lock()
        active = peak = 0

        def fetch_group(reference, domain, by_uid=False):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.03)
            with lock:
                active -= 1
            return group(reference)

        g = GroupsHarness(listing, fetch_group=fetch_group)
        with patch.object(groups_module, 'group_workers', 4):
            g.groups('Domain')
        self.assertEqual(set(g.groupresult['Domain']), {'G0', 'G1', 'G2', 'G3'})
        self.assertGreater(peak, 1)

    def test_concurrent_roots_fetch_shared_group_once(self):
        listing = [{'name': 'A', 'uid': 'a', 'type': 'group'},
                   {'name': 'B', 'uid': 'b', 'type': 'group'}]
        barrier = threading.Barrier(2)

        def fetch_group(reference, domain, by_uid=False):
            if reference in {'a', 'b'}:
                barrier.wait(timeout=1)
                return group(reference.upper(), {'name': 'Shared', 'uid': 'shared', 'type': 'group'})
            time.sleep(0.03)
            return group('Shared', host('common', '198.51.100.7'), uid='shared')

        g = GroupsHarness(listing, fetch_group=fetch_group)
        with patch.object(groups_module, 'group_workers', 2):
            g.groups('Domain')
        self.assertEqual(g.groupresult['Domain'], {
            'A': {'common': '198.51.100.7'},
            'B': {'common': '198.51.100.7'}})
        self.assertEqual([c[0] for c in g.calls].count('shared'), 1)

    def test_empty_domain(self):
        g = GroupsHarness([], fetch_group=no_cluster)
        g.groups('Domain')
        self.assertEqual(g.groupresult, {'Domain': {}})
        self.assertEqual(g.failures, {})

    def test_repeated_listing_is_rejected(self):
        repeated = {'name': 'A', 'uid': 'a', 'type': 'group'}
        g = GroupsHarness([repeated, repeated], fetch_group=lambda *a, **k: group('A'))
        g.groups('Domain')
        self.assertNotIn('Domain', g.groupresult)
        self.assertIn('repeated', g.failures['groups:Domain'])

    def test_group_failure_records_domain_without_partial_result(self):
        listing = [{'name': 'good', 'uid': 'good-id', 'type': 'group'},
                   {'name': 'bad', 'uid': 'bad-id', 'type': 'group'}]

        def fetch_group(reference, domain, by_uid=False):
            if reference == 'good-id':
                return group('good', host('server', '192.0.2.1'))
            raise RuntimeError('Management API error generic_err_object_not_found: missing')

        g = GroupsHarness(listing, fetch_group=fetch_group)
        g.groups('Domain')
        self.assertEqual(g.groupresult, {})
        self.assertIn('generic_err_object_not_found', g.failures['groups:Domain'])

    def test_unsupported_members_are_collected_per_domain(self):
        listing = [{'name': 'Geo', 'uid': 'geo', 'type': 'group'}]
        objects = {('uid', 'geo'): group('Geo', host('ok', '192.0.2.1'),
                                         {'name': 'Iran', 'type': 'updatable-object'})}
        g = GroupsHarness(listing, objects)
        g.groups('Domain')
        self.assertEqual(g.groupresult['Domain'], {'Geo': {'ok': '192.0.2.1'}})
        self.assertEqual(g.groups_unsupported['Domain'],
                         ["Geo: skipped unsupported member 'Iran' of type 'updatable-object'"])


LOCAL = {'name': 'd1', 'domain-type': 'domain'}
GLOBAL_RO = {'name': 'Global', 'domain-type': 'global domain'}
PREDEFINED = {'name': 'Check Point Data', 'domain-type': 'data domain'}


def obj_host(name, ip, **extra):
    return dict({'type': 'host', 'uid': f'uid-{name}', 'name': name, 'ipv4-address': ip,
                 'comments': '', 'read-only': False, 'domain': LOCAL}, **extra)


def obj_net(name, subnet, length, **extra):
    return dict({'type': 'network', 'uid': f'uid-{name}', 'name': name, 'subnet4': subnet,
                 'mask-length4': length, 'comments': '', 'read-only': False,
                 'domain': LOCAL}, **extra)


def page(objects):
    return {'objects': objects, 'total': len(objects)}


LOGIN = {'sid': 'SECRETSID', 'url': 'https://127.0.0.1:4434/web_api'}


class ObjectsHarness(Objects):
    """mgmt_cli replaced by canned answers keyed on the command words."""

    def __init__(self, hosts=(), networks=(), login=LOGIN, tcp=(), udp=()):
        fresh_state(self)
        self.hosts, self.networks = list(hosts), list(networks)
        self.tcp, self.udp = list(tcp), list(udp)
        self.login = login
        self.calls = []

    def _mgmt_json(self, *words, **kwargs):
        self.calls.append((words, kwargs))
        if 'login' in words:
            if isinstance(self.login, Exception):
                raise self.login
            return self.login
        if 'logout' in words:
            return {'message': 'OK'}
        if 'hosts' in words:
            return page(self.hosts)
        if 'services-tcp' in words:
            return page(self.tcp)
        if 'services-udp' in words:
            return page(self.udp)
        if 'networks' in words:
            return page(self.networks)
        raise AssertionError(words)


class ObjectsTests(unittest.TestCase):
    def run_domain(self, harness):
        with self.assertLogs(funcs_module.logger, level='INFO'):
            harness.domain_objects('192.0.2.1')
        return {c['name']: c for c in harness.objects}

    def test_one_read_only_session_per_domain(self):
        o = ObjectsHarness(hosts=[obj_host('h1', '10.0.0.1')])
        self.run_domain(o)
        words = [w for w, _ in o.calls]
        self.assertEqual(words[0][:4], ('login', '-r', 'true', '-d'))
        self.assertIn('read-only', words[0])
        self.assertTrue(o.calls[0][1].get('sensitive_output'))   # sid never logged
        for w in words[1:]:
            self.assertEqual(w[:4], ('--session-id', 'SECRETSID', '--port', '4434'))
        self.assertIn('logout', words[-1])
        self.assertFalse(any('where-used' in w for w in words))   # not this tool's job

    def test_records_carry_what_recreating_them_needs(self):
        tcp = dict(obj_host('web-8080', ''), type='service-tcp', uid='uid-web-8080', port='8080',
                   protocol='HTTP', **{'match-for-any': False, 'aggressive-aging':
                                       {'enable': True, 'timeout': 60}})
        udp = dict(obj_host('syslog-1514', ''), type='service-udp', uid='uid-syslog-1514',
                   port='1514', **{'accept-replies': False})
        o = ObjectsHarness(hosts=[obj_host('h1', '10.0.0.1', color='red',
                                           tags=[{'name': 'web'}])],
                           networks=[obj_net('net', '10.1.0.0', 24)], tcp=[tcp], udp=[udp])
        found = self.run_domain(o)
        self.assertEqual(found['h1'], {
            'domain': '192.0.2.1', 'type': 'host', 'name': 'h1', 'uid': 'uid-h1',
            'address': '10.0.0.1', 'comments': '',
            'object': {'ipv4-address': '10.0.0.1', 'color': 'red'}, 'tags': ['web']})
        self.assertEqual(found['net']['address'], '10.1.0.0/24')
        self.assertEqual(found['web-8080']['address'], '8080')
        self.assertEqual(found['web-8080']['object']['protocol'], 'HTTP')
        self.assertEqual(found['syslog-1514']['object'], {'port': '1514', 'accept-replies': False})

    def test_global_and_predefined_are_left_out(self):
        o = ObjectsHarness(hosts=[
            obj_host('mine', '10.0.0.1'),
            obj_host('global', '10.0.0.2', domain=GLOBAL_RO, **{'read-only': True}),
            obj_host('predefined', '10.0.0.3', domain=PREDEFINED),
            obj_host('CP_default_Office_Mode_addresses_pool', '10.0.0.4')])
        # no exclusions here: every local object is listed
        self.assertEqual(sorted(self.run_domain(o)),
                         ['CP_default_Office_Mode_addresses_pool', 'mine'])
        # a read-only session marks every object read-only; the domain type decides
        self.assertTrue(is_local(obj_host('x', '1.1.1.1', **{'read-only': True})))

    def test_failed_login_is_a_domain_failure(self):
        o = ObjectsHarness(login=RuntimeError('no domain'))
        with self.assertLogs(funcs_module.logger, level='ERROR'):
            o.domain_objects('192.0.2.1')
        self.assertIn('no domain', o.failures['objects:192.0.2.1'])
        self.assertEqual(o.objects, [])

    def test_failed_listing_logs_out_and_keeps_no_partial_result(self):
        o = ObjectsHarness(hosts=[obj_host('h1', '10.0.0.1')])
        o.networks = None   # page(None) -> no object list
        with self.assertLogs(funcs_module.logger, level='ERROR'):
            o.domain_objects('192.0.2.1')
        self.assertIn('objects:192.0.2.1', o.failures)
        self.assertEqual(o.objects, [])
        self.assertIn('logout', o.calls[-1][0])

    def test_session_calls_hide_the_sid_in_the_log(self):
        cp = CheckpointHarness([{'objects': [], 'total': 0}])
        cp._list_objects('d1', 'hosts', session=('SECRETSID', '443'))
        self.assertIn('--session-id SECRETSID --port 443 show hosts', cp.commands[0])
        self.assertNotIn('-r true', cp.commands[0])
        self.assertNotIn('SECRETSID', funcs_module.redact(cp.commands[0]))


class MainTests(unittest.TestCase):
    def setUp(self):
        # main() writes the timing summary: never the real one next to log.log
        self.timing_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.timing_dir.cleanup)
        patcher = patch.object(main_module, 'timingfile', str(Path(self.timing_dir.name, 't.txt')))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_failures_return_partial_failure_status(self):
        fake = SimpleNamespace(failures={'gw': 'down'}, allgws={}, gw2domain={},
                               inventory={}, objects=[], run=lambda: None, resend=False)
        with patch.object(main_module, 'Generator', return_value=fake), \
             patch.object(main_module, 'setup_logger'):
            self.assertEqual(main_module.main(), 2)

    def test_clean_run_returns_zero(self):
        fake = SimpleNamespace(failures={}, allgws={}, gw2domain={}, inventory={}, objects=[],
                               run=lambda: None, resend=False)
        with patch.object(main_module, 'Generator', return_value=fake), \
             patch.object(main_module, 'setup_logger'):
            self.assertEqual(main_module.main(), 0)

    def test_resend_ignores_old_failures_and_main_only_attaches_the_log(self):
        # main() never replaces the log: args() does, once the command line is good
        fake = SimpleNamespace(failures={'gw': 'down'}, run=lambda: None, resend=True)
        for argv in (['-r'], ['--resend'], ['-e']):
            with patch.object(main_module, 'Generator', return_value=fake), \
                 patch.object(sys, 'argv', ['inventory.py'] + argv), \
                 patch.object(main_module, 'setup_logger') as setup:
                self.assertEqual(main_module.main(), 0)
            setup.assert_called_once_with(truncate=False)

    def test_unhandled_error_returns_one(self):
        def boom():
            raise RuntimeError('nope')
        fake = SimpleNamespace(run=boom)
        with patch.object(main_module, 'Generator', return_value=fake), \
             patch.object(main_module, 'setup_logger'):
            self.assertEqual(main_module.main(), 1)


if __name__ == '__main__':
    unittest.main()
