"""Unit tests that run anywhere (no Check Point binaries needed).

    python -m unittest discover -s tests -v      (from the project folder)
"""
import json
import shlex
import sys
import tarfile
import tempfile
import threading
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import admin_audit as audit_module
import args as args_module
import checkpoint as checkpoint_module
import enforce as enforce_module
import mail as mail_module
import report as report_module
import upload as upload_module
from args import Arguments
from checkpoint import Checkpoint, login_filter
from config import delete_after
from version import BUILD
from report import Report


def admin(name, email='', created='2020-01-01T00:00:00Z', status=''):
    return {'name': name, 'email': email, 'authentication': 'check point password',
            'profile': 'Multi-Domain Super User', 'created': created, 'comments': '',
            'last_login': '', 'product': '', 'log_server': '', 'client_ip': '',
            'status': status, 'note': '', 'strikes': 0}


class CheckpointHarness(Checkpoint):
    sms = False
    days = 60
    start = '2026-08-07T00:00:00Z'
    end = '2026-10-06T00:00:00Z'
    grace_start = '2026-10-06T00:00:00Z'  # new_admin_grace_days = 0
    history_start = '2025-10-06T00:00:00Z'  # last_login_days = 365
    sid = 'SID123'
    api_port = '443'
    log_servers = []
    log_server_ips = []

    def __init__(self, responses):
        self.responses = list(responses)
        self.commands = []
        self.admins = {}
        self.failures = {}
        self.log_incidents = set()
        self.total, self.processed, self.progress_lock = 0, 0, threading.Lock()

    def runcmd(self, cmd, **_kwargs):
        self.commands.append(cmd)
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return json.dumps(response)


class ArgumentHarness(Arguments):
    pass


class ReportHarness(Report):
    """Report + enforcement with mgmt_cli and SMTP replaced by fakes."""
    sms = False
    days = 60
    start = '2026-08-07T00:00:00Z'
    subject = 'test subject'
    hostname = 'MDM1'
    log_servers = []
    mailed = True

    def __init__(self, admins, end='2026-10-06T00:00:00Z', email=False, notify=False,
                 delete=False, delete_error=None):
        self.end = end
        self.email = email or notify or delete
        self.notify = notify or delete
        self.delete = delete
        self.admins = admins
        self.failures = {}
        self.log_incidents = set()
        self.total, self.processed, self.progress_lock = 0, 0, threading.Lock()
        self.notified = {}
        self.deleted = {}
        self.inactive = []
        self.removed = []
        self.delete_error = delete_error

    def delete_admin(self, name):
        if self.delete_error:
            raise self.delete_error
        self.removed.append(name)


class FilterTests(unittest.TestCase):
    def test_only_login_products_count(self):
        self.assertEqual(login_filter('Gateways Connector (Infinity) Branch'),
                         'administrator:"Gateways Connector (Infinity) Branch" AND '
                         'operation:"Log In" AND (product:"SmartConsole" OR product:"WEB_API")')


class CheckpointTests(unittest.TestCase):
    def test_administrators_paginate_in_system_data(self):
        cp = CheckpointHarness([
            {'objects': [{'name': 'one', 'email': ' one@example.com ',
                          'authentication-method': 'check point password',
                          'meta-info': {'creation-time': {'posix': 1784894894383}},
                          'multi-domain-profile': {'name': 'Super'}}], 'total': 2},
            {'objects': [{'name': 'two'}], 'total': 2},
        ])
        cp.administrators()
        self.assertEqual(list(cp.admins), ['one', 'two'])
        self.assertEqual(cp.admins['one']['email'], 'one@example.com')
        self.assertEqual(cp.admins['one']['profile'], 'Super')
        self.assertEqual(cp.admins['one']['created'], '2026-07-24T12:08:14Z')
        self.assertTrue(cp.commands[0].startswith('mgmt_cli --session-id SID123 --port 443 '))
        self.assertIn('offset 1', cp.commands[1])

    def test_api_key_and_excluded_admins_are_skipped(self):
        cp = CheckpointHarness([{'objects': [
            {'name': 'admin', 'authentication-method': 'os password'},
            {'name': 'auto', 'authentication-method': 'api key'},
            {'name': 'jane', 'authentication-method': 'check point password'}], 'total': 3}])
        with patch.object(checkpoint_module, 'skip_auth_methods', ['api key']), \
             patch.object(checkpoint_module, 'exclude_admins', ['admin']):
            cp.administrators()
        self.assertEqual(cp.to_audit(), ['jane'])
        self.assertEqual(cp.admins['auto']['note'], 'authentication: api key')

    def test_exclude_admins_wildcards(self):
        cp = CheckpointHarness([{'objects': [
            {'name': 'admin'}, {'name': 'sysadmin'},
            {'name': 'Configuration Sharing (Infinity) AsiaPac'},
            {'name': 'Gateways Connector (Infinity) Branch'}], 'total': 4}])
        with patch.object(checkpoint_module, 'exclude_admins', ['ADMIN', '*infinity*']), \
             patch.object(checkpoint_module, 'skip_auth_methods', []):
            cp.administrators()
        self.assertEqual(cp.to_audit(), ['sysadmin'])  # exact names stay exact
        self.assertEqual(cp.admins['Gateways Connector (Infinity) Branch']['note'],
                         'exclude_admins: *infinity*')

    LOGIN = {'sid': 'NEWSID', 'url': 'https://127.0.0.1:4434/web_api'}

    def test_login_opens_one_system_data_session(self):
        cp = CheckpointHarness([self.LOGIN, {'message': 'OK'}])
        cp.login()
        self.assertEqual(shlex.split(cp.commands[0])[:5],
                         ['mgmt_cli', 'login', '-r', 'true', '-d'])
        self.assertIn("-d 'System Data'", cp.commands[0])
        self.assertEqual((cp.sid, cp.api_port), ('NEWSID', '4434'))
        cp.logout()
        self.assertEqual(shlex.split(cp.commands[1])[:5],
                         ['mgmt_cli', '--session-id', 'NEWSID', '--port', '4434'])
        self.assertIn('logout', cp.commands[1])
        self.assertEqual(cp.sid, '')

    def test_sms_login_has_no_domain(self):
        cp = CheckpointHarness([self.LOGIN])
        cp.sms = True
        cp.login()
        self.assertNotIn('-d ', cp.commands[0])

    def test_calls_need_a_session(self):
        cp = CheckpointHarness([])
        cp.sid = ''
        with self.assertRaisesRegex(RuntimeError, 'login'):
            cp.administrators()

    def test_session_id_is_masked_in_the_log(self):
        cp = CheckpointHarness([])
        cp.runcmd = lambda cmd, **kw: (self.assertEqual(kw.get('secret'), 'SID123'), '{}')[1]
        cp._mgmt_cli('show', 'session')

    def test_delete_is_published(self):
        cp = CheckpointHarness([{'message': 'OK'}, {'task-id': 't1'}])
        cp.delete_admin('jane doe')
        self.assertEqual(shlex.split(cp.commands[0])[5:],
                         ['delete', 'administrator', 'name', 'jane doe', '--format', 'json'])
        self.assertIn(' publish ', cp.commands[1])

    def test_failed_publish_is_discarded(self):
        cp = CheckpointHarness([{'message': 'OK'},
                                {'code': 'err_publish_failed', 'message': 'locked'},
                                {'message': 'OK'}])
        with self.assertRaisesRegex(RuntimeError, 'locked'):
            cp.delete_admin('jane')
        self.assertIn(' discard ', cp.commands[2])

    MDSS = {'objects': [{'name': 'MDS2', 'ipv4-address': '203.0.113.15'},
                        {'name': 'MLM1', 'ipv4-address': '203.0.113.33'}], 'total': 2}
    HOSTS = {'objects': [{'name': 'H1_._._HOME', 'ipv4-address': '192.0.2.236'}], 'total': 1}

    def test_log_server_names_become_ips(self):
        cp = CheckpointHarness([self.MDSS, self.HOSTS])
        cp.log_servers = ['mds2', '10.9.9.9', 'H1']
        cp.resolve_log_servers()
        self.assertEqual(cp.log_server_ips, ['203.0.113.15', '10.9.9.9', '192.0.2.236'])
        self.assertIn(' mdss ', cp.commands[0])
        self.assertIn(' checkpoint-hosts ', cp.commands[1])

    def test_ips_only_need_no_lookup(self):
        cp = CheckpointHarness([])
        cp.log_servers = ['203.0.113.15']
        cp.resolve_log_servers()
        self.assertEqual((cp.log_server_ips, cp.commands), (['203.0.113.15'], []))

    def test_unknown_log_server_name_stops_the_run(self):
        cp = CheckpointHarness([self.MDSS, self.HOSTS])
        cp.log_servers = ['MDM9']
        with self.assertRaisesRegex(ValueError, "unknown log server 'MDM9'.*mds2"):
            cp.resolve_log_servers()

    def test_sms_looks_up_checkpoint_hosts_only(self):
        cp = CheckpointHarness([self.HOSTS])
        cp.sms = True
        cp.log_servers = ['H1']
        cp.resolve_log_servers()
        self.assertEqual(len(cp.commands), 1)
        self.assertIn(' checkpoint-hosts ', cp.commands[0])

    def test_log_servers_narrow_the_search(self):
        cp = CheckpointHarness([{'logs': [{'administrator': 'jane', 'time': 't'}]}])
        cp.log_server_ips = ['203.0.113.15', '198.51.100.15']
        cp.admins = {'jane': admin('jane')}
        cp.last_login('jane')
        words = shlex.split(cp.commands[0])
        self.assertEqual(words[words.index('new-query.log-servers.1') + 1], '203.0.113.15')
        self.assertEqual(words[words.index('new-query.log-servers.2') + 1], '198.51.100.15')

    def test_login_found_is_active(self):
        cp = CheckpointHarness([{'logs': [
            {'administrator': 'jane', 'time': '2026-10-05T12:09:09Z',
             'product': 'SmartConsole', 'orig_log_server': '192.0.2.236',
             'client_ip': '192.0.2.6'}], 'logs-count': 1}])
        cp.admins = {'jane': admin('jane')}
        cp.last_login('jane')
        a = cp.admins['jane']
        self.assertEqual((a['status'], a['last_login'], a['log_server']),
                         ('active', '2026-10-05T12:09:09Z', '192.0.2.236'))
        words = shlex.split(cp.commands[0])
        self.assertFalse(any(w.startswith('new-query.log-servers') for w in words))  # all
        self.assertEqual(words[words.index('new-query.filter') + 1], login_filter('jane'))

    def test_never_logged_in_is_inactive_without_grace(self):
        empty = {'logs': [], 'logs-count': 0}
        cp = CheckpointHarness([empty] * 4)  # window + last-year query per admin
        cp.admins = {'old': admin('old'),
                     'fresh': admin('fresh', created='2026-10-05T23:00:00Z')}
        cp.audit_logins(['old', 'fresh'])
        self.assertEqual(cp.admins['old']['status'], 'inactive')
        self.assertEqual(cp.admins['fresh']['status'], 'inactive')  # grace 0 by default
        self.assertIn('new-query.custom-start 2025-10-06T00:00:00Z', cp.commands[2])

    def test_every_admin_counts_as_processed(self):
        cp = CheckpointHarness([{'logs': [{'administrator': 'ok', 'time': 't'}]},
                                {'code': 'generic_error', 'message': 'boom'}])
        cp.admins = {'ok': admin('ok'), 'bad': admin('bad')}
        cp.total = 2
        cp.last_login('ok')
        cp.last_login('bad')  # errors count too
        self.assertEqual(cp.processed, 2)

    def test_last_login_timeout_still_inactive(self):
        cp = CheckpointHarness([{'logs': []}] + [self.TIMEOUT] * 3)
        cp.admins = {'jane': admin('jane')}
        cp.audit_logins(['jane'])
        a = cp.admins['jane']
        self.assertEqual((a['status'], a['note']), ('inactive', 'last login unknown (search timed out)'))
        self.assertEqual(cp.failures, {})

    def test_window_longer_than_history_skips_second_search(self):
        cp = CheckpointHarness([{'logs': []}])
        cp.days = 400
        cp.admins = {'jane': admin('jane')}
        with patch.object(checkpoint_module, 'last_login_days', 365):
            cp.audit_logins(['jane'])
        self.assertEqual((cp.admins['jane']['status'], len(cp.commands)), ('inactive', 1))

    def test_grace_period_makes_recent_admins_new(self):
        cp = CheckpointHarness([{'logs': []}] * 2)
        cp.grace_start = '2026-09-06T00:00:00Z'  # 30 days of grace
        cp.admins = {'fresh': admin('fresh', created='2026-09-20T00:00:00Z')}
        cp.audit_logins(['fresh'])
        self.assertEqual(cp.admins['fresh']['status'], 'new')

    def test_inactive_gets_last_login_from_history_search(self):
        cp = CheckpointHarness([{'logs': []}, {'logs': [
            {'administrator': 'jane', 'time': '2026-03-01T09:30:00Z',
             'product': 'SmartConsole', 'client_ip': '10.1.1.1'}]}])
        cp.admins = {'jane': admin('jane')}
        cp.audit_logins(['jane'])
        a = cp.admins['jane']
        self.assertEqual((a['status'], a['last_login'], a['client_ip']),
                         ('inactive', '2026-03-01T09:30:00Z', '10.1.1.1'))

    def test_other_administrator_is_not_a_login(self):
        other = {'logs': [{'administrator': 'jane2', 'time': 'x'}]}
        cp = CheckpointHarness([other, other])
        cp.admins = {'jane': admin('jane')}
        cp.audit_logins(['jane'])
        self.assertEqual((cp.admins['jane']['status'], cp.admins['jane']['last_login']),
                         ('inactive', ''))

    TIMEOUT = __import__('subprocess').TimeoutExpired('show logs', 120)

    @staticmethod
    def query_ranges(cp):
        ranges = []
        for command in cp.commands:
            words = shlex.split(command)
            ranges.append((words[words.index('new-query.custom-start') + 1],
                           words[words.index('new-query.custom-end') + 1]))
        return ranges

    def test_retry_resumes_at_timed_out_older_slice_and_finds_login(self):
        hit = {'logs': [{'administrator': 'jane', 'time': '2026-08-13T00:00:00Z'}]}
        cp = CheckpointHarness([self.TIMEOUT, {'logs': []}, self.TIMEOUT, {'logs': []}, hit])
        cp.admins = {'jane': admin('jane')}
        cp.audit_logins(['jane'])
        sep6, aug22 = '2026-09-06T00:00:00Z', '2026-08-22T00:00:00Z'
        self.assertEqual(self.query_ranges(cp), [
            (cp.start, cp.end), (sep6, cp.end), (cp.start, sep6), (aug22, sep6), (cp.start, aug22)])
        self.assertEqual((cp.admins['jane']['status'], cp.failures), ('active', {}))

    def test_retry_remembers_incomplete_newer_slice(self):
        cp = CheckpointHarness([self.TIMEOUT, self.DOWN, {'logs': []}])
        cp.admins = {'jane': admin('jane')}
        cp.audit_logins(['jane'])
        self.assertEqual(cp.admins['jane']['status'], 'error')
        self.assertIn('audit logs incomplete', cp.failures['jane'])

    def test_history_timeout_steps_down_to_180_then_90_days(self):
        hit = {'logs': [{'administrator': 'jane', 'time': '2026-05-01T00:00:00Z'}]}
        cp = CheckpointHarness([{'logs': []}, self.TIMEOUT, self.TIMEOUT, {'logs': []}, hit])
        cp.admins = {'jane': admin('jane')}
        cp.audit_logins(['jane'])
        apr9, jul8 = '2026-04-09T00:00:00Z', '2026-07-08T00:00:00Z'
        self.assertEqual(self.query_ranges(cp)[1:], [
            (cp.history_start, cp.end), (apr9, cp.end), (jul8, cp.end), (apr9, jul8)])
        self.assertEqual((cp.admins['jane']['status'], cp.admins['jane']['last_login']),
                         ('inactive', '2026-05-01T00:00:00Z'))

    def test_timed_out_window_search_is_retried(self):
        hit = {'logs': [{'administrator': 'jane', 'time': '2026-10-01T08:00:00Z'}]}
        cp = CheckpointHarness([self.TIMEOUT, hit])
        cp.admins = {'jane': admin('jane')}
        cp.total = 1
        cp.audit_logins(['jane'])
        self.assertEqual((cp.admins['jane']['status'], cp.failures), ('active', {}))
        self.assertEqual((cp.processed, len(cp.commands)), (1, 2))  # counted once

    def test_window_search_still_timing_out_is_an_error(self):
        cp = CheckpointHarness([self.TIMEOUT] * 3)
        cp.admins = {'jane': admin('jane')}
        with patch.object(checkpoint_module, 'timeout_retries', 2):
            cp.audit_logins(['jane'])
        self.assertEqual(cp.admins['jane']['status'], 'error')
        self.assertEqual(cp.failures, {'jane': checkpoint_module.TIMEOUT})
        self.assertEqual(len(cp.commands), 3)  # first try + 2 retries, no history search

    def test_no_retries_configured(self):
        cp = CheckpointHarness([self.TIMEOUT])
        cp.admins = {'jane': admin('jane')}
        with patch.object(checkpoint_module, 'timeout_retries', 0):
            cp.audit_logins(['jane'])
        self.assertEqual((cp.admins['jane']['status'], len(cp.commands)), ('error', 1))

    def test_history_searches_run_after_every_window_search(self):
        empty = {'logs': []}
        cp = CheckpointHarness([empty] * 6)
        cp.admins = {n: admin(n) for n in ('a', 'b', 'c')}
        cp.audit_logins(['a', 'b', 'c'])
        starts = [shlex.split(c)[shlex.split(c).index('new-query.custom-start') + 1]
                  for c in cp.commands]
        self.assertEqual(starts, [cp.start] * 3 + [cp.history_start] * 3)

    def test_history_runs_after_retries(self):
        empty = {'logs': []}
        cp = CheckpointHarness([self.TIMEOUT, empty, empty, empty])
        cp.admins = {'jane': admin('jane')}
        cp.audit_logins(['jane'])
        midpoint = '2026-09-06T00:00:00Z'
        self.assertEqual(self.query_ranges(cp), [
            (cp.start, cp.end), (midpoint, cp.end), (cp.start, midpoint), (cp.history_start, cp.end)])
        self.assertEqual((cp.admins['jane']['status'], cp.failures), ('inactive', {}))

    def test_earlier_login_makes_a_new_admin_inactive(self):
        cp = CheckpointHarness([{'logs': []}, {'logs': [
            {'administrator': 'fresh', 'time': '2026-08-01T00:00:00Z'}]}])
        cp.grace_start = '2026-09-06T00:00:00Z'
        cp.admins = {'fresh': admin('fresh', created='2026-09-20T00:00:00Z')}
        cp.audit_logins(['fresh'])
        self.assertEqual((cp.admins['fresh']['status'], cp.admins['fresh']['last_login']),
                         ('inactive', '2026-08-01T00:00:00Z'))

    def test_disconnected_server_gets_no_history_search(self):
        cp = CheckpointHarness([self.DOWN])
        cp.admins = {'jane': admin('jane')}
        cp.audit_logins(['jane'])
        self.assertEqual((cp.admins['jane']['status'], len(cp.commands)), ('error', 1))

    DOWN = {'incidents': [{'severity': 'warning', 'code': 'DISCONNECTED_SOLR_SERVER',
                           'message': 'Log server is disconnected (IP: 203.0.113.100)'}],
            'query-id': 'WEB_API_x'}

    def test_disconnected_log_server_is_not_inactive(self):
        cp = CheckpointHarness([self.DOWN])
        cp.admins = {'jane': admin('jane')}
        cp.last_login('jane')
        self.assertEqual(cp.admins['jane']['status'], 'error')  # no strike
        self.assertIn('audit logs incomplete', cp.failures['jane'])
        self.assertIn('203.0.113.100', cp.failures['jane'])
        self.assertEqual(cp.log_incidents, {'Log server is disconnected (IP: 203.0.113.100)'})
        self.assertEqual(len(cp.commands), 1)  # no last-login search

    def test_ignored_log_server_does_not_block(self):
        cp = CheckpointHarness([self.DOWN, self.DOWN])  # window + last year
        cp.admins = {'jane': admin('jane')}
        with patch.object(checkpoint_module, 'ignore_log_servers', ['203.0.113.100']):
            cp.audit_logins(['jane'])
        self.assertEqual((cp.admins['jane']['status'], cp.admins['jane']['note']),
                         ('inactive', ''))
        self.assertEqual((cp.failures, cp.log_incidents), ({}, set()))

    def test_ignore_matches_the_whole_ip(self):
        cp = CheckpointHarness([self.DOWN])
        cp.admins = {'jane': admin('jane')}
        with patch.object(checkpoint_module, 'ignore_log_servers', ['203.0.113.10']):
            cp.last_login('jane')
        self.assertEqual(cp.admins['jane']['status'], 'error')  # .100 is not .10

    def test_login_on_reachable_server_is_active_despite_incident(self):
        cp = CheckpointHarness([dict(self.DOWN, logs=[
            {'administrator': 'jane', 'time': '2026-10-01T08:00:00Z'}])])
        cp.admins = {'jane': admin('jane')}
        cp.last_login('jane')
        self.assertEqual(cp.admins['jane']['status'], 'active')
        self.assertEqual(cp.failures, {})

    def test_reply_without_logs_or_incidents_is_an_error(self):
        cp = CheckpointHarness([{'query-id': 'WEB_API_x'}])
        cp.admins = {'jane': admin('jane')}
        cp.last_login('jane')
        self.assertEqual(cp.admins['jane']['status'], 'error')
        self.assertIn('no log list', cp.failures['jane'])

    def test_api_error_is_a_failure_not_inactive(self):
        cp = CheckpointHarness([{'code': 'generic_error', 'message': 'boom'}])
        cp.admins = {'jane': admin('jane')}
        cp.last_login('jane')
        self.assertEqual(cp.admins['jane']['status'], 'error')
        self.assertIn('boom', cp.failures['jane'])


class ArgumentTests(unittest.TestCase):
    def parse(self, argv):
        with patch.object(args_module, 'setup_logger'), \
             patch.object(sys, 'argv', ['admin_audit.py'] + argv), \
             patch('builtins.print'):
            parsed = ArgumentHarness()
            parsed.args()
        return parsed

    def test_defaults(self):
        with patch.object(args_module, 'mail_to', ['sec@example.com']), \
             patch.object(args_module, 'mail_server', 'smtp.example.com'), \
             patch.object(args_module, 'mail_from', 'admin_audit@example.com'):
            parsed = self.parse([])
        self.assertEqual(parsed.days, args_module.inactive_days)
        self.assertFalse(parsed.notify or parsed.delete or parsed.sms)
        self.assertTrue(parsed.email)   # every run mails unless -ne

    def test_log_servers_option(self):
        with patch.object(args_module, 'mail_to', ['sec@example.com']), \
             patch.object(args_module, 'mail_server', 'smtp.example.com'), \
             patch.object(args_module, 'mail_from', 'admin_audit@example.com'):
            parsed = self.parse(['-l', 'MDS2, 198.51.100.15'])
        self.assertEqual(parsed.log_servers, ['MDS2', '198.51.100.15'])  # resolved after login

    def test_enforcement_requires_mail_config(self):
        with patch.object(args_module, 'mail_to', []), self.assertRaises(SystemExit):
            self.parse(['-x'])

    def test_default_run_requires_mail_config(self):
        with patch.object(args_module, 'mail_to', []), self.assertRaises(SystemExit):
            self.parse([])

    def test_default_run_requires_mail_from(self):
        with patch.object(args_module, 'mail_to', ['sec@example.com']), \
             patch.object(args_module, 'mail_server', 'smtp.example.com'), \
             patch.object(args_module, 'mail_from', ''), self.assertRaises(SystemExit):
            self.parse([])

    def test_no_email_needs_no_mail_config(self):
        with patch.object(args_module, 'mail_to', []), patch.object(args_module, 'mail_server', ''), \
             patch.object(args_module, 'mail_from', ''):
            parsed = self.parse(['-ne'])
        self.assertFalse(parsed.email)
        self.assertFalse(parsed.notify or parsed.delete)

    def test_no_email_with_notify_or_delete_is_rejected(self):
        with patch.object(args_module, 'mail_to', ['sec@example.com']), \
             patch.object(args_module, 'mail_server', 'smtp.example.com'), \
             patch.object(args_module, 'mail_from', 'admin_audit@example.com'):
            for argv in (['-ne', '-n'], ['-n', '-ne'], ['-ne', '-x'], ['--no-email', '--delete']):
                with self.subTest(argv=argv), self.assertRaises(SystemExit):
                    self.parse(argv)

    def test_delete_implies_notify_and_mails(self):
        with patch.object(args_module, 'mail_to', ['sec@example.com']), \
             patch.object(args_module, 'mail_server', 'smtp.example.com'), \
             patch.object(args_module, 'mail_from', 'admin_audit@example.com'):
            parsed = self.parse(['-x', '-D', '90', '-sub', 'Custom'])
        self.assertEqual((parsed.delete, parsed.notify, parsed.email, parsed.days, parsed.subject),
                         (True, True, True, 90, 'Custom'))


class EnforceTests(unittest.TestCase):
    """Runs writefiles() repeatedly against one state file, like scheduled runs."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        d = Path(self.dir.name)
        self.patches = [
            patch.object(report_module, 'fout', str(d)),
            patch.object(mail_module, 'fout', str(d)),
            patch.object(mail_module, 'mail_to', ['sec@example.com']),
            patch.object(mail_module, 'mail_cc', []),
            patch.object(enforce_module, 'statefile', str(d / 'state.json')),
            patch.object(enforce_module, 'deletedlog', str(d / 'deleted.log')),
        ]
        for p in self.patches:
            p.start()
        self.smtp = patch.object(mail_module.smtplib, 'SMTP').start()
        self.patches.append(self.smtp)
        self.sent = self.smtp.return_value.__enter__.return_value.send_message

    def tearDown(self):
        patch.stopall()
        self.dir.cleanup()

    def run_once(self, day, statuses, **kwargs):
        """One scheduled run on 2026-10-<day>; statuses maps name -> audit status."""
        self.sent.reset_mock()
        admins = {n: admin(n, f'{n}@example.com' if n != 'noemail' else '', status=s)
                  for n, s in statuses.items()}
        rep = ReportHarness(admins, end=f'2026-10-{day:02d}T00:00:00Z', **kwargs)
        rep.writefiles()
        return rep, [c.args[0] for c in self.sent.call_args_list]

    def state(self):
        return json.loads((Path(self.dir.name) / 'state.json').read_text())

    def test_warn_warn_delete(self):
        rep, sent = self.run_once(1, {'jane': 'inactive'}, delete=True)
        self.assertEqual(rep.admins['jane']['strikes'], 1)
        warning, summary = sent
        self.assertEqual((warning['To'], warning['Cc']), ('jane@example.com', None))
        self.assertIn(f'notice 1 of {delete_after}', warning.get_body(('plain',)).get_content())
        self.assertIn('2 scheduled audits from now', warning.get_body(('plain',)).get_content())
        html = warning.get_body(('html',)).get_content()
        self.assertIn('Your administrator account is inactive', html)
        self.assertIn('<b>1 of 3</b>', html)
        self.assertIn('Notice 2', html)  # strike meter

        rep, sent = self.run_once(8, {'jane': 'inactive'}, delete=True)
        self.assertEqual(rep.admins['jane']['strikes'], 2)
        self.assertIn('deleted at the next scheduled audit', sent[0].get_body(('plain',)).get_content())

        rep, sent = self.run_once(15, {'jane': 'inactive'}, delete=True)
        self.assertEqual(rep.removed, ['jane'])
        self.assertEqual(rep.admins['jane']['status'], 'deleted')
        notice, summary = sent
        self.assertTrue(notice['Subject'].startswith(mail_module.deleted_subject))
        self.assertIn('has been deleted', notice.get_body(('plain',)).get_content())
        html = notice.get_body(('html',)).get_content()
        self.assertIn('Your administrator account has been deleted', html)
        self.assertNotIn('Notice 1', html)  # no strike meter once deleted
        self.assertEqual(self.state(), {})
        log = (Path(self.dir.name) / 'deleted.log').read_text().splitlines()
        self.assertEqual(json.loads(log[0])['name'], 'jane')
        self.assertIn('Deleted this run', summary.get_body(('html',)).get_content())

    def test_login_resets_strikes(self):
        self.run_once(1, {'jane': 'inactive'}, notify=True)
        self.assertIn('jane', self.state())
        self.run_once(8, {'jane': 'active'}, notify=True)
        self.assertEqual(self.state(), {})

    def test_rerun_inside_gap_does_not_count(self):
        self.run_once(1, {'jane': 'inactive'}, delete=True)
        rep, sent = self.run_once(1, {'jane': 'inactive'}, delete=True)
        self.run_once(1, {'jane': 'inactive'}, delete=True)
        self.assertEqual(self.state()['jane']['strikes'], 1)
        self.assertEqual(rep.removed, [])
        self.assertEqual(len(sent), 1)  # summary only, no second warning

    def test_without_delete_flag_stops_at_due(self):
        for day in (1, 8, 15, 22):
            rep, sent = self.run_once(day, {'jane': 'inactive'}, notify=True)
        self.assertEqual(rep.removed, [])
        self.assertEqual(self.state()['jane']['strikes'], delete_after)
        self.assertIn('due for deletion', rep.admins['jane']['note'])

    def test_failed_warning_does_not_count(self):
        self.sent.side_effect = [OSError('smtp down'), None]  # warning fails, summary sends
        rep, _ = self.run_once(1, {'jane': 'inactive'}, notify=True)
        self.assertEqual(self.state(), {})
        self.assertIn('smtp down', rep.failures['jane'])

    def test_no_email_still_collects_strikes(self):
        for day in (1, 8, 15):
            rep, sent = self.run_once(day, {'noemail': 'inactive'}, delete=True)
        self.assertEqual(rep.removed, ['noemail'])
        self.assertEqual(len(sent), 1)  # summary only

    def test_failed_delete_is_retried(self):
        for day in (1, 8):
            self.run_once(day, {'jane': 'inactive'}, delete=True)
        rep, _ = self.run_once(15, {'jane': 'inactive'}, delete=True,
                               delete_error=RuntimeError('locked'))
        self.assertIn('locked', rep.failures['jane'])
        self.assertEqual(self.state()['jane']['strikes'], 2)  # still due next run

    def test_report_only_changes_nothing(self):
        self.run_once(1, {'jane': 'inactive'}, notify=True)
        rep, sent = self.run_once(8, {'jane': 'inactive'})
        self.assertEqual(rep.admins['jane']['strikes'], 1)  # shown, not advanced
        self.assertEqual(self.state()['jane']['strikes'], 1)
        self.assertEqual(sent, [])

    def test_summary_is_html_with_text_fallback_and_archive(self):
        rep, sent = self.run_once(1, {'jane': 'inactive', 'noemail': 'inactive',
                                      'bob': 'active'}, notify=True)
        summary = sent[-1]
        self.assertEqual(summary['Subject'], 'test subject')
        html = summary.get_body(('html',)).get_content()
        text = summary.get_body(('plain',)).get_content()
        self.assertIn('Administrator login audit', html)
        self.assertIn('1 / 3', html)
        self.assertIn('no email', html)
        self.assertIn('Active administrators', html)
        self.assertNotIn('Audit logs incomplete', html)
        self.assertIn('None - every administrator was audited.', html)
        self.assertIn('none in 365 days', html)
        self.assertNotIn('id="theme"', html)    # the mail keeps its fixed light colours
        page = next(Path(self.dir.name).rglob('admin_audit.html')).read_text(encoding='utf-8')
        self.assertIn('id="theme"', page)       # the web page has the Auto / Light / Dark switch
        self.assertIn('var(--b1f2937,#1f2937)', page)
        self.assertNotIn('light only', page)
        self.assertIn('jane', text)
        archive = next(Path(self.dir.name).glob('*.tgz'))
        with tarfile.open(archive, 'r:gz') as bundle:
            self.assertIn('admins.csv', bundle.getnames())
        csv_rows = (Path(self.dir.name) / 'admins.csv').read_text().splitlines()
        self.assertTrue(csv_rows[1].startswith('jane,inactive,1'))

    def test_excluded_section_is_last(self):
        statuses = {'jane': 'inactive', 'admin': 'skipped', 'auto': 'skipped'}
        self.sent.reset_mock()
        admins = {n: admin(n, status=s) for n, s in statuses.items()}
        admins['admin']['note'] = 'exclude_admins: admin'
        admins['auto']['note'] = 'authentication: api key'
        ReportHarness(admins, email=True).writefiles()
        summary = self.sent.call_args.args[0]
        html = summary.get_body(('html',)).get_content()
        text = summary.get_body(('plain',)).get_content()
        self.assertIn('2 not audited, warned or deleted: 1 by exclude_admins, 1 by skip_auth_methods', html)
        self.assertGreater(html.index('Excluded administrators'), html.index('Notices sent'))
        self.assertIn('authentication: api key', html)
        self.assertTrue(text.rstrip().endswith(f'auto: authentication: api key\n\nBuild: {BUILD}'))

    def test_summary_mail_is_sent_when_email_is_on(self):
        self.sent.reset_mock()
        ReportHarness({'jane': admin('jane', status='inactive')}, email=True).writefiles()
        self.assertEqual(self.sent.call_count, 1)

    def test_no_summary_mail_when_email_is_off(self):
        self.sent.reset_mock()
        ReportHarness({'jane': admin('jane', status='inactive')}, email=False).writefiles()
        self.sent.assert_not_called()

    def test_failed_summary_mail_is_logged_and_flagged(self):
        self.sent.side_effect = OSError('smtp down')
        rep = ReportHarness({'jane': admin('jane', status='inactive')}, email=True)
        rep.writefiles()
        self.assertFalse(rep.mailed)

    def summary_log(self, email, mailed):
        rep = ReportHarness({'jane': admin('jane', status='inactive')}, email=email)
        rep.mailed = mailed
        with self.assertLogs('admin_audit', 'INFO') as logs:
            rep.summary()
        return [m for m in logs.output if '[summary] mail ' in m]

    def test_summary_log_says_mail_sent(self):
        lines = self.summary_log(True, True)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].endswith('[summary] mail sent'))

    def test_summary_log_says_mail_not_sent(self):
        lines = self.summary_log(True, False)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].endswith('[summary] mail NOT sent'))

    def test_summary_log_says_mail_off(self):
        lines = self.summary_log(False, True)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].endswith('[summary] mail off (-ne)'))

    def test_page_is_written_without_mail(self):
        rep, sent = self.run_once(1, {'jane': 'inactive', 'bob': 'active'})
        self.assertEqual(sent, [])
        page = (Path(self.dir.name) / report_module.HTML).read_text(encoding='utf-8')
        self.assertIn('Administrator login audit', page)
        self.assertIn('next to this page', page)
        self.assertNotIn('attached archive', page)

    def test_page_is_not_in_the_mail_archive(self):
        self.run_once(1, {'jane': 'inactive'}, notify=True)
        archive = next(Path(self.dir.name).glob('*.tgz'))
        with tarfile.open(archive, 'r:gz') as bundle:
            self.assertNotIn(report_module.HTML, bundle.getnames())


class MainExitCodeTests(unittest.TestCase):
    """main() exit code and the upload after a failed summary mail, with the API steps stubbed."""

    def audit(self, mail_fails, uploaded=True):
        outer = self

        class StubAudit(audit_module.Audit):
            def args(self):
                self.email, self.upload_on = True, True

            def createdir(self):
                pass

            def cleanup(self):
                pass

            def window(self):
                self.start, self.end = '2026-08-07T00:00:00Z', '2026-10-06T00:00:00Z'

            def login(self):
                pass

            def logout(self):
                pass

            def resolve_log_servers(self):
                pass

            def administrators(self):
                self.admins = {'jane': admin('jane', 'jane@example.com', status='active')}

            def to_audit(self):
                return []

            def mp(self, *_args):
                pass

            def writefiles(self):
                if mail_fails:
                    self.mailed = False

            def upload_results(self):
                outer.uploads += 1
                self.uploaded = uploaded

            def summary(self):
                pass

        return StubAudit

    def run_main(self, **kwargs):
        self.uploads = 0
        with patch.object(audit_module, 'Audit', self.audit(**kwargs)), \
             patch.object(audit_module, 'setup_logger'):
            return audit_module.main()

    def test_failed_summary_mail_exits_2(self):
        self.assertEqual(self.run_main(mail_fails=True), 2)

    def test_mailed_and_uploaded_exits_0(self):
        self.assertEqual(self.run_main(mail_fails=False), 0)

    def test_upload_still_runs_after_failed_summary_mail(self):
        self.run_main(mail_fails=True)
        self.assertEqual(self.uploads, 1)

    def test_real_failed_mail_does_not_stop_upload(self):
        # the real writefiles() with SMTP down, then upload_results()
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__('shutil').rmtree(d, ignore_errors=True))
        outer = self

        class Real(self.audit(mail_fails=False, uploaded=True)):
            writefiles = ReportHarness.writefiles

            def mode(self):
                return 'report only'
        smtp = patch.object(mail_module.smtplib, 'SMTP').start()
        smtp.return_value.__enter__.return_value.send_message.side_effect = OSError('smtp down')
        for p in (patch.object(report_module, 'fout', d), patch.object(mail_module, 'fout', d),
                  patch.object(mail_module, 'mail_to', ['sec@example.com']),
                  patch.object(mail_module, 'mail_cc', []),
                  patch.object(enforce_module, 'statefile', d + '/state.json'),
                  patch.object(enforce_module, 'deletedlog', d + '/deleted.log')):
            p.start()
        self.addCleanup(patch.stopall)
        self.uploads = 0
        with patch.object(audit_module, 'Audit', Real), patch.object(audit_module, 'setup_logger'):
            self.assertEqual(audit_module.main(), 2)
        self.assertEqual(outer.uploads, 1)


class UploadArgumentTests(unittest.TestCase):
    parse = ArgumentTests.parse

    @staticmethod
    def mail():
        stack = ExitStack()
        stack.enter_context(patch.object(args_module, 'mail_to', ['sec@example.com']))
        stack.enter_context(patch.object(args_module, 'mail_server', 'smtp.example.com'))
        return stack

    def test_no_upload_is_independent_of_no_email(self):
        with patch.object(args_module, 'upload_url', 'https://dash.example/admin_audit-upload/'), \
             patch.object(args_module, 'upload_token', 't'), self.mail():
            both = self.parse(['-ne', '-nu'])
            mail_only = self.parse(['-nu'])
            upload_only = self.parse(['-ne'])
        self.assertEqual((both.email, both.upload_on), (False, False))
        self.assertEqual((mail_only.email, mail_only.upload_on), (True, False))
        self.assertEqual((upload_only.email, upload_only.upload_on), (False, True))

    def test_upload_off_without_url(self):
        with patch.object(args_module, 'upload_url', ''), self.mail():
            parsed = self.parse([])
        self.assertFalse(parsed.upload_on)

    def test_upload_on_with_url_and_token(self):
        with patch.object(args_module, 'upload_url', 'https://dash.example/admin_audit-upload/'), \
             patch.object(args_module, 'upload_token', 't'), self.mail():
            self.assertTrue(self.parse([]).upload_on)
            parsed = self.parse(['-nu'])
        self.assertEqual((parsed.upload_on, parsed.no_upload), (False, True))

    def test_upload_url_needs_a_token(self):
        with patch.object(args_module, 'upload_url', 'https://dash.example/admin_audit-upload/'), \
             patch.object(args_module, 'upload_token', ''), self.mail(), \
             patch('sys.stderr'), self.assertRaises(SystemExit):
            self.parse([])


class FakeDav:
    """Local stand-in for nginx /admin_audit-upload/: bearer token, PUT, DELETE, GET <folder>/ as JSON."""

    def __init__(self, root, token='secret', fail_put=None):
        import http.server
        import os
        from urllib.parse import unquote
        dav = self
        self.root, self.token, self.fail_put, self.log = root, token, fail_put, []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _path(self):
                return os.path.join(dav.root, *unquote(self.path[len('/admin_audit-upload/'):]).split('/'))

            def _answer(self, code, body=b''):
                self.send_response(code)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _ok(self):
                dav.log.append((self.command, self.path))
                if self.headers.get('Authorization') != f'Bearer {dav.token}':
                    self._answer(401)
                    return False
                return True

            def do_PUT(self):
                body = self.rfile.read(int(self.headers['Content-Length']))
                if not self._ok():
                    return
                if dav.fail_put and self.path.endswith(dav.fail_put):
                    return self._answer(500)
                path = self._path()
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, 'wb') as f:
                    f.write(body)
                self._answer(201)

            def do_DELETE(self):
                if not self._ok():
                    return
                path = self._path()
                if not os.path.isfile(path):
                    return self._answer(404)
                os.remove(path)
                self._answer(204)

            def do_GET(self):
                if not self._ok():
                    return
                path = self._path()
                if not os.path.isdir(path):
                    return self._answer(404)
                rows = [{'name': n, 'type': 'directory' if os.path.isdir(os.path.join(path, n)) else 'file'}
                        for n in sorted(os.listdir(path))]
                self._answer(200, json.dumps(rows).encode())

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.url = f'http://127.0.0.1:{self.server.server_address[1]}/admin_audit-upload/'
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class UploadHarness(ReportHarness, upload_module.Upload):
    log_servers = ['MDM1']
    started = 1794000000
    no_upload = False
    upload_on = True


class UploadTests(unittest.TestCase):
    """A run's files written by writefiles(), then upload_results() against FakeDav."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name) / 'out'
        self.site = Path(self.tmp.name) / 'site'
        self.out.mkdir()
        for p in (patch.object(report_module, 'fout', str(self.out)),
                  patch.object(upload_module, 'fout', str(self.out)),
                  patch.object(upload_module, 'upload_retries', 0),
                  patch.object(enforce_module, 'statefile', str(self.out / 'state.json')),
                  patch.object(enforce_module, 'deletedlog', str(self.out / 'deleted.log'))):
            p.start()
        admins = {'jane': admin('jane', 'jane@example.com', status='inactive'),
                  'bob': admin('bob', status='active'),
                  'admin': admin('admin', status='skipped')}
        self.rep = UploadHarness(admins)
        self.rep.writefiles()

    def tearDown(self):
        patch.stopall()
        self.tmp.cleanup()

    def dav(self, **kwargs):
        dav = FakeDav(str(self.site), **kwargs)
        self.addCleanup(dav.close)
        patch.object(upload_module, 'upload_url', dav.url).start()
        patch.object(upload_module, 'upload_token', 'secret').start()
        return dav

    def test_summary(self):
        files = [str(self.out / 'admins.csv')]
        path = upload_module.write_summary(str(self.out / upload_module.SUMMARY), self.rep, files)
        s = json.loads(Path(path).read_text(encoding='utf-8'))
        self.assertEqual((s['server'], s['days'], s['delete_after']), ('MDM1', 60, delete_after))
        self.assertEqual(s['counts'], {'inactive': 1, 'active': 1, 'skipped': 1})
        self.assertEqual([a['name'] for a in s['admins']], ['admin', 'bob', 'jane'])
        self.assertEqual(set(s['admins'][0]), set(report_module.COLUMNS))
        self.assertEqual(s['files'], [{'name': 'admins.csv', 'size': (self.out / 'admins.csv').stat().st_size}])
        self.assertEqual(s['mode'], 'report only (no strikes counted)')

    def test_upload_mirrors_the_run(self):
        dav = self.dav()
        old = self.site / 'MDM1'
        old.mkdir(parents=True)
        (old / 'admin_audit_1.tgz').write_text('old')
        (self.site / 'MDM2').mkdir()
        (self.site / 'MDM2' / 'keep.csv').write_text('')
        note = self.rep.upload_results()
        self.assertTrue(self.rep.uploaded)
        self.assertIn('done: 8 file(s)', note)
        self.assertIn('deleted 1 old: admin_audit_1.tgz', note)
        self.assertEqual(sorted(p.name for p in old.iterdir()),
                         sorted(upload_module.FILES + [upload_module.SUMMARY]))
        self.assertTrue((self.site / 'MDM2' / 'keep.csv').exists())
        puts = [p for m, p in dav.log if m == 'PUT']
        self.assertTrue(puts[0].endswith('/MDM1/admin_audit.html'))
        self.assertTrue(puts[-1].endswith('/MDM1/summary.json'))

    def test_failed_put_keeps_the_old_summary(self):
        self.dav(fail_put='admins.json')
        note = self.rep.upload_results()
        self.assertEqual((note, self.rep.uploaded), ('NOT done', False))
        self.assertFalse((self.site / 'MDM1' / 'summary.json').exists())

    def test_bad_token(self):
        self.dav(token='other')
        with self.assertLogs('admin_audit', 'ERROR') as logs:
            self.rep.upload_results()
        self.assertFalse(self.rep.uploaded)
        self.assertIn('upload_token not accepted', logs.output[0])

    def test_off(self):
        self.rep.upload_on, self.rep.no_upload = False, True
        self.assertEqual(self.rep.upload_results(), 'off (-nu)')
        self.assertTrue(self.rep.uploaded)
        self.assertFalse(self.site.exists())

    def test_bad_url(self):
        with self.assertRaises(upload_module.UploadError):
            upload_module.Uploader('reports.example.com/admin_audit-upload/', 't', True, 10)


if __name__ == '__main__':
    unittest.main()
