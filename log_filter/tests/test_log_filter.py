"""Unit tests that run anywhere (no Check Point binaries needed).

    python -m unittest discover -s tests -v      (from the log_filter folder)
"""
import csv
import hashlib
import io
import json
import os
import re
import shlex
import sys
import tarfile
import threading
import time
import zipfile
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from email.utils import formatdate
import tempfile
import unittest
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import distribute as distribute_module
import log_filter as main_module
import install as install_module
import mail as mail_module
import pdf as pdf_module
import report as report_module
import upload as upload_module
from args import (Arguments, check_fields, expand, field_list, field_patterns, log_groups,
                  log_time, parse_mdsstat, remote_args, select_groups, time_sections, window_hours,
                  window_name)
from log_filter import LogFilter
from funcs import CommandError, runcmd
from records import Matcher, clean, iter_records, plan, process, sic_cn, text_lines
from version import BUILD

PREAMBLE = (
    'Setting default unification scheme ($FWDIR/log/log_unification_scheme.C). to overwrite use -sf \n'
    'reading from file 2026-09-24_000000.log\n'
    'There are 4 records in the file\n'
    '\n')

HEAD = ('==>Version: 5 Sequence Number: 1 LUUID: {{0x0,0x0,0x0,0x0}} ContextNum: "<null>" '
        'HLL Key: "<max_null>" LogId: 0 Origin: 192.168.1.245 Time: 23Sep2026-06:40:12 '
        'Flags: 0x6dd04 Interface: "eth0" Direction: outbound Connection Direction: Unknown '
        'Action: {action} OriginSicName: "CN=GW1,O=R1.lab.37xzgn" ')

# a single-line connection with no user
REC_PLAIN = ('{n} ' + HEAD + "['product': \"VPN-1 & FireWall-1\"] "
             "['__policy_id_tag': \"product=VPN-1 & FireWall-1[db_tag={{075055FB}};mgmt=R1;policy_name=main]\"] "
             "['src': 192.168.1.245] ['s_port': 41072] ['dst': {dst}] ['service': {svc}] "
             "['proto': 6] ['user': \"\"] ['UP_match_table': TABLE_START] ['ROW_START': 0]  "
             "['rule_name': \"Implied Rule \"] ['ROW_END': 0] ['ROW_START': 1]  "
             "['rule_name': \"Cleanup\"] ['ROW_END': 1] ['UP_match_table': TABLE_END] <== \n")

# identity values end with a newline, so the record spans several lines
REC_USER = ('{n} ' + HEAD + "['product': \"VPN-1 & FireWall-1\"] ['src': 10.1.1.5] "
            "['dst': {dst}] ['service': {svc}] ['scheme:': \"IKE\"] ['user': \"jsmith\n"
            "\"] ['src_user_name': \"jsmith\n"
            "\"] ['src_user_dn': \"CN=jsmith,DC=ad,DC=lab\n"
            "\"] ['rule_name': \"4.2_Lab Access\"] <== \n")

# Remote Access login (SmartConsole: Blade "Mobile Access", Action "Log In");
# a failed one has Action "associate failed", status Failure, office mode 0.0.0.0
REC_LOGIN = ('{n} ' + HEAD + "['product': \"Connectra\"] ['cvpn_category': \"Session\"] "
             "['event_type': \"{event}\"] ['client_name': \"Endpoint Security VPN\"] "
             "['user': \"{user}\"] ['auth_method': \"RADIUS\"] ['login_option': \"Standard\"] "
             "['src': 203.0.113.177] ['office_mode_ip': 10.167.8.59] ['proto': 6] "
             "['service': 443] ['status': \"{status}\"] ['reason': \"\"] <== \n")


def login(n, user, status='Success', event='Login'):
    action = 'associate' if status == 'Success' else 'associate failed'
    return (REC_LOGIN.replace('{user}', user).replace('{status}', status)
            .replace('{event}', event).format(n=n, action=action))


# no dst: a system message, JSON payload spanning lines
REC_SYSLOG = ('{n} ' + HEAD + "['default_device_message': \"{{\"action\":\"Accept\"}}\n"
              "\"] ['product': \"Syslog\"] <== \n")


def record(template, n=0, action='accept', dst='10.2.2.2', svc='443'):
    return template.format(n=n, action=action, dst=dst, svc=svc)


def sample():
    return (PREAMBLE
            + record(REC_PLAIN, 0, dst='192.168.1.230', svc='53')
            + record(REC_USER, 1, dst='192.168.1.230', svc='443')
            + record(REC_SYSLOG, 2)
            + record(REC_USER, 3, action='drop', dst='8.8.8.8', svc='53'))


def extract(text, fields, **kw):
    return Matcher(fields, **kw).extract(text)


class ParseTests(unittest.TestCase):

    def test_clean(self):
        self.assertEqual(clean(' "jsmith\n" '), 'jsmith')
        self.assertEqual(clean('"<null>"'), '')
        self.assertEqual(clean('<max_null>'), '')
        self.assertEqual(clean('""'), '')
        self.assertEqual(clean('443'), '443')

    def test_bracket_fields(self):
        text = record(REC_PLAIN, dst='10.9.9.9', svc='8080')
        self.assertEqual(extract(text, ['dst', 'service', 'user', 'src']),
                         ('10.9.9.9', '8080', '', '192.168.1.245'))

    def test_multiline_user(self):
        text = record(REC_USER)
        self.assertEqual(extract(text, ['user', 'src_user_name', 'src_user_dn']),
                         ('jsmith', 'jsmith', 'CN=jsmith,DC=ad,DC=lab'))

    def test_header_fields(self):
        text = record(REC_PLAIN, action='drop')
        self.assertEqual(extract(text, ['Action', 'Origin', 'Direction', 'Connection Direction',
                                        'OriginSicName', 'Time']),
                         ('drop', '192.168.1.245', 'outbound', 'Unknown',
                          'CN=GW1,O=R1.lab.37xzgn', '23Sep2026-06:40:12'))

    def test_alert_is_split_from_action(self):
        text = record(REC_PLAIN, action='drop Alert: "spoofalert"')
        self.assertEqual(extract(text, ['Action', 'Alert']), ('drop', 'spoofalert'))

    def test_repeated_field_joined(self):
        self.assertEqual(extract(record(REC_PLAIN), ['rule_name']), ('Implied Rule; Cleanup',))

    def test_trailing_colon_name(self):
        self.assertEqual(extract(record(REC_USER), ['scheme']), ('IKE',))

    def test_nested_brackets_do_not_leak(self):
        text = record(REC_PLAIN)
        self.assertEqual(extract(text, ['__policy_id_tag', 'src']),
                         ('product=VPN-1 & FireWall-1[db_tag={075055FB};mgmt=R1;policy_name=main]',
                          '192.168.1.245'))

    def test_prefix_name_does_not_match_longer_field(self):
        # ['user'] must not pick up ['user_dn'] or similar
        text = record(REC_USER)
        self.assertEqual(extract(text, ['src_user']), ('',))

    def test_require(self):
        self.assertIsNone(extract(record(REC_SYSLOG), ['dst'], require=['dst']))
        self.assertIsNone(extract(record(REC_PLAIN), ['dst'], require=['user']))
        self.assertIsNotNone(extract(record(REC_USER), ['dst'], require=['user']))

    def test_match_and_exclude(self):
        text = record(REC_PLAIN, action='accept', dst='10.90.1.1')
        self.assertIsNotNone(extract(text, ['dst'], match={'Action': ['ACCEPT']}))
        self.assertIsNone(extract(text, ['dst'], match={'Action': ['drop']}))
        self.assertIsNotNone(extract(text, ['dst'], match={'dst': ['10.90.*']}))
        self.assertIsNone(extract(text, ['dst'], match={'dst': ['10.9.*']}))
        self.assertIsNone(extract(text, ['dst'], exclude={'service': ['443', '53']}))
        self.assertIsNotNone(extract(text, ['dst'], exclude={'service': '22'}))

    def test_origins(self):
        # -O keeps a record when the CN of its OriginSicName is listed (any case)
        text = record(REC_PLAIN, dst='10.90.1.1')
        self.assertEqual(extract(text, ['dst'], origins=['gw1']), ('10.90.1.1',))
        self.assertEqual(extract(text, ['dst'], origins=['other', 'GW1']), ('10.90.1.1',))
        self.assertIsNone(extract(text, ['dst'], origins=['gw2']))
        self.assertIsNone(extract(text.replace('OriginSicName: "CN=GW1,O=R1.lab.37xzgn" ', ''),
                                  ['dst'], origins=['gw1']))
        self.assertEqual(sic_cn('CN=cxl1,O=R1.mdm1.home.37xzgn'), 'cxl1')
        self.assertEqual(sic_cn('"CN=My GW,O=x"'), 'my gw')
        self.assertEqual(sic_cn(''), '')

    def test_match_field_must_be_present(self):
        # a match field that cannot be empty rejects the record on a substring
        # test, before any regex runs; a pattern that accepts '' does not
        m = Matcher(['user'], match={'event_type': ['Login'], 'Action': ['*']})
        self.assertEqual(m.tokens, ("['event_type",))
        self.assertIsNone(m.extract(record(REC_USER)))
        self.assertEqual(m.extract(login(0, 'Jo Smith (jo@lab)')), ('Jo Smith (jo@lab)',))
        loose = Matcher(['dst'], match={'user': ['*']})
        self.assertEqual(loose.tokens, ())
        self.assertIsNotNone(loose.extract(record(REC_SYSLOG)))

    def test_iter_records(self):
        stats = Counter()
        lines = sample().encode().splitlines(keepends=True)
        recs = list(iter_records(lines, stats))
        self.assertEqual(len(recs), 4)
        self.assertEqual(stats['malformed'], 0)
        self.assertTrue(recs[1].startswith(b'1 ==>'))

    def test_iter_records_malformed(self):
        stats = Counter()
        text = '0 ==>Version: 5 [\'dst\': 1.1.1.1]\n' + record(REC_PLAIN, 1) + '2 ==>cut off\n'
        recs = list(iter_records(text.encode().splitlines(keepends=True), stats))
        self.assertEqual(len(recs), 1)
        self.assertEqual(stats['malformed'], 2)

    def test_start_with_second_index(self):
        # CPLogFilePrint -start prints "1121  1109 ==>"
        text = record(REC_PLAIN).replace('0 ==>', '1121  1109 ==>', 1)
        self.assertEqual(len(list(iter_records([text.encode()], Counter()))), 1)


class ChunkTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, 'x.log.CPLogFilePrint')
        body = PREAMBLE + ''.join(
            record([REC_PLAIN, REC_USER, REC_SYSLOG][n % 3], n, dst=f'10.0.{n % 7}.1', svc=str(n % 5))
            for n in range(200))
        Path(self.path).write_bytes(body.encode())
        self.size = os.path.getsize(self.path)
        self.matcher = Matcher(['dst', 'service', 'user'], require=['dst'])

    def tearDown(self):
        self.tmp.cleanup()

    def run_chunks(self, chunk):
        rows, stats = Counter(), Counter()
        for task in plan([self.path], ['.log'], chunk):
            r = process(task + (self.matcher,))
            self.assertIsNone(r['error'])
            rows.update(r['rows'])
            stats.update(r['stats'])
        return rows, stats

    def test_every_chunk_size_gives_the_same_result(self):
        whole, whole_stats = self.run_chunks(self.size + 1)
        self.assertEqual(whole_stats['read'], 200)
        self.assertEqual(whole_stats['matched'], 134)  # every syslog record lacks dst
        for chunk in (1, 7, 100, 333, 1000, 4096):
            rows, stats = self.run_chunks(chunk)
            self.assertEqual(rows, whole, chunk)
            self.assertEqual(stats['read'], 200, chunk)
            self.assertEqual(stats['malformed'], 0, chunk)

    def test_plan(self):
        tasks = plan([self.path, '/var/log/fw.log'], ['.log'], 1000)
        self.assertEqual(tasks[-1], ('/var/log/fw.log', None, None))
        self.assertEqual(tasks[0][1], 0)
        self.assertEqual(tasks[-2][2], self.size)
        self.assertEqual(len(tasks) - 1, -(-self.size // 1000))

    def test_empty_file(self):
        empty = os.path.join(self.tmp.name, 'empty.CPLogFilePrint')
        Path(empty).write_bytes(b'')
        self.assertEqual(plan([empty], ['.log'], 100), [(empty, 0, 0)])
        self.assertEqual(list(text_lines(empty, 0, 0)), [])

    def test_missing_file_is_reported_not_raised(self):
        r = process((os.path.join(self.tmp.name, 'nope'), 0, 10, self.matcher))
        self.assertIn('FileNotFoundError', r['error'])

    @unittest.skipUnless(os.path.exists('/bin/bash'), 'needs bash')
    def test_runcmd_streams_and_raises(self):
        with patch('funcs.cpprofile', ':'):
            self.assertEqual(list(runcmd('printf "a\\nb\\n"')), [b'a\n', b'b\n'])
            with self.assertRaises(CommandError):
                list(runcmd('echo out; echo oops >&2; exit 3'))


class ArgsTests(unittest.TestCase):

    def test_expand(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ('a.log', 'b.CPLogFilePrint', 'notes.txt'):
                Path(d, name).write_text('x')
            files = expand([d], ['*.log', '*.CPLogFilePrint'])
            self.assertEqual([Path(f).name for f in files], ['a.log', 'b.CPLogFilePrint'])
            self.assertEqual(len(expand([str(Path(d, 'notes.txt')), str(Path(d, '*.log')),
                                         str(Path(d, 'a.log'))], [])), 2)
            with self.assertRaises(FileNotFoundError):
                expand([str(Path(d, 'missing.log'))], [])

    MDS = '/opt/CPmds-R82.10/customers/{}/CPsuite-R82.10/fw1/log/{}'

    def test_log_groups(self):
        files = [self.MDS.format(d, f) for d in ('R3', 'H3')
                 for f in ('2026-09-18_000000.log', 'fw.log')]
        files.append('/var/log/opt/CPsuite-R82.10/fw1/log/fw.log')
        groups = log_groups(files)
        self.assertEqual(list(groups)[:2], ['H3', 'R3'])
        self.assertEqual(groups['R3'], [self.MDS.format('R3', '2026-09-18_000000.log'),
                                        self.MDS.format('R3', 'fw.log')])
        self.assertEqual(groups[str(Path('/var/log/opt/CPsuite-R82.10/fw1/log'))],
                         ['/var/log/opt/CPsuite-R82.10/fw1/log/fw.log'])

    def test_show_prints_list_and_groups(self):
        files = [self.MDS.format(d, '2026-09-18_000000.log') for d in ('R3', 'H3')]
        files.append(self.MDS.format('R3', '2026-09-21_000000.log'))
        with patch('args.glob', return_value=files), patch('builtins.print') as out, \
                patch('args.mds_domains', return_value={}):
            Arguments.show('all')
        text = '\n'.join(str(c.args[0]) for c in out.call_args_list)
        self.assertIn(files[0] + '\n', text)  # one per line, as before
        self.assertIn('[ R3 ]\n\n' + ','.join(sorted(files[0::2])), text)
        self.assertIn('[ H3 ]\n\n' + files[1], text)

    MDSSTAT = [
        '+-----+-----------------+-----------------+------------+----------+----------+',
        '| Type| Name            | IP address      | FWM        | FWD      | CPD      |',
        '+-----+-----------------+-----------------+------------+----------+----------+',
        '| MDS | -               | 192.168.1.230   | up 4523    | up 4522  | up 4390  |',
        '| CMA |R3               | 192.168.1.231   | up 5043    | up 5020  | up 4987  |',
        '| CMA |H3_Server        | 192.168.1.232   | up 5101    | up 5099  | up 5011  |',
    ]

    # an MLM: mdsstat cuts long domain server names short
    MLMSTAT = [
        '+------+--------------------+-----------------+-------------+-------------+',
        '| Type | Name               | IP address      | FWM         | FWMHA       |',
        '+------+--------------------+-----------------+-------------+-------------+',
        '| MDS  |          -         | 198.51.100.253   | up 49646    | up 41346    |',
        '+------+--------------------+-----------------+-------------+-------------+',
        '| CMA  | VPN-EU1_LogServ... | 198.51.100.135   | up 49396    | down        |',
        '| CMA  | BRN-EMEA-DC_Log... | 198.51.100.115   | up 49110    | down        |',
        '| CMA  | BRN-EMEA-VPN_Lo... | 198.51.100.221   | up 50507    | down        |',
        '| CMA  | MEA_LogServer_M... | 198.51.100.224   | up 51126    | down        |',
    ]

    def test_parse_mdsstat(self):
        self.assertEqual(parse_mdsstat(self.MDSSTAT),
                         {'192.168.1.231': 'R3', '192.168.1.232': 'H3_Server'})
        self.assertEqual(parse_mdsstat(self.MLMSTAT)['198.51.100.135'], 'VPN-EU1_LogServ...')

    def test_select_groups(self):
        groups = {'H3': ['h'], 'R3': ['r'], 'X_Server': ['x']}
        ips = parse_mdsstat(self.MDSSTAT)
        self.assertEqual(select_groups(groups, ['r3'], ips), ({'R3': ['r']}, []))
        self.assertEqual(select_groups(groups, ['192.168.1.231'], ips), ({'R3': ['r']}, []))
        # H3_Server in mdsstat, H3 on disk; X on the command line, X_Server on disk
        self.assertEqual(select_groups(groups, ['192.168.1.232', 'X'], ips),
                         ({'H3': ['h'], 'X_Server': ['x']}, []))
        selected, problems = select_groups(groups, ['nope', '10.9.9.9'], ips)
        self.assertEqual(selected, {})
        self.assertEqual(problems, ['nope: no logs found',
                                    '10.9.9.9: not a domain server IP in mdsstat'])

    def test_select_groups_clipped_mdsstat_names(self):
        groups = {'VPN-EU1_LogServer_MLM001': ['u'], 'BRN-EMEA-DC_LogServer': ['d'],
                  'BRN-EMEA-VPN_LogServer': ['v'],
                  'MEA_LogServer_MLM001': ['m1'], 'MEA_LogServer_MLM002': ['m2']}
        ips = parse_mdsstat(self.MLMSTAT)
        self.assertEqual(select_groups(groups, ['198.51.100.135', '198.51.100.221'], ips),
                         ({'VPN-EU1_LogServer_MLM001': ['u'],
                           'BRN-EMEA-VPN_LogServer': ['v']}, []))
        # the clipped name fits two directories: ask for the full name
        selected, problems = select_groups(groups, ['198.51.100.224'], ips)
        self.assertEqual(selected, {})
        self.assertIn('MEA_LogServer_MLM001, MEA_LogServer_MLM002', problems[0])
        self.assertEqual(select_groups(groups, ['mea_logserver_mlm002'], ips)[0],
                         {'MEA_LogServer_MLM002': ['m2']})

    def show_output(self, target, files, mdsstat=None):
        ips = parse_mdsstat(mdsstat or self.MDSSTAT)
        with patch('args.glob', return_value=files), patch('builtins.print') as out, \
                patch('args.mds_domains', return_value=ips):
            code = Arguments.show(target)
        return code, '\n'.join(str(c.args[0]) for c in out.call_args_list)

    def test_show_lists_domains_only(self):
        files = [self.MDS.format(d, f) for d in ('R3', 'H3')
                 for f in ('2026-09-18_000000.log', 'fw.log')]
        code, text = self.show_output('', files)
        self.assertEqual(code, 0)
        self.assertRegex(text, r'R3\s+192\.168\.1\.231\s+2 logs')
        self.assertRegex(text, r'H3\s+192\.168\.1\.232\s+2 logs')
        self.assertNotIn('fw.log', text)
        self.assertNotIn('./log_filter.py -l', text)

    def test_show_ip_with_clipped_mdsstat_name(self):
        files = [self.MDS.format(d, 'fw.log')
                 for d in ('VPN-EU1_LogServer_MLM001', 'BRN-EMEA-DC_LogServer')]
        code, text = self.show_output('198.51.100.135', files, self.MLMSTAT)
        self.assertEqual(code, 0)
        self.assertIn('##### VPN-EU1_LogServer_MLM001 #####', text)
        self.assertNotIn('BRN-EMEA-DC', text)
        code, text = self.show_output('', files, self.MLMSTAT)
        self.assertRegex(text, r'VPN-EU1_LogServer_MLM001\s+198.51.100.135')

    def test_show_one_domain(self):
        files = [self.MDS.format(d, f) for d in ('R3', 'H3')
                 for f in ('2026-09-18_000000.log', 'fw.log')]
        for target in ('R3', 'r3', '192.168.1.231'):
            code, text = self.show_output(target, files)
            self.assertEqual(code, 0)
            self.assertIn('##### R3 #####', text)
            self.assertIn('[ last 24 hours ]', text)
            self.assertIn('[ All Time ]\n\n./log_filter.py -l ' + ','.join(files[:2]), text)
            self.assertNotIn('/H3/', text)
        # 'all' keeps one list per domain, no time windows
        code, text = self.show_output('ALL', files)
        self.assertIn('[ H3 ]', text)
        self.assertIn('[ R3 ]', text)
        self.assertNotIn('last 24 hours', text)

    def test_time_sections(self):
        now = datetime(2026, 9, 24, 12, 0)
        log = '/opt/CPmds-R82.10/customers/R3/CPsuite-R82.10/fw1/log/{}'
        names = ['2026-08-01_000000.log', '2026-09-01_000000.log', '2026-09-15_000000.log',
                 '2026-09-20_000000.log', '2026-09-23_000000.log', '2026-09-24_000000.log',
                 'fw.log']
        files = [log.format(n) for n in names]
        sections = dict(time_sections(reversed(files), now=now))
        short = {k: [Path(f).name for f in v] for k, v in sections.items()}
        self.assertEqual(list(short), ['last 24 hours', 'last 48 hours', 'last 7 days',
                                       'last 14 days', 'last 30 days', 'All Time'])
        self.assertEqual(short['last 24 hours'], names[5:])
        self.assertEqual(short['last 48 hours'], names[4:])
        self.assertEqual(short['last 7 days'], names[3:])
        self.assertEqual(short['last 14 days'], names[2:])
        self.assertEqual(short['last 30 days'], names[1:])
        self.assertEqual(short['All Time'], names)  # oldest first, fw.log last

    def test_log_time(self):
        self.assertEqual(log_time('/x/2026-09-24_063547.log'), datetime(2026, 9, 24, 6, 35, 47))
        with tempfile.TemporaryDirectory() as d:
            fw = Path(d, 'fw.log')
            fw.write_text('x')
            os.utime(fw, (0, datetime(2026, 9, 1).timestamp()))
            self.assertEqual(log_time(str(fw)), datetime(2026, 9, 1))

    def test_show_unknown_domain(self):
        code, text = self.show_output('Z9', [self.MDS.format('R3', 'fw.log')])
        self.assertEqual(code, 1)
        self.assertIn('Z9: no logs found', text)
        self.assertIn('R3', text)
        self.assertIn('192.168.1.231', text)

    def test_check_fields(self):
        self.assertIsNone(check_fields(['dst', 'user'], 'dst', ['dst'], {}, {}))
        self.assertIn('group_by', check_fields(['dst'], 'user', [], {}, {}))
        self.assertIn('non-empty', check_fields([], 'dst', [], {}, {}))
        self.assertIn('twice', check_fields(['dst', 'dst'], 'dst', [], {}, {}))
        self.assertIn('match', check_fields(['dst'], 'dst', [], ['x'], {}))
        self.assertIsNone(check_fields(['dst'], None, [], {}, {}))
        self.assertIsNone(check_fields(['dst'], None, [], {}, {}, ['logs', 'dst']))
        self.assertIn('sort field', check_fields(['dst'], None, [], {}, {}, ['user']))

    def parsed(self, argv, group_by=None, sort_by=()):
        with tempfile.TemporaryDirectory() as d:
            Path(d, 'a.log').write_text('x')
            with patch.object(sys, 'argv', ['log_filter.py', '-l', d] + argv), \
                    patch('config.group_by', group_by), patch('config.sort_by', list(sort_by)), \
                    patch('args.setup_logger'), patch('builtins.print'):
                lf = LogFilter()
                lf.args()
        return lf

    def parsed_group_by(self, argv, configured=None):
        return self.parsed(argv, group_by=configured).group_by

    def test_sort_by(self):
        self.assertEqual(self.parsed([]).sort_by, [])
        self.assertEqual(self.parsed(['-o', 'service, Count']).sort_by, ['service', 'logs'])
        self.assertEqual(self.parsed([], sort_by=['user', 'logs']).sort_by, ['user', 'logs'])
        # -o wins; config.sort_by names outside the -F fields are dropped
        self.assertEqual(self.parsed(['-o', 'dst'], sort_by=['user']).sort_by, ['dst'])
        self.assertEqual(self.parsed(['-F', 'dst,service'], sort_by=['user', 'logs']).sort_by,
                         ['logs'])
        with self.assertRaises(SystemExit), patch('sys.stderr'):
            self.parsed(['-o', 'src'])

    def test_field_patterns(self):
        self.assertEqual(field_list('user, dst'), ['user', 'dst'])
        self.assertEqual(field_list('None'), [])
        self.assertEqual(field_patterns(['status=Success', 'service=53, 123',
                                         'service=443']),
                         {'status': ['Success'], 'service': ['53', '123', '443']})
        self.assertEqual(field_patterns(['none']), {})
        for bad in ('service', '=53', 'service='):
            with self.assertRaises(ValueError):
                field_patterns([bad])

    def test_filter_flags_replace_config(self):
        with patch('config.require', ['dst']), patch('config.match', {'Action': 'Decrypt'}), \
                patch('config.exclude', {'service': ['53']}):
            lf = self.parsed([])
            self.assertEqual((lf.require, lf.match, lf.exclude),
                             (['dst'], {'Action': 'Decrypt'}, {'service': ['53']}))
            lf = self.parsed(['-F', 'user', '-r', 'user', '-m', 'event_type=Login',
                              '-m', 'status=Success', '-x', 'none'])
            self.assertEqual(lf.require, ['user'])
            self.assertEqual(lf.match, {'event_type': ['Login'],
                                        'status': ['Success']})
            self.assertEqual(lf.exclude, {})
            self.assertEqual(self.parsed(['-r', 'none']).require, [])
            with self.assertRaises(SystemExit), patch('sys.stderr'):
                self.parsed(['-m', 'Action'])
            self.assertEqual(self.parsed([]).origins, [])
            self.assertEqual(self.parsed(['-O', 'cxl1, cxl2,']).origins, ['cxl1', 'cxl2'])
            with self.assertRaises(SystemExit), patch('sys.stderr'):
                self.parsed(['-O', ','])

    def test_window_hours(self):
        self.assertEqual(window_hours('last-30-days'), 720)
        self.assertEqual(window_hours('Last 24 Hours'), 24)
        self.assertEqual(window_hours('last_2_weeks'), 336)
        self.assertEqual(window_hours('last-1-day'), 24)
        self.assertIsNone(window_hours('all-time'))
        self.assertIsNone(window_hours('ALL'))
        self.assertEqual(window_hours('last-6-months'), 180 * 24)
        self.assertEqual(window_hours('last 1 month'), 720)
        for bad in ('30d', 'last-0-days', 'last-2-years', 'yesterday'):
            with self.assertRaises(ValueError):
                window_hours(bad)
        # every label -s prints is a valid -t value
        for label, hours in [('last 30 days', 720), ('All Time', None)]:
            self.assertEqual(window_hours(window_name(label)), hours)

    def logs_by_age(self, domain, days):
        now = datetime.now()
        return [self.MDS.format(domain, (now - timedelta(days=n)).strftime('%Y-%m-%d_%H%M%S.log'))
                for n in days]

    def parsed_time(self, argv, files=None):
        """Parse argv; `files` stands in for the logs on disk that -s finds."""
        found = patch('args.find_logs', return_value=sorted(files or []))
        with patch.object(sys, 'argv', ['log_filter.py'] + argv), found,                 patch('args.mds_domains', return_value=parse_mdsstat(self.MDSSTAT)),                 patch('args.setup_logger'), patch('builtins.print'):
            lf = LogFilter()
            lf.args()
        return lf

    def test_show_with_time_window_picks_the_inputs(self):
        r3 = self.logs_by_age('R3', [40, 20, 10, 2])
        files = r3 + self.logs_by_age('H3', [1])
        lf = self.parsed_time(['-s', 'R3', '-t', 'last-14-days'], files)
        self.assertEqual(lf.inputs, r3[2:])  # oldest first, H3 left out
        self.assertEqual(self.parsed_time(['-s', '192.168.1.231', '-t', 'last-30-days'],
                                          files).inputs, r3[1:])
        self.assertEqual(self.parsed_time(['-s', 'R3', '-t', 'all-time'], files).inputs, r3)
        self.assertEqual(self.parsed_time(['-s', 'all', '-t', 'last-3-days'], files).inputs,
                         [r3[3], files[4]])  # oldest first
        for argv in (['-s', 'R3', '-t', 'next-week'],      # bad window
                     ['-s', 'Z9', '-t', 'last-7-days'],     # unknown domain
                     ['-s', '-t', 'last-7-days'],           # no domain
                     ['-s', 'R3', '-t', 'last-1-hours'],    # nothing that recent
                     ['-s', 'R3', '-t', 'last-7-days', '-l', '/tmp']):
            with self.subTest(argv=argv), self.assertRaises(SystemExit), patch('sys.stderr'):
                self.parsed_time(argv, files)

    def test_time_window_narrows_list(self):
        with tempfile.TemporaryDirectory() as d:
            old, new = Path(d, '2020-01-01_000000.log'), Path(d, 'fw.log')
            old.write_text('x')
            new.write_text('x')  # no date in the name: its mtime (now) counts
            lf = self.parsed_time(['-l', d, '-t', 'last-7-days'])
            self.assertEqual(lf.inputs, [str(new)])

    def test_show_prints_t_hint(self):
        files = self.logs_by_age('R3', [2])
        code, text = self.show_output('R3', files)
        self.assertIn('./log_filter.py -s R3 -t last-7-days', text)
        self.assertIn('./log_filter.py -s R3 -t all-time', text)
        self.assertNotIn('-s R3 -t last-24-hours', text)  # that window is 'none'

    def test_title_is_appended_to_the_default(self):
        with patch('args.pdf_title', 'Connection Report'):
            self.assertEqual(self.parsed([]).title, 'Connection Report')
            self.assertEqual(self.parsed(['-T', 'R1 last 7 days']).title,
                             'Connection Report - R1 last 7 days')
            self.assertEqual(self.parsed(['--title', '  ']).title, 'Connection Report')

    def test_subject_adds_title_and_window(self):
        with patch('args.pdf_title', 'Connection Report'):
            base = 'Check Point | Log Filter'
            self.assertEqual(self.parsed(['-sub', base]).subject, base)
            self.assertEqual(self.parsed(['-sub', base, '-T', 'VPN-EU1']).subject,
                             'Check Point | Log Filter | VPN-EU1')
            self.assertEqual(self.parsed(['-sub', base, '-T', 'VPN-EU1', '-t', 'last-7-days'])
                             .subject, 'Check Point | Log Filter | VPN-EU1 | Last 7 days')
            self.assertEqual(self.parsed(['-sub', base, '-t', 'last_24_hours']).subject,
                             'Check Point | Log Filter | Last 24 hours')
            self.assertEqual(self.parsed(['-sub', base, '-t', 'all-time']).subject,
                             'Check Point | Log Filter | All time')

    def test_group_by_is_optional(self):
        self.assertIsNone(self.parsed_group_by([]))
        self.assertEqual(self.parsed_group_by(['-g', 'service']), 'service')
        self.assertEqual(self.parsed_group_by([], configured='dst'), 'dst')
        self.assertIsNone(self.parsed_group_by(['-g', 'none'], configured='dst'))
        # config.group_by that is not one of the -F fields means no grouping
        self.assertIsNone(self.parsed_group_by(['-F', 'src,service'], configured='dst'))
        with self.assertRaises(SystemExit), patch('sys.stderr'):
            self.parsed_group_by(['-g', 'src'])


def harness(tmp, rows, fields=('dst', 'service', 'user'), grouped=True, sort_by=()):
    lf = LogFilter()
    lf.inputs = ['/var/log/a.log']
    lf.fields = list(fields)
    lf.group_by = fields[0] if grouped else None
    lf.sort_by = list(sort_by)
    lf.title = 'Test report'
    lf.rows = Counter(rows)
    lf.stats = {'/var/log/a.log': Counter(read=10, matched=sum(rows.values()))}
    return lf


class ReportTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.patches = [patch.object(report_module, 'fout', self.tmp.name),
                        patch.object(mail_module, 'fout', self.tmp.name),
                        patch.object(report_module, 'reverse_dns', False)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    ROWS = {('10.0.0.10', '443', 'jsmith'): 5, ('10.0.0.10', '80', ''): 2,
            ('10.0.0.9', '53', ''): 1, ('8.8.8.8', '53', 'bob'): 3,
            ('224.0.0.251', '5353', ''): 1}

    def test_writefiles(self):
        lf = harness(self.tmp, self.ROWS)
        lf.writefiles()
        out = Path(self.tmp.name)

        with open(out / 'records.csv', encoding='utf-8') as f:
            records = list(csv.reader(f))
        self.assertEqual(records[0], ['dst', 'service', 'user', 'count'])
        self.assertEqual(records[1], ['10.0.0.10', '443', 'jsmith', '5'])

        with open(out / 'groups.csv', encoding='utf-8') as f:
            groups = list(csv.reader(f))
        self.assertEqual(groups[0], ['dst', 'hostname', 'logs', 'service', 'user'])
        # IPs in address order, ports numerically
        self.assertEqual([g[0] for g in groups[1:]],
                         ['8.8.8.8', '10.0.0.9', '10.0.0.10', '224.0.0.251'])
        self.assertEqual(groups[3], ['10.0.0.10', '', '7', '80, 443', 'jsmith'])

        report = json.loads((out / 'report.json').read_text(encoding='utf-8'))
        self.assertEqual(report['totals']['Logs matched'], 12)
        pdf = (out / 'log_filter.pdf').read_bytes()
        self.assertTrue(pdf.startswith(b'%PDF-1.4'))
        self.assertTrue(pdf.rstrip().endswith(b'%%EOF'))
        self.assertIsNotNone(lf.pdf)

    def test_writefiles_ungrouped(self):
        lf = harness(self.tmp, self.ROWS, grouped=False)
        lf.writefiles()
        out = Path(self.tmp.name)
        self.assertFalse((out / 'groups.csv').exists())
        self.assertEqual(lf.groups, {})
        with open(out / 'records.csv', encoding='utf-8') as f:
            self.assertEqual(len(list(csv.reader(f))), 1 + len(self.ROWS))

        report = json.loads((out / 'report.json').read_text(encoding='utf-8'))
        self.assertIsNone(report['group_by'])
        self.assertEqual(report['records'][0], ['10.0.0.10', '443', 'jsmith', 5])
        self.assertEqual(len(report['records']), len(self.ROWS))
        self.assertNotIn('Distinct None', report['totals'])
        self.assertTrue((out / 'log_filter.pdf').read_bytes().startswith(b'%PDF-1.4'))
        self.assertNotIn('pdf', lf.failures)

    def csv_rows(self, name):
        with open(Path(self.tmp.name) / name, encoding='utf-8') as f:
            return list(csv.reader(f))[1:]

    def test_sort_records_by_field(self):
        lf = harness(self.tmp, self.ROWS, grouped=False, sort_by=['service'])
        lf.writefiles()
        # ports numerically; the two port 53 rows most logs first
        self.assertEqual([(r[1], r[0]) for r in self.csv_rows('records.csv')],
                         [('53', '8.8.8.8'), ('53', '10.0.0.9'), ('80', '10.0.0.10'),
                          ('443', '10.0.0.10'), ('5353', '224.0.0.251')])
        report = json.loads((Path(self.tmp.name) / 'report.json').read_text(encoding='utf-8'))
        self.assertEqual(report['sort_by'], ['service'])
        self.assertEqual([r[1] for r in report['records']], ['53', '53', '80', '443', '5353'])

    def test_sort_records_blank_last(self):
        lf = harness(self.tmp, self.ROWS, grouped=False, sort_by=['user', 'logs'])
        lf.writefiles()
        self.assertEqual([r[2] for r in self.csv_rows('records.csv')],
                         ['bob', 'jsmith', '', '', ''])

    def test_sort_groups(self):
        lf = harness(self.tmp, self.ROWS, sort_by=['logs'])
        lf.writefiles()
        self.assertEqual([r[0] for r in self.csv_rows('groups.csv')],
                         ['10.0.0.10', '8.8.8.8', '10.0.0.9', '224.0.0.251'])
        # by another field: each group's lowest value, groups without one last
        lf = harness(self.tmp, self.ROWS, sort_by=['user'])
        lf.writefiles()
        self.assertEqual([r[0] for r in self.csv_rows('groups.csv')],
                         ['8.8.8.8', '10.0.0.10', '10.0.0.9', '224.0.0.251'])

    def test_email_ungrouped(self):
        lf = harness(self.tmp, self.ROWS, grouped=False)
        lf.email = True
        lf.subject = 'subj'
        with patch.object(mail_module, 'mail_to', ['a@lab']), \
                patch.object(mail_module, 'mail_server', 'smtp.lab'), \
                patch('mail.smtplib.SMTP') as smtp:
            lf.writefiles()
        msg = smtp.return_value.__enter__.return_value.send_message.call_args[0][0]
        text = msg.get_body(('plain',)).get_content()
        self.assertIn('not grouped', text)
        self.assertIn('Top records by logs', text)
        archive = next(Path(self.tmp.name).glob('*.zip'))
        with zipfile.ZipFile(archive) as z:
            self.assertEqual(sorted(z.namelist()), ['records.csv', 'report.json'])

    def test_pdf_failure_keeps_csvs(self):
        lf = harness(self.tmp, self.ROWS)
        with patch.object(report_module, 'write_pdf', side_effect=ValueError('boom')):
            lf.writefiles()
        self.assertIn('pdf', lf.failures)
        self.assertTrue((Path(self.tmp.name) / 'groups.csv').is_file())

    def test_email(self):
        lf = harness(self.tmp, self.ROWS)
        lf.email = True
        lf.subject = 'subj'
        with patch.object(mail_module, 'mail_to', ['a@lab']), \
                patch.object(mail_module, 'mail_server', 'smtp.lab'), \
                patch('mail.smtplib.SMTP') as smtp:
            lf.writefiles()
        msg = smtp.return_value.__enter__.return_value.send_message.call_args[0][0]
        names = [p.get_filename() for p in msg.iter_attachments()]
        self.assertIn('log_filter.pdf', names)
        self.assertTrue(any(n.endswith('.zip') for n in names))
        self.assertFalse(any(n.endswith('.tgz') for n in names))
        html = msg.get_body(('html',)).get_content()
        self.assertIn('Top dst by logs', html)
        archive = next(Path(self.tmp.name).glob('*.zip'))
        with zipfile.ZipFile(archive) as z:
            self.assertEqual(sorted(z.namelist()), ['groups.csv', 'records.csv', 'report.json'])
            self.assertEqual(z.getinfo('records.csv').compress_type, zipfile.ZIP_DEFLATED)

    def test_email_skips_oversized_archive(self):
        lf = harness(self.tmp, self.ROWS)
        lf.email = True
        lf.subject = 'subj'
        with patch.object(mail_module, 'mail_to', ['a@lab']), \
                patch.object(mail_module, 'mail_server', 'smtp.lab'), \
                patch.object(mail_module, 'mail_max_mb', 0), \
                patch('mail.smtplib.SMTP') as smtp:
            lf.writefiles()
        msg = smtp.return_value.__enter__.return_value.send_message.call_args[0][0]
        self.assertEqual([p.get_filename() for p in msg.iter_attachments()], ['log_filter.pdf'])
        self.assertIn('was not attached', msg.get_body(('plain',)).get_content())


class PdfTests(unittest.TestCase):

    def report(self, groups, fields=('dst', 'service', 'user')):
        return {'title': 'T', 'generated': 'now', 'group_by': fields[0],
                'fields': list(fields), 'totals': {'Logs matched': 1}, 'groups': groups}

    def test_huge_cell_splits_across_pages(self):
        users = [f'user{n:05d}' for n in range(3000)]
        groups = {'10.0.0.1': {'hostname': 'h', 'logs': 1,
                               'values': {'service': ['443'], 'user': users}}}
        doc = pdf_module.build(self.report(groups), max_values=0)
        self.assertGreater(len(doc.pages), 3)
        data = pdf_module.render(doc.pages, 'footer', 'T')
        self.assertTrue(data.startswith(b'%PDF'))

    def test_non_ip_group_and_unicode(self):
        groups = {'José 中': {'hostname': '', 'logs': 2,
                                       'values': {'dst': ['10.0.0.1'], 'service': ['(x)\\']}}}
        doc = pdf_module.build(self.report(groups, ('user', 'dst', 'service')))
        pdf_module.render(doc.pages, 'f', 'T')

    def test_ungrouped_records_are_capped(self):
        records = [[f'10.0.{n // 256}.{n % 256}', '443', ''] + [1] for n in range(300)]
        report = {'title': 'T', 'generated': 'now', 'group_by': None,
                  'fields': ['dst', 'service', 'user'], 'totals': {}, 'groups': {},
                  'records': records}
        capped = pdf_module.build(report, max_records=10)
        full = pdf_module.build(report, max_records=0)
        self.assertLess(len(capped.pages), len(full.pages))
        self.assertIn(b'10 of 300', b''.join(op for page in capped.pages for op in page))
        pdf_module.render(full.pages, 'f', 'T')

    def test_grouped_rows_follow_report_order(self):
        groups = {k: {'hostname': '', 'logs': n, 'values': {'service': ['443'], 'user': []}}
                  for k, n in (('10.0.0.9', 9), ('2001:db8::1', 5), ('10.0.0.1', 1))}
        report = self.report(groups)
        report['sort_by'] = ['logs']
        ops = b''.join(op for page in pdf_module.build(report).pages for op in page)
        self.assertLess(ops.index(b'(10.0.0.9)'), ops.index(b'(10.0.0.1)'))
        self.assertIn(b'sorted by most logs', ops)

    def grouped_report(self, records, fields=('dst', 'service', 'user')):
        groups = {}
        for r in records:
            g = groups.setdefault(r[0], {'hostname': '', 'logs': 0,
                                         'values': {f: [] for f in fields[1:]}})
            g['logs'] += r[-1]
        report = self.report(groups, fields)
        report['records'] = records
        return report

    def test_detail_field_and_rows(self):
        self.assertEqual(pdf_module.detail_field(['service', 'user']), 'user')
        self.assertEqual(pdf_module.detail_field(['Time', 'service', 'src']), 'src')
        self.assertEqual(pdf_module.detail_field(['service', 's_port']), 'service')
        report = self.grouped_report([['10.0.0.10', '443', 'jsmith', 5],
                                      ['10.0.0.10', '8443', 'jsmith', 1],
                                      ['10.0.0.10', '80', '', 2]])
        self.assertEqual(pdf_module.detail_rows(report, 'user'),
                         {'10.0.0.10': {'jsmith': {'service': {'443', '8443'}},
                                        '': {'service': {'80'}}}})

    def test_grouped_rows_per_user_without_counts(self):
        report = self.grouped_report([['10.0.0.10', '443', 'jsmith', 5],
                                      ['10.0.0.10', '22', 'jsmith', 1],
                                      ['10.0.0.10', '80', '', 2],
                                      ['10.0.0.10', '443', 'amy', 7],
                                      ['8.8.8.8', '53', 'bob', 3]])
        ops = b''.join(op for page in pdf_module.build(report).pages for op in page)
        detail = ops[ops.index(b'Private dst: user with their service'):]
        # dst once, then a row per user (blank user last), ports per user
        self.assertEqual(detail.count(b'(10.0.0.10)'), 1)
        self.assertLess(detail.index(b'(amy)'), detail.index(b'(jsmith)'))
        self.assertLess(detail.index(b'(jsmith)'), detail.index(rb'(22 \(ssh\), 443 \(https\))'))
        self.assertLess(detail.index(b'(jsmith)'), detail.index(b'(-)'))
        self.assertIn(rb'(80 \(http\))', detail)
        self.assertNotIn(b'(Logs)', detail)
        self.assertNotIn(b'(7)', detail)  # no log counts in the per-group rows
        self.assertIn(b'(bob)', ops[ops.index(b'Public dst'):])

    def test_grouped_detail_repeats_group_on_new_page(self):
        records = [['10.0.0.10', '443', f'user{n:04d}', 1] for n in range(400)]
        doc = pdf_module.build(self.grouped_report(records))
        ops = b''.join(op for page in doc.pages for op in page)
        self.assertIn(rb'(\(cont.\))', ops)
        pdf_module.render(doc.pages, 'f', 'T')

    def test_clipped_and_label(self):
        self.assertEqual(pdf_module.clipped(['a', 'b', 'c'], 2), 'a, b ... (+1 more)')
        self.assertEqual(pdf_module.clipped(['a', 'b'], 0), 'a, b')
        self.assertEqual(pdf_module.label('service', '443'), '443 (https)')
        self.assertEqual(pdf_module.label('user', '443'), '443')


class MainTests(unittest.TestCase):

    def run_main(self, d, extra=()):
        log = Path(d, 'in', 'a.log.CPLogFilePrint')
        log.parent.mkdir(exist_ok=True)
        log.write_text(sample(), encoding='utf-8')
        out = Path(d, 'out')
        argv = ['log_filter.py', '-l', f'{log.parent}{os.sep}', '-T', 'E2E', *extra]
        with patch.object(sys, 'argv', argv), \
                patch.object(main_module, 'workers', 1), \
                patch('config.group_by', None), \
                patch('funcs.fout', str(out)), \
                patch.object(report_module, 'fout', str(out)), \
                patch.object(report_module, 'reverse_dns', False), \
                patch('builtins.print'):
            lf = LogFilter()
            lf.run()
        return lf, out

    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            lf, out = self.run_main(d)
            self.assertEqual(sum(s['read'] for s in lf.stats.values()), 4)
            self.assertEqual(lf.rows, Counter({('192.168.1.230', '53', ''): 1,
                                               ('192.168.1.230', '443', 'jsmith'): 1,
                                               ('8.8.8.8', '53', 'jsmith'): 1}))
            self.assertIsNone(lf.group_by)
            self.assertTrue((out / 'log_filter.pdf').is_file())
            self.assertFalse((out / 'groups.csv').exists())

    def test_end_to_end_grouped(self):
        with tempfile.TemporaryDirectory() as d:
            lf, out = self.run_main(d, ['-g', 'dst'])
            self.assertEqual(list(lf.groups), ['8.8.8.8', '192.168.1.230'])
            self.assertTrue((out / 'groups.csv').is_file())
            self.assertTrue((out / 'log_filter.pdf').is_file())

    def test_end_to_end_unique_users(self):
        # the config filters are for connections; the flags replace them
        logins = (PREAMBLE + record(REC_USER, 0) + login(1, 'Jo Smith (jo@lab)')
                  + login(2, 'Jo Smith (jo@lab)') + login(3, 'Al Roe (al@lab)')
                  + login(4, 'Bad Pw (bad@lab)', status='Failure')
                  + login(5, 'Kiosk (k@lab)', event='Logout'))
        flags = ['-F', 'user', '-r', 'user', '-m', 'event_type=Login',
                 '-m', 'status=Success']
        with tempfile.TemporaryDirectory() as d, patch(f'{__name__}.sample', lambda: logins), \
                patch('config.require', ['user', 'dst', 'service']), \
                patch('config.match', {'Action': 'Decrypt'}), \
                patch('config.exclude', {'service': ['53']}):
            lf, out = self.run_main(d, flags)
            self.assertEqual(lf.rows, Counter({('Jo Smith (jo@lab)',): 2, ('Al Roe (al@lab)',): 1}))
            report = json.loads((out / 'report.json').read_text(encoding='utf-8'))
            self.assertEqual(report['totals']['Distinct user'], 2)
            self.assertEqual(report['filters']['require'], ['user'])
            self.assertEqual((out / 'records.csv').read_text(encoding='utf-8').splitlines(),
                             ['user,count', 'Jo Smith (jo@lab),2', 'Al Roe (al@lab),1'])
            self.assertTrue((out / 'log_filter.pdf').is_file())



class FakeDav:
    """A tiny nginx WebDAV stand-in: PUT / DELETE (folders recursively) / GET folder as
    nginx autoindex JSON, bearer token checked. files: {path: (bytes, mtime)}."""

    def __init__(self, token='tok', prefix='/log_filter-upload/'):
        self.files, self.token, self.log = {}, token, []
        dav = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _auth(self):
                dav.log.append((self.command, self.path))
                if self.headers.get('Authorization') != f'Bearer {dav.token}':
                    self.send_response(401)
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return False
                return True

            def _empty(self, status):
                self.send_response(status)
                self.send_header('Content-Length', '0')
                self.end_headers()

            def do_PUT(self):
                n = int(self.headers['Content-Length'])
                data = self.rfile.read(n)
                if not self._auth():
                    return
                dav.files[self.path] = (data, time.time())
                self._empty(201)

            def do_DELETE(self):
                if not self._auth():
                    return
                gone = [p for p in dav.files if p == self.path or
                        (self.path.endswith('/') and p.startswith(self.path))]
                for p in gone:
                    del dav.files[p]
                self._empty(204 if gone else 404)

            def do_GET(self):
                if not self._auth():
                    return
                items = {}
                for p, (data, mtime) in dav.files.items():
                    if p.startswith(self.path):
                        name, sep, _ = p[len(self.path):].partition('/')
                        old = items.get(name, {}).get('t', 0)
                        items[name] = {'name': name, 'type': 'directory' if sep else 'file',
                                       't': max(old, mtime), 'size': len(data)}
                if not items:
                    self._empty(404)
                    return
                body = json.dumps([{'name': i['name'], 'type': i['type'],
                                    'mtime': formatdate(i['t'], usegmt=True), 'size': i['size']}
                                   for i in items.values()]).encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.url = f'http://127.0.0.1:{self.server.server_port}{prefix}'
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class UploadTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dav = FakeDav()
        self.pdf = Path(self.tmp.name, 'log_filter.pdf')
        self.pdf.write_bytes(b'%PDF-1.4 test')
        self.patches = [patch('config.upload_url', self.dav.url, create=True),
                        patch('config.upload_token', 'tok', create=True),
                        patch('config.upload_mirrors', [], create=True),
                        patch('config.upload_retries', 0, create=True),
                        patch('config.upload_keep_days', 7, create=True),
                        patch('upload.socket.gethostname', return_value='MDM1.lab')]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.dav.close()
        self.tmp.cleanup()

    def lf(self, tag=''):
        lf = LogFilter()
        lf.pdf, lf.tag, lf.upload_on = str(self.pdf), tag, True
        return lf

    def test_remote_name(self):
        when = datetime(2026, 11, 16, 9, 5, 7)
        self.assertEqual(upload_module.remote_name('', when), 'log_filter_20261116-090507.pdf')
        self.assertEqual(upload_module.remote_name('RAS unique / users!', when),
                         'log_filter_20261116-090507_RAS-unique-users.pdf')

    def test_uploads_only_the_pdf(self):
        Path(self.tmp.name, 'records.csv').write_text('x')
        lf = self.lf('R3 week')
        msg = lf.upload_results()
        self.assertTrue(lf.uploaded, msg)
        names = list(self.dav.files)
        self.assertEqual(len(names), 1)
        self.assertRegex(names[0], r'^/log_filter-upload/MDM1/log_filter_\d{8}-\d{6}_R3-week\.pdf$')
        self.assertEqual(self.dav.files[names[0]][0], b'%PDF-1.4 test')

    def test_d_run_uploads_every_file_in_one_folder(self):
        for name in ('records.csv', 'RAS_R3.pdf', 'commands.sh'):
            Path(self.tmp.name, name).write_text('x')
        old = time.time() - 9 * 86400
        self.dav.files['/log_filter-upload/MDM1/log_filter_old/x.pdf'] = (b'a', old)
        lf = self.lf('Q3')
        lf.upload_all = True
        with patch.object(upload_module, 'fout', self.tmp.name):
            msg = lf.upload_results()
        self.assertTrue(lf.uploaded, msg)
        names = sorted(self.dav.files)
        self.assertEqual(len(names), 4)
        folder = names[0].rsplit('/', 1)[0]
        self.assertRegex(folder, r'^/log_filter-upload/MDM1/log_filter_\d{8}-\d{6}_Q3$')
        self.assertEqual(sorted(n.rsplit('/', 1)[1] for n in names),
                         ['RAS_R3.pdf', 'commands.sh', 'log_filter.pdf', 'records.csv'])
        self.assertIn(('DELETE', '/log_filter-upload/MDM1/log_filter_old/'), self.dav.log)

    def test_deletes_files_older_than_keep_days(self):
        old, new = time.time() - 8 * 86400, time.time() - 6 * 86400
        self.dav.files['/log_filter-upload/MDM1/log_filter_old.pdf'] = (b'a', old)
        self.dav.files['/log_filter-upload/MDM1/log_filter_recent.pdf'] = (b'b', new)
        # a server that stopped uploading: its old files go, then its empty folder
        self.dav.files['/log_filter-upload/GONE/log_filter_old.pdf'] = (b'c', old)
        # another server's recent file stays
        self.dav.files['/log_filter-upload/OTHER/log_filter_old.pdf'] = (b'c', old)
        self.dav.files['/log_filter-upload/OTHER/log_filter_new.pdf'] = (b'd', new)
        lf = self.lf()
        msg = lf.upload_results()
        self.assertTrue(lf.uploaded)
        self.assertIn('deleted 4 older than 7 day(s): GONE/log_filter_old.pdf GONE/ '
                      'log_filter_old.pdf OTHER/log_filter_old.pdf', msg)
        self.assertNotIn('/log_filter-upload/MDM1/log_filter_old.pdf', self.dav.files)
        self.assertIn('/log_filter-upload/MDM1/log_filter_recent.pdf', self.dav.files)
        self.assertIn(('DELETE', '/log_filter-upload/GONE/'), self.dav.log)
        self.assertFalse(any(p.startswith('/log_filter-upload/GONE/') for p in self.dav.files))
        self.assertNotIn('/log_filter-upload/OTHER/log_filter_old.pdf', self.dav.files)
        self.assertIn('/log_filter-upload/OTHER/log_filter_new.pdf', self.dav.files)
        self.assertNotIn(('DELETE', '/log_filter-upload/OTHER/'), self.dav.log)

    def test_keep_days_zero_keeps_everything(self):
        self.dav.files['/log_filter-upload/MDM1/log_filter_old.pdf'] = (b'a', time.time() - 99 * 86400)
        with patch('config.upload_keep_days', 0, create=True):
            self.lf().upload_results()
        self.assertIn('/log_filter-upload/MDM1/log_filter_old.pdf', self.dav.files)

    def test_bad_token_fails_and_mirror_still_tried(self):
        mirror = FakeDav()
        try:
            with patch('config.upload_token', 'wrong', create=True), \
                    patch('config.upload_mirrors', [(mirror.url, 'tok')], create=True):
                lf = self.lf()
                self.assertEqual(lf.upload_results(), 'NOT done')
            self.assertFalse(lf.uploaded)
            self.assertEqual(len(mirror.files), 1)
            self.assertEqual(self.dav.files, {})
        finally:
            mirror.close()

    def test_no_pdf_is_a_failed_upload(self):
        lf = self.lf()
        lf.pdf = None
        self.assertEqual(lf.upload_results(), 'NOT done')
        self.assertFalse(lf.uploaded)

    def test_off_without_upload_on(self):
        lf = self.lf()
        lf.upload_on, lf.no_upload = False, True
        self.assertEqual(lf.upload_results(), 'off (-nu)')
        self.assertEqual(self.dav.log, [])

    def test_writefiles_mail_failure_still_uploads(self):
        lf = harness(self.tmp, ReportTests.ROWS)
        lf.upload_on, lf.email, lf.subject = True, True, 'subj'
        with patch.object(report_module, 'fout', self.tmp.name), \
                patch.object(mail_module, 'fout', self.tmp.name), \
                patch.object(report_module, 'reverse_dns', False), \
                patch.object(mail_module, 'mail_to', ['a@lab']), \
                patch.object(mail_module, 'mail_server', 'smtp.lab'), \
                patch('mail.smtplib.SMTP', side_effect=OSError('no route')):
            lf.writefiles()
        self.assertIn('mail', lf.failures)
        self.assertNotIn('upload', lf.failures)
        self.assertTrue(lf.uploaded)
        self.assertEqual(len(self.dav.files), 1)

    def test_upload_failure_is_a_failure(self):
        lf = harness(self.tmp, ReportTests.ROWS)
        lf.upload_on = True
        with patch.object(report_module, 'fout', self.tmp.name), \
                patch.object(report_module, 'reverse_dns', False), \
                patch('config.upload_token', 'wrong', create=True):
            lf.writefiles()
        self.assertIn('upload', lf.failures)


class UploadArgumentTests(unittest.TestCase):

    def parse(self, extra, url='https://dash/log_filter-upload/', token='t'):
        with tempfile.TemporaryDirectory() as d:
            log = Path(d, 'a.log.CPLogFilePrint')
            log.write_text('x')
            with patch.object(sys, 'argv', ['log_filter.py', '-l', str(log), *extra]), \
                    patch('config.upload_url', url, create=True), \
                    patch('config.upload_token', token, create=True), \
                    patch('builtins.print'):
                lf = LogFilter()
                lf.args()
        return lf

    def test_upload_on_by_default(self):
        lf = self.parse(['-T', 'R3 week'])
        self.assertTrue(lf.upload_on)
        self.assertEqual(lf.tag, 'R3 week')

    def test_sub_names_the_upload_and_keeps_the_mail_subject(self):
        lf = self.parse(['-sub', 'Weekly RAS', '-T', 'R3'])
        self.assertEqual(lf.tag, 'Weekly RAS R3')
        self.assertEqual(lf.subject, 'Weekly RAS | R3')
        self.assertTrue(upload_module.remote_name(lf.tag).endswith('_Weekly-RAS-R3.pdf'))
        # without -sub: the mail keeps mail_subject, the upload name only -T
        lf = self.parse(['-T', 'R3'])
        self.assertEqual(lf.tag, 'R3')
        self.assertTrue(lf.subject.endswith('| R3'))

    def test_no_upload_flag(self):
        lf = self.parse(['-nu'])
        self.assertFalse(lf.upload_on)
        self.assertTrue(lf.no_upload)

    def test_off_without_url(self):
        self.assertFalse(self.parse([], url='').upload_on)

    def test_url_needs_token(self):
        with self.assertRaises(SystemExit), patch('sys.stderr'):
            self.parse([], token='')


MDSS = {'objects': [
    {'name': 'MDM1', 'ipv4-address': '192.168.1.231', 'server-type': 'multi-domain server'},
    {'name': 'MDM2', 'ipv4-address': '192.168.1.232', 'server-type': 'multi-domain server'},
    {'name': 'MLM1', 'ipv4-address': '192.168.1.233', 'server-type': 'multi-domain log server'},
    {'name': 'MLM2', 'ipv4-address': '192.168.1.234', 'server-type': 'multi-domain log server'}]}


class FakeCprid:
    """Stands in for the MDS shell: MDSIp, show mdss, and cprid_util putfile /
    rexec against an in-memory server that unpacks what it is sent."""

    def __init__(self, mdss=MDSS, api=True, null=(), import_fails=(), corrupt=()):
        self.mdss, self.api = mdss, api
        self.null, self.import_fails, self.corrupt = null, import_fails, corrupt
        self.sent = {}       # ip -> bytes of the .tgz put there
        self.calls = []

    def __call__(self, cmd, timeout):
        self.calls.append(cmd)
        if cmd.startswith('$MDSVERUTIL MDSIp'):
            return '192.168.1.231\n'
        if cmd.startswith('mgmt_cli'):
            if not self.api:
                raise CommandError(cmd, 1, 'Failed to login')
            return json.dumps(self.mdss)
        if cmd.startswith('mdsquerydb MDSs'):
            return ''.join(f"{o['name']}\t{o['ipv4-address']}\t\n" for o in self.mdss['objects'])
        ip = cmd.split()[2]
        if ip in self.null:
            return '(NULL BUF)\n'
        if ' putfile ' in cmd:
            words = shlex.split(cmd, posix=True)
            self.sent[ip] = Path(words[words.index('-local_file') + 1]).read_bytes()
            return ''
        assert ' rexec ' in cmd, cmd
        out = ['INSTALL_EXTRACTED']
        if ip not in self.import_fails:
            out.append('INSTALL_IMPORTED')
        else:
            out.append('ModuleNotFoundError: No module named records')
        with tarfile.open(fileobj=io.BytesIO(self.sent[ip])) as tar:
            for m in tar.getmembers():
                data = tar.extractfile(m).read()
                if ip in self.corrupt and m.name == 'funcs.py':
                    data += b'#'
                out.append(f'{hashlib.md5(data).hexdigest()}  {m.name}')
        return '\n'.join(out) + '\n'


class InstallTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.src = Path(self.tmp.name)
        for name in ('log_filter.py', 'funcs.py', 'config.py'):
            Path(self.src, name).write_bytes(b'x = 1\r\ny = 2\r\n')  # CRLF on purpose
        Path(self.src, 'test_log_filter.py').write_text('no')
        Path(self.src, 'notes.txt').write_text('no')

    def tearDown(self):
        self.tmp.cleanup()

    def run_install(self, target='all', **fake):
        runner = FakeCprid(**fake)
        with patch('config.install_dir', '/home/admin/projects/log_filter', create=True), \
                patch.object(install_module, 'logger'):
            code = install_module.install(target, runner=runner, src=str(self.src))
        return code, runner

    def test_package_files_leave_out_tests(self):
        self.assertEqual(install_module.package_files(self.src),
                         ['config.py', 'funcs.py', 'log_filter.py'])

    def test_package_is_lf_and_filter_executable(self):
        tgz = Path(self.src, 'p.tgz')
        sums = install_module.package(self.src, ['log_filter.py', 'funcs.py'], tgz)
        with tarfile.open(tgz) as tar:
            members = {m.name: m for m in tar.getmembers()}
            self.assertEqual(tar.extractfile('funcs.py').read(), b'x = 1\ny = 2\n')
        self.assertEqual(members['log_filter.py'].mode, 0o755)
        self.assertEqual(members['funcs.py'].mode, 0o644)
        self.assertEqual(set(sums), {'log_filter.py', 'funcs.py'})

    def test_pick(self):
        servers = install_module.parse_mdss(MDSS)
        pick = install_module.pick
        self.assertEqual(pick(servers, 'all', '192.168.1.231'),
                         ([('MLM1', '192.168.1.233'), ('MLM2', '192.168.1.234')], []))
        self.assertEqual(pick(servers, 'mlm2,192.168.1.232', '192.168.1.231'),
                         ([('MLM2', '192.168.1.234'), ('MDM2', '192.168.1.232')], []))
        self.assertEqual(pick(servers, 'MDM1', '192.168.1.231')[1], ['MDM1: is this server'])
        self.assertIn('MLM9: not a Multi-Domain', pick(servers, 'MLM9', '192.168.1.231')[1][0])
        # without types (mdsquerydb) only named servers can be picked
        untyped = install_module.parse_mdsquerydb('MLM1\t192.168.1.233\t\n')
        self.assertIn('server types unknown', pick(untyped, 'all', '1.1.1.1')[1][0])
        self.assertEqual(pick(untyped, 'MLM1', '1.1.1.1'), ([('MLM1', '192.168.1.233')], []))

    def test_remote_command_has_no_dollar_or_double_quote(self):
        cmd = install_module.remote_command('/var/tmp/x.tgz', '/home/admin/projects/log_filter',
                                            ['log_filter.py', 'config.py'])
        self.assertNotIn('$', cmd)
        self.assertNotIn('"', cmd)
        self.assertIn('tar -xzf /var/tmp/x.tgz', cmd)
        self.assertIn('md5sum log_filter.py config.py', cmd)

    def test_installs_every_log_server(self):
        code, runner = self.run_install()
        self.assertEqual(code, 0)
        self.assertEqual(set(runner.sent), {'192.168.1.233', '192.168.1.234'})
        rexec = [c for c in runner.calls if ' rexec ' in c]
        self.assertEqual(len(rexec), 2)
        self.assertIn('/home/admin/projects/log_filter', rexec[0])

    def test_named_server_with_api_down(self):
        code, runner = self.run_install('MLM1', api=False)
        self.assertEqual(code, 0)
        self.assertEqual(set(runner.sent), {'192.168.1.233'})
        self.assertEqual(self.run_install('all', api=False)[0], 1)

    def test_failures_are_reported_per_server(self):
        for fake in ({'null': ('192.168.1.233',)}, {'import_fails': ('192.168.1.233',)},
                     {'corrupt': ('192.168.1.233',)}):
            with self.subTest(fake=fake):
                code, runner = self.run_install(**fake)
                self.assertEqual(code, 1)
                # the other server is still installed
                self.assertIn('192.168.1.234', runner.sent)

    def test_check(self):
        sums = {'log_filter.py': 'a' * 32}
        ok = f'INSTALL_EXTRACTED\nINSTALL_IMPORTED\n{"a" * 32}  log_filter.py\n'
        self.assertIsNone(install_module.check(ok, sums))
        self.assertIn('NULL BUF', install_module.check('(NULL BUF)', sums))
        self.assertIn('unpacking', install_module.check('tar: error', sums))
        self.assertIn('md5 differs: log_filter.py',
                      install_module.check(ok.replace('a' * 32, 'b' * 32), sums))

    def test_install_flag_dispatches_and_exits(self):
        with patch.object(sys, 'argv', ['log_filter.py', '--install', 'MLM1']), \
                patch('args.install', return_value=0) as inst, patch('args.setup_logger'), \
                patch('builtins.print'), self.assertRaises(SystemExit) as done:
            LogFilter().args()
        inst.assert_called_once_with('MLM1')
        self.assertEqual(done.exception.code, 0)
        with patch.object(sys, 'argv', ['log_filter.py', '-i']), \
                patch('args.install', return_value=1) as inst, patch('args.setup_logger'), \
                patch('builtins.print'), self.assertRaises(SystemExit) as done:
            LogFilter().args()
        inst.assert_called_once_with('all')
        self.assertEqual(done.exception.code, 1)
        with patch.object(sys, 'argv', ['log_filter.py', '--install', '-l', '/tmp']), \
                patch('sys.stderr'), self.assertRaises(SystemExit) as done:
            LogFilter().args()
        self.assertEqual(done.exception.code, 2)


# show domains (System Data), as on a small Multi-Domain lab: HOME logs to H1 (a domain management
# server on MDM1 itself), RAS to R3 (MLM1) and R4 (MLM2)
DOMAINS = {'objects': [
    {'name': 'HOME', 'servers': [
        {'name': 'H1', 'type': 'management server', 'multi-domain-server': 'MDM1'},
        {'name': 'H2', 'type': 'management server', 'multi-domain-server': 'MDM2'},
        {'name': 'H3', 'type': 'log server', 'multi-domain-server': 'MLM1'},
        {'name': 'H4', 'type': 'log server', 'multi-domain-server': 'MLM2'}]},
    {'name': 'RAS', 'servers': [
        {'name': 'R1', 'type': 'management server', 'multi-domain-server': 'MDM1'},
        {'name': 'R3', 'type': 'log server', 'multi-domain-server': 'MLM1'},
        {'name': 'R4', 'type': 'log server', 'multi-domain-server': 'MLM2'}]}]}
GATEWAYS = {
    'HOME': ([{'name': 'gw3200', 'externally-managed': False, 'send-logs-to-server': ['H1']}], []),
    'RAS': ([{'name': 'gw1', 'externally-managed': False, 'send-logs-to-server': ['R4', 'R3']},
             {'name': 'ext', 'externally-managed': True, 'send-logs-to-server': ['R4']}],
            [{'name': 'cxl', 'send-logs-to-server': ['R3', 'R4']}]),
}


class FakeMds:
    """The MDS shell for a -d run: MDSIp, mgmt_cli, and the jobs. Remote servers
    (cprid_util) keep their files in self.remote; jobs on this MDS use real files.
    A job 'runs' when it is started: its .tgz and .rc appear at once."""

    def __init__(self, rows=None, rc=None, no_report=()):
        self.rows = rows or {'R3': [['10.0.0.1', '443', 'ann', 5]],
                             'R4': [['10.0.0.1', '443', 'ann', 5]],
                             'H1': [['10.0.0.1', '443', 'ann', 2], ['10.0.0.2', '22', '', 1]]}
        self.rc = rc or {}
        self.no_report = no_report
        self.remote = {}      # (ip, path) -> bytes
        self.scripts = {}     # job base -> script text
        self.started = []     # (where, -s server) in start order

    def result(self, server):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w:gz') as tar:
            def add(name, data):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            if server not in self.no_report:
                rows = self.rows.get(server, [])
                report = {'fields': ['dst', 'service', 'user'], 'records': rows,
                          'files': {f'/var/log/opt/customers/{server}/fw.log':
                                    {'read': 10, 'matched': sum(r[-1] for r in rows)}},
                          'failures': {}, 'totals': {'Logs read': 10,
                                                      'Logs matched': sum(r[-1] for r in rows)}}
                add('output/report.json', json.dumps(report).encode())
                add('output/log_filter.pdf', b'%PDF-1.4 ' + server.encode())
                add('output/records.csv', b'dst,service,user,count\n')
            else:
                add('output/console.out', b'log_filter.py: error: no logs written in last-6-months\n')
            add('log.log', b'[x] job log\n')
        return buf.getvalue()

    def start(self, where, base, script):
        line = next(x for x in script.splitlines() if x.startswith('./log_filter.py'))
        server = shlex.split(line.split(' > ')[0])[2]   # ./log_filter.py -s <server>
        self.started.append((where, server))
        files = {f'{base}.tgz': self.result(server), f'{base}.rc': str(self.rc.get(server, 0)).encode()}
        for path, data in files.items():
            if where == 'local':
                Path(path).write_bytes(data)
            else:
                self.remote[(where, path)] = data

    def __call__(self, cmd, timeout):
        if cmd.startswith('$MDSVERUTIL MDSIp'):
            return '192.168.1.231\n'
        if cmd.startswith('mgmt_cli'):
            words = shlex.split(cmd)
            domain, what = words[4], words[6]
            if what == 'mdss':
                return json.dumps(MDSS)
            if what == 'domains':
                return json.dumps(DOMAINS)
            gws, cls = GATEWAYS[domain]
            objs = gws if what == 'simple-gateways' else cls
            return json.dumps({'objects': objs, 'total': len(objs)})
        words = shlex.split(cmd)
        if words[0] == 'cprid_util':
            if words[1] == 'getfile':
                ip = words[3]
                src, dest = words[words.index('-remote_file') + 1], words[words.index('-local_file') + 1]
                Path(dest).write_bytes(self.remote[(ip, src)])
                return ''
            ip = words[2]
            if words[3] == 'putfile':
                src, dest = words[words.index('-local_file') + 1], words[words.index('-remote_file') + 1]
                self.remote[(ip, dest)] = Path(src).read_bytes()
                return ''
            return self.shell(ip, words[-1])
        return self.shell('local', cmd)

    def shell(self, where, cmd):
        read = (lambda p: Path(p).read_bytes() if Path(p).exists() else None) if where == 'local' \
            else (lambda p: self.remote.get((where, p)))
        if cmd.startswith('setsid nohup bash '):
            script_path = cmd.split()[3]
            base = script_path[:-len('.sh')]
            self.start(where, base, read(script_path).decode())
            return ''
        if cmd.startswith('cat ') and '.rc' in cmd:
            data = read(cmd.split()[1])
            return (data.decode() + '\n' if data else '') + 'JOB_POLL\n'
        if cmd.startswith('rm -f '):
            for path in cmd.split()[2:]:
                if where == 'local':
                    Path(path).unlink(missing_ok=True)
                else:
                    self.remote.pop((where, path), None)
            return ''
        raise AssertionError(f'unexpected command on {where}: {cmd}')


class DistributeTests(unittest.TestCase):

    def test_choose_reads_each_gateway_once(self):
        servers = {'R3': ('MLM1', 'log server'), 'R4': ('MLM2', 'log server'),
                   'R1': ('MDM1', 'management server')}
        load = {}
        chosen, notes = distribute_module.choose(
            'RAS', {'gw1': ['R4', 'R3'], 'cxl': ['R3', 'R4']}, servers, load)
        self.assertEqual(chosen, {'R3': ['cxl', 'gw1']})
        self.assertEqual(notes, [])
        # the next domain with the same pair goes to the other MLM
        chosen, _ = distribute_module.choose('X', {'gw9': ['R3', 'R4']}, servers, load)
        self.assertEqual(list(chosen), ['R4'])
        # a log server on an MLM wins over the domain management server
        chosen, _ = distribute_module.choose('Y', {'gw': ['R1', 'R4']}, servers, {})
        self.assertEqual(list(chosen), ['R4'])

    def test_choose_notes(self):
        servers = {'S1': ('MLM1', 'log server'), 'S2': ('MLM2', 'log server')}
        chosen, notes = distribute_module.choose(
            'D', {'a': ['S1', 'S2'], 'b': ['S2'], 'c': ['S1'], 'none': [], 'far': ['LOGSRV']},
            servers, {})
        # S1 is read whole; S2 only for b (a logs to S1 as well, so it is read there)
        self.assertEqual(chosen, {'S1': ['a', 'c'], 'S2': ['b']})
        self.assertIn('D: S2 is read only for b (they log to no server read before it: S1); '
                      'the other 1 gateway(s) that log there are read on S1', notes)
        self.assertTrue(any('none sends its logs to no log server' in n for n in notes))
        self.assertTrue(any('far sends logs to LOGSRV' in n for n in notes))

    def test_choose_second_server_only_for_its_own_gateways(self):
        # two MLMs with nearly the same gateways: the bigger one whole, the other only
        # for the gateway that logs nowhere else
        servers = {'L2': ('MLM02', 'log server'), 'L4': ('MLM04', 'log server')}
        logs = {f'gw{i}': ['L2', 'L4'] for i in range(28)}
        logs.update({'site-a': ['L2'], 'site-b': ['L4'], 'site-c': ['L4']})
        chosen, notes = distribute_module.choose('Branches', logs, servers, {})
        self.assertEqual(list(chosen), ['L4', 'L2'])
        self.assertEqual(chosen['L2'], ['site-a'])
        self.assertEqual(len(chosen['L4']), 30)

    def test_gateway_logs_only_internal(self):
        gws = [{'name': 'gw1', 'externally-managed': False, 'send-logs-to-server': ['R3']},
               {'name': 'ext', 'externally-managed': True, 'send-logs-to-server': ['R3']},
               {'name': 'old', 'send-logs-to-server': ['R4']},
               {'name': 'nolog', 'externally-managed': False}]
        cls = [{'name': 'cxl', 'send-logs-to-server': ['R3', 'R4']}]
        self.assertEqual(distribute_module.gateway_logs(gws, cls),
                         ({'gw1': ['R3'], 'old': ['R4'], 'cxl': ['R3', 'R4']}, ['ext'], ['old']))

    def test_gateway_origins(self):
        gws = [{'name': 'gw1', 'sic-name': 'CN=gw1,O=R1.x'}, {'name': 'Old-Name', 'sic-name': ''}]
        cls = [{'name': 'cxl', 'cluster-members': [{'name': 'cxl1', 'sic-name': 'CN=CXL1,O=R1.x'},
                                                   {'name': 'cxl2'}]},
               {'name': 'bare'}]
        self.assertEqual(distribute_module.gateway_origins(gws, cls),
                         {'gw1': ['gw1'], 'Old-Name': ['old-name'], 'cxl': ['cxl1', 'cxl2'],
                          'bare': ['bare']})

    def test_pick_domains(self):
        known = ['HOME', 'RAS']
        self.assertEqual(distribute_module.pick_domains(known, ['all']), (known, []))
        self.assertEqual(distribute_module.pick_domains(known, ['ras', 'Home', 'RAS', 'Z']),
                         (['RAS', 'HOME'], ['Z']))

    def test_job_command_and_commands_file(self):
        host = distribute_module.Host('MLM1', '192.168.1.233', False,
                                      '/home/admin/projects/log_filter', None, 1)
        job = distribute_module.Job('RAS', 'R3', host, ['cxl', 'gw1'])
        job.cmd = distribute_module.job_command(job, 'last-6-months', 'Q3',
                                                ['-m', 'Action=accept', '-F', 'user'])
        self.assertEqual(job.cmd, "./log_filter.py -s R3 -t last-6-months -nu -T 'Q3 RAS R3' "
                                  "-m Action=accept -F user")
        text = distribute_module.commands_text([job], 'header')
        self.assertIn("cprid_util -server 192.168.1.233 -verbose rexec -rcmd bash -c 'cd "
                      "/home/admin/projects/log_filter && ./log_filter.py -s R3", text)
        self.assertIn('-local_file ./RAS_R3.pdf', text)
        self.assertIn('# RAS: log server R3 (gateways: cxl, gw1)', text)
        # read only for some gateways: -O with their members' CNs
        job.origins = ['cxl1', 'cxl2']
        job.cmd = distribute_module.job_command(job, 'last-6-months', '', [])
        self.assertEqual(job.cmd, "./log_filter.py -s R3 -t last-6-months -nu -T 'RAS R3' -O cxl1,cxl2")
        self.assertIn('# RAS: log server R3 (only gateways: cxl, gw1)',
                      distribute_module.commands_text([job], 'header'))

    def test_remote_args(self):
        a = type('A', (), dict(fields='user', require=None, group_by='none', sort=None,
                               match=['event_type=Login', 'status=Success'], exclude=None,
                               debug=True))
        self.assertEqual(remote_args(a), ['-F', 'user', '-g', 'none', '-m', 'event_type=Login',
                                          '-m', 'status=Success', '-D'])

    def run_d(self, d, argv, fake):
        """args() then the -d run with the fake MDS shell, then the combined report."""
        out = Path(d, 'out')
        out.mkdir()
        with patch.object(sys, 'argv', ['log_filter.py', *argv]),                 patch('config.group_by', None), patch('config.job_poll', 0, create=True),                 patch('config.mds_job_dir', str(Path(d, 'mds_job')), create=True),                 patch('config.install_dir', '/home/admin/projects/log_filter', create=True),                 patch.object(distribute_module, 'JOB_TMP', d),                 patch.object(distribute_module, 'install_one', return_value=None),                 patch.object(distribute_module, 'fout', str(out)),                 patch('funcs.fout', str(out)),                 patch.object(report_module, 'fout', str(out)),                 patch.object(report_module, 'reverse_dns', False),                 patch.object(distribute_module, 'logger'),                 patch('args.setup_logger'), patch('builtins.print'):
            lf = LogFilter()
            lf.args()
            lf.createdir()
            lf.distribute(runner=fake)
            lf.writefiles()
        return lf, out

    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            fake = FakeMds()
            lf, out = self.run_d(d, ['-d', 'home,RAS', '-t', 'last-6-months', '-T', 'Q3'], fake)
            # HOME on this MDS (its own copy), RAS once (R3 on MLM1), not R4 as well
            self.assertEqual(sorted(fake.started), [('192.168.1.233', 'R3'), ('local', 'H1')])
            self.assertTrue(Path(d, 'mds_job', 'log_filter.py').is_file())
            self.assertEqual(lf.rows, Counter({('10.0.0.1', '443', 'ann'): 7,
                                               ('10.0.0.2', '22', ''): 1}))
            self.assertEqual(lf.failures, {})
            names = sorted(p.name for p in out.iterdir())
            for want in ('HOME_H1.pdf', 'HOME_H1.report.json', 'HOME_H1.log', 'RAS_R3.pdf',
                         'RAS_R3.records.csv', 'commands.sh', 'log_filter.pdf', 'records.csv',
                         'report.json'):
                self.assertIn(want, names)
            report = json.loads((out / 'report.json').read_text())
            self.assertEqual([s[:5] for s in report['sources']],
                             [['HOME', 'H1', 'MDM1', 'gw3200', 'ok'],
                              ['RAS', 'R3', 'MLM1', 'cxl, gw1', 'ok']])
            self.assertEqual(report['totals']['Files parsed'], 2)
            cmds = (out / 'commands.sh').read_text()
            self.assertIn("./log_filter.py -s R3 -t last-6-months -nu -T 'Q3 RAS R3'", cmds)
            self.assertTrue(lf.upload_all)
            # remote job files are cleaned up
            self.assertFalse([k for k in fake.remote if 'log_filter_job_' in k[1]])

    def test_second_log_server_reads_only_its_gateways(self):
        # gw2 logs only to R4: R3 is read whole (cxl, gw1), R4 with -O for gw2 alone
        ras = ([{'name': 'gw1', 'sic-name': 'CN=gw1,O=R1.x', 'externally-managed': False,
                 'send-logs-to-server': ['R3']},
                {'name': 'gw2', 'sic-name': 'CN=gw2,O=R1.x', 'externally-managed': False,
                 'send-logs-to-server': ['R4']}],
               [{'name': 'cxl', 'send-logs-to-server': ['R3', 'R4'],
                 'cluster-members': [{'name': 'cxl1', 'sic-name': 'CN=cxl1,O=R1.x'},
                                     {'name': 'cxl2', 'sic-name': 'CN=cxl2,O=R1.x'}]}])
        with tempfile.TemporaryDirectory() as d, patch.dict(GATEWAYS, {'RAS': ras}):
            fake = FakeMds()
            lf, out = self.run_d(d, ['-d', 'RAS', '-t', 'last-6-months'], fake)
            self.assertEqual(sorted(fake.started), [('192.168.1.233', 'R3'),
                                                    ('192.168.1.234', 'R4')])
            cmds = (out / 'commands.sh').read_text()
            self.assertIn("./log_filter.py -s R3 -t last-6-months -nu -T 'RAS R3'\n", cmds)
            self.assertIn("./log_filter.py -s R4 -t last-6-months -nu -T 'RAS R4' -O gw2\n", cmds)
            self.assertIn('# RAS: log server R4 (only gateways: gw2)', cmds)
            self.assertEqual([s[:4] for s in lf.sources],
                             [['RAS', 'R3', 'MLM1', 'cxl, gw1'], ['RAS', 'R4', 'MLM2', 'only gw2']])
            self.assertTrue(any('R4 is read only for gw2' in n for n in lf.notes))

    def test_failed_job_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            fake = FakeMds(rc={'R3': 2}, no_report=('R3',))
            lf, out = self.run_d(d, ['-d', 'RAS', '-t', 'last-6-months'], fake)
            self.assertIn('no logs written in last-6-months', lf.failures['RAS_R3'])
            self.assertEqual(lf.sources[0][4], 'failed')
            self.assertTrue((out / 'RAS_R3.log').is_file())

    def test_unknown_domain(self):
        with tempfile.TemporaryDirectory() as d:
            fake = FakeMds()
            lf, _ = self.run_d(d, ['-d', 'NOPE', '-t', 'last-7-days'], fake)
            self.assertIn('no such domain: NOPE', lf.failures['plan'])
            self.assertEqual(fake.started, [])

    def test_d_flag_rules(self):
        for argv in (['-d', 'RAS'], ['-d', 'RAS', '-t', 'last-7-days', '-l', '/tmp'],
                     ['-d', 'RAS', '-t', 'last-7-days', '-s', 'R3'], ['-d', ',', '-t', 'last-7-days'],
                     ['-d', 'RAS', '-t', 'last-7-days', '-O', 'gw1']):
            with self.subTest(argv=argv), patch.object(sys, 'argv', ['log_filter.py', *argv]), \
                    patch('args.setup_logger'), patch('builtins.print'), patch('sys.stderr'), \
                    self.assertRaises(SystemExit):
                LogFilter().args()


class BuildTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for p in (patch.object(report_module, 'fout', self.tmp.name),
                  patch.object(mail_module, 'fout', self.tmp.name),
                  patch.object(report_module, 'reverse_dns', False)):
            p.start()
            self.addCleanup(p.stop)

    def test_build_is_eight_hex_digits(self):
        self.assertRegex(BUILD, r'^[0-9a-f]{8}$')

    def test_version_flag_prints_the_build(self):
        out = io.StringIO()
        with patch.object(sys, 'argv', ['log_filter.py', '-V']), patch('sys.stdout', out), \
                self.assertRaises(SystemExit) as done:
            LogFilter().args()
        self.assertEqual(done.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), f'log_filter build {BUILD}')

    def test_help_and_version_leave_the_last_log_alone(self):
        for flag in ('-V', '--version', '-h', '--help'):
            with self.subTest(flag=flag), patch.object(sys, 'argv', ['log_filter.py', flag]), \
                    patch('sys.stdout', io.StringIO()), \
                    patch.object(main_module, 'setup_logger') as setup, \
                    patch('args.setup_logger') as args_setup, self.assertRaises(SystemExit) as done:
                main_module.main()
            self.assertEqual(done.exception.code, 0)
            setup.assert_not_called()
            args_setup.assert_not_called()

    def test_report_pdf_and_mail_carry_the_build(self):
        lf = harness(self.tmp, {('10.0.0.1', '443', 'ann'): 2})
        lf.email, lf.subject = True, 'subj'
        with patch.object(mail_module, 'mail_to', ['a@example.com']), \
                patch.object(mail_module, 'mail_server', 'smtp.example.com'), \
                patch('mail.smtplib.SMTP') as smtp:
            lf.writefiles()
        report = json.loads(Path(self.tmp.name, 'report.json').read_text(encoding='utf-8'))
        self.assertEqual(report['build'], BUILD)
        pages = pdf_module.build(report).pages
        footer = f"{report['title']}   {report['generated']}   build {BUILD}"
        rendered = pdf_module.render(pages, footer, report['title'])
        self.assertIn(f'build {BUILD}'.encode(), zlib_text(rendered))
        self.assertIn(f'build {BUILD}'.encode(),
                      zlib_text(Path(self.tmp.name, 'log_filter.pdf').read_bytes()))
        msg = smtp.return_value.__enter__.return_value.send_message.call_args[0][0]
        self.assertIn(f'Build: {BUILD}', msg.get_body(('plain',)).get_content())
        self.assertIn(f'Build: {BUILD}', msg.get_body(('html',)).get_content())


def zlib_text(pdf):
    """Every page content stream of a PDF, inflated."""
    return b''.join(zlib.decompress(m) for m in
                    re.findall(rb'stream\n(.*?)\nendstream', pdf, re.DOTALL))


if __name__ == '__main__':
    unittest.main()
