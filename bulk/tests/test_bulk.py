"""Unit tests that run anywhere (no Check Point binaries needed).

    python -m unittest discover -s tests -v     # from the bulk folder
"""
import io
import json
import os
import re
import shutil
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
import zlib
from contextlib import ExitStack, redirect_stdout
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

# the code is the *.py one folder up, exactly what is deployed
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import args as args_module
import funcs as funcs_module
import bulk as main_module
import mail as mail_module
import pdf as pdf_module
import report as report_module
import runs as runs_module
import upload as upload_module
from args import Arguments
from checkpoint import Checkpoint
from funcs import CommandError, Funcs, State
from output import Output


class FuncsHarness(Funcs):
    sms = True


class ArgumentHarness(Arguments):
    def __init__(self):
        self.command = None
        self.mv = None


class FakeRun:
    """Stands in for runs.Run in the argument tests: no folder, no log."""

    def __init__(self, caller, run_dir, debug):
        self.path, self.output = '/run', '/run/output'
        self.log_path, self.run_id = '/run/run.log', 'fake'

    def start(self):
        return self


class OutputHarness(Output):
    sms = True
    command = "echo 'hello world'"
    mv = None
    remote = None
    exc = False
    mdsip = ''

    def __init__(self, response="done\n"):
        self.gwcount = 0
        self.gwcount_lock = threading.Lock()
        self.failures = {}
        self.stdout = {}
        self.commands = []
        self.response = response

    def runcmd(self, cmd, **_kwargs):
        self.commands.append(cmd)
        if isinstance(self.response, Exception):
            raise self.response
        if 'getfile' in cmd:
            # simulate cprid_util getfile by writing the output to -local_file
            words = shlex.split(cmd)
            Path(words[words.index('-local_file') + 1]).write_text(self.response)
            return ''
        if 'rm -f' in cmd:
            return ''
        # plain rexec: cprid_util caps what it returns
        return self.response[:60001]


class CheckpointHarness(Checkpoint):
    sms = True

    def __init__(self, responses):
        self.responses = list(responses)
        self.commands = []

    def runcmd(self, cmd, **_kwargs):
        self.commands.append(cmd)
        return json.dumps(self.responses.pop(0))


class FuncsTests(unittest.TestCase):
    def test_runcmd_passes_argv_to_bash_and_writes_nothing(self):
        completed = SimpleNamespace(returncode=0, stdout="ok\n", stderr="")
        with tempfile.TemporaryDirectory() as directory, patch.object(
            funcs_module.subprocess, "run", return_value=completed
        ) as run:
            result = FuncsHarness().runcmd("echo ok")
            self.assertEqual(list(Path(directory).iterdir()), [])

        self.assertEqual(result, "ok\n")
        argv = run.call_args.args[0]
        self.assertEqual(argv[:2], ["/bin/bash", "-c"])
        self.assertIn("source /etc/profile.d/CP.sh\necho ok", argv[2])
        self.assertFalse(run.call_args.kwargs.get("shell", False))

    def test_runcmd_raises_on_nonzero_exit(self):
        completed = SimpleNamespace(returncode=3, stdout="NULL BUF", stderr="failed")
        with patch.object(funcs_module.subprocess, "run", return_value=completed):
            with self.assertRaises(CommandError) as raised:
                FuncsHarness().runcmd("false")
        self.assertEqual(raised.exception.returncode, 3)
        self.assertEqual(raised.exception.stdout, "NULL BUF")

    def test_runcmd_check_false_returns_stdout(self):
        completed = SimpleNamespace(returncode=1, stdout="", stderr="")
        with patch.object(funcs_module.subprocess, "run", return_value=completed):
            self.assertEqual(FuncsHarness().runcmd("grep x", check=False), "")

    def test_empty_work_and_exception_propagation(self):
        Funcs().mp(lambda v: v, [])

        def fail(_):
            raise RuntimeError("worker failed")

        with self.assertRaisesRegex(RuntimeError, "worker failed"):
            Funcs().mp(fail, [1])


class ArgumentTests(unittest.TestCase):
    def parse(self, argv, directory, mail_to=("ops@example.com",)):
        with patch.object(args_module, "invf", str(Path(directory) / "inventory.json")), \
             patch.object(args_module, "mail_to", list(mail_to)), \
             patch.object(args_module, "mail_server", "smtp.example.com"), \
             patch.object(args_module, "Run", FakeRun), \
             patch.object(sys, "argv", ["bulk.py"] + argv), \
             patch("builtins.print"):
            parsed = ArgumentHarness()
            parsed.args()
        return parsed

    def test_sms_flag_with_single_ip(self):
        with tempfile.TemporaryDirectory() as directory:
            parsed = self.parse(["-s", "-m", "192.0.2.1", "-c", "uptime"], directory)
        self.assertTrue(parsed.sms)
        self.assertEqual(parsed.targetdomain, "192.0.2.1")
        self.assertTrue(parsed.generate)

    def test_sms_flag_rejects_all(self):
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(SystemExit) as raised:
            self.parse(["-s", "-m", "all", "-c", "uptime"], directory)
        self.assertEqual(raised.exception.code, 2)

    def test_move_requires_remote_path(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "script.sh"
            source.write_text("#!/bin/bash\n")
            with self.assertRaises(SystemExit) as raised:
                self.parse(["-m", "all", "-mv", str(source)], directory)
        self.assertEqual(raised.exception.code, 2)

    def test_move_is_with_remote_and_optionally_execute_only(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "script.sh"
            source.write_text("#!/bin/bash\n")
            move = ["-m", "all", "-mv", str(source), "-rm", "/tmp/script.sh"]
            parsed = self.parse(move, directory)
            self.assertEqual((parsed.mv, parsed.remote, parsed.exc),
                             (str(source), "/tmp/script.sh", False))
            self.assertTrue(self.parse(move + ["-ex"], directory).exc)
            for extra in (["-c", "uptime"], ["-f", str(source)]):
                with self.assertRaises(SystemExit) as raised, patch("sys.stderr"):
                    self.parse(move + extra, directory)
                self.assertEqual(raised.exception.code, 2)

    def test_email_flag_is_gone(self):
        # every run mails; a clear message, not '-e' read as '-ex'
        with tempfile.TemporaryDirectory() as directory, \
             self.assertRaises(SystemExit) as raised, patch("sys.stderr") as stderr:
            self.parse(["-m", "all", "-c", "uptime", "-e"], directory)
        self.assertEqual(raised.exception.code, 2)
        self.assertIn('-e was removed', str(stderr.write.call_args_list))

    def test_subject_comes_from_config(self):
        with tempfile.TemporaryDirectory() as directory:
            parsed = self.parse(["-m", "all", "-c", "uptime"], directory)
        self.assertEqual(parsed.subject, args_module.mail_subject)
        self.assertEqual(parsed.label, '')

    def test_sub_labels_the_upload_not_the_mail(self):
        with tempfile.TemporaryDirectory() as directory:
            parsed = self.parse(["-m", "all", "-c", "uptime", "-sub", " pre-upgrade check "], directory)
        self.assertEqual(parsed.label, 'pre-upgrade check')
        self.assertEqual(parsed.subject, args_module.mail_subject)

    def test_mail_config_is_required(self):
        with tempfile.TemporaryDirectory() as directory, \
             self.assertRaises(SystemExit), patch("sys.stderr"):
            self.parse(["-m", "all", "-c", "uptime"], directory, mail_to=())

    def test_inventory_files(self):
        with tempfile.TemporaryDirectory() as directory:
            # none given: config.py's inventory.json (missing here, so built)
            parsed = self.parse(["-m", "all", "-c", "uptime"], directory)
            self.assertEqual((parsed.invfiles, parsed.generate), ([], True))
            gws, mgmt = Path(directory) / "inventory.json", Path(directory) / "inventory_mgmt.json"
            for f in (gws, mgmt):
                f.write_text("{}")
            parsed = self.parse(["-m", "all", "-i", str(gws), str(mgmt), "-c", "uptime"],
                                directory)
            self.assertEqual((parsed.invfiles, parsed.generate), ([str(gws), str(mgmt)], False))
            # one -i per file reads every file too (not just the last one)
            parsed = self.parse(["-m", "all", "-i", str(gws), "-i", str(mgmt), "-c", "uptime"],
                                directory)
            self.assertEqual(parsed.invfiles, [str(gws), str(mgmt)])
            for argv in (["-i", str(gws), "-g"], ["-i", str(gws), str(Path(directory) / "x")]):
                with self.assertRaises(SystemExit) as raised, patch("sys.stderr"):
                    self.parse(["-m", "all", "-c", "uptime"] + argv, directory)
                self.assertEqual(raised.exception.code, 2)

    def test_no_email_flag_needs_no_mail_config(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertTrue(self.parse(["-m", "all", "-c", "uptime"], directory).email)
            for flag in ("-ne", "--no-email"):
                parsed = self.parse(["-m", "all", "-c", "uptime", flag], directory, mail_to=())
                self.assertFalse(parsed.email)


class OutputTests(unittest.TestCase):
    def test_command_is_quoted_and_result_is_recorded(self):
        out = OutputHarness()
        out.output("192.0.2.10", "198.51.100.20")
        self.assertEqual(out.gwcount, 1)
        self.assertEqual(out.stdout["198.51.100.20"], "done")
        self.assertEqual(len(out.commands), 1)  # small output: single rexec only
        self.assertIn("bash -c 'echo '\"'\"'hello world'\"'\"''", out.commands[0])
        self.assertNotIn("mdsenv", out.commands[0])

    def test_large_output_falls_back_to_getfile(self):
        big = "line\n" * 20000  # ~100 KB, well past the ~60 KB rexec cap
        out = OutputHarness(big)
        out.output("d", "gw1")
        self.assertEqual(len(out.stdout["gw1"].splitlines()), 20000)
        rexec, redirected, getfile, cleanup = out.commands
        self.assertNotIn("> /tmp/bulk_", rexec)
        self.assertIn("> /tmp/bulk_", redirected)       # output redirected on the gateway
        self.assertIn("cprid_util getfile", getfile)
        self.assertIn("rm -f /tmp/bulk_", cleanup)      # remote temp file removed

    def test_mdm_prefixes_mdsenv(self):
        out = OutputHarness()
        out.sms = False
        out.output("192.0.2.10", "198.51.100.20")
        self.assertTrue(out.commands[0].startswith("mdsenv 192.0.2.10\n"))

    def test_mds_level_key_runs_without_mdsenv(self):
        # inventory_mgmt.json: the MDS's own IP is the MDS level, not a domain
        out = OutputHarness()
        out.sms, out.mdsip = False, "192.0.2.231"
        out.output("192.0.2.231", "192.0.2.233")
        out.output("192.0.2.236", "198.51.100.20")
        self.assertTrue(out.commands[0].startswith("cprid_util -server 192.0.2.233 "))
        self.assertTrue(out.commands[1].startswith("mdsenv 192.0.2.236\n"))

    def test_null_buf_and_timeout_are_failures(self):
        out = OutputHarness("(NULL BUF)")
        out.output("d", "gw1")
        self.assertIn("NULL BUF", out.failures["gw1"])
        self.assertEqual(len(out.commands), 1)  # NULL BUF is small, no getfile fallback

        out = OutputHarness(subprocess.TimeoutExpired("c", 1))
        out.output("d", "gw2")
        self.assertIn("Timeout", out.failures["gw2"])
        self.assertEqual(out.stdout, {})


class CheckpointTests(unittest.TestCase):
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


# gw1's second output line in the html: tabs expanded, spacing kept
BUNDLE_HTML = '&nbsp;' * 8 + 'BUNDLE_X' + '&nbsp;' * 8 + 'Take:&nbsp;&nbsp;26'


class ReportHarness(main_module.Bulk):
    """Bulk after a run on two gateways: gw1 answered, gw2 timed out."""

    def __init__(self):
        super().__init__()
        self.targetdomain = '10.0.0.1'
        self.command = 'uptime'
        self.subject = 'test subject'
        self.inventory = {'10.0.0.1': ['gw1', 'gw2']}
        self.allgws = dict(self.inventory)
        self.stdout = {'gw1': 'line one\n\tBUNDLE_X\tTake:  26\n\n  line two  '}
        self.failures = {'gw2': '[output] : Timeout : gw2'}


def output_dir(directory):
    """Point every module that writes output/ at directory, and the mail
    (sent by every run) at a FakeSMTP."""
    stack = ExitStack()
    stack.enter_context(patch.object(State, 'fout', directory))
    stack.enter_context(patch.object(mail_module, 'ProgressSMTP',
                                     type('Server', (FakeSMTP,), {'sent': [], 'replies': []})))
    return stack


class ReportTests(unittest.TestCase):
    def test_stdout_json_is_one_entry_per_line(self):
        report = ReportHarness()
        with tempfile.TemporaryDirectory() as directory, output_dir(directory):
            report.writefiles()
            data = json.loads(Path(directory, 'stdout.json').read_text())
            raw = json.loads(Path(directory, 'stdout_dump.json').read_text())
        self.assertEqual(data, {'gw1': ['line one', 'BUNDLE_X Take: 26', 'line two']})
        self.assertEqual(raw, report.stdout)

    def test_web_report_and_pdf_are_written_and_mailed(self):
        with tempfile.TemporaryDirectory() as directory, output_dir(directory):
            ReportHarness().writefiles()
            html = Path(directory, 'report.html').read_text()
            pdf = Path(directory, 'mail', 'bulk.pdf').read_bytes()
            sent = mail_module.ProgressSMTP.sent
        self.assertTrue(html.startswith('<!doctype html>'))
        self.assertIn(BUNDLE_HTML, html)
        self.assertIn('[output] : Timeout', html)
        self.assertTrue(pdf.startswith(b'%PDF-1.4') and pdf.rstrip().endswith(b'%%EOF'))
        self.assertEqual(len(sent), 1)  # no -e: every run mails, the Summary only
        # the web page has the Auto / Light / Dark switch; its colours are themeable variables
        self.assertIn('id="theme"', html)
        self.assertIn('var(--f222222,#222222)', html)
        body = sent[0].get_body(('html',)).get_content()
        self.assertNotIn('id="theme"', body)  # the mail keeps its fixed colours
        self.assertNotIn('var(--', body)

    def test_no_email_writes_everything_but_sends_nothing(self):
        report = ReportHarness()
        report.email = False  # -ne
        with tempfile.TemporaryDirectory() as directory, output_dir(directory):
            report.writefiles()
            written = {p.name for p in Path(directory).rglob('*')}
            sent = mail_module.ProgressSMTP.sent
        self.assertEqual(sent, [])
        self.assertTrue({'report.html', 'bulk.pdf'} <= written)
        self.assertTrue(any(re.fullmatch(r'bulk_\d+\.zip', n) for n in written))

    def test_pdf_prints_output_as_text_not_a_table(self):
        report = ReportHarness()
        report.stdout['gw1'] += '\n' + 'x' * 200  # wider than the page
        with tempfile.TemporaryDirectory() as directory, output_dir(directory):
            report.writefiles()
            pdf = Path(directory, 'mail', 'bulk.pdf').read_bytes()
        text = b''.join(zlib.decompress(s) for s in
                        re.findall(rb'stream\n(.*?)\nendstream', pdf, re.S))
        self.assertIn(b'(Output: gw1  \\(10.0.0.1\\))', text)      # heading per gateway
        self.assertIn(b'(' + b'\tBUNDLE_X\tTake:  26'.expandtabs(8) + b')', text)  # spacing kept
        self.assertNotIn(b'(Line)', text)                            # no output table
        self.assertIn(b'(' + b'x' * 150 + b')', text)               # wrapped at 150
        self.assertIn(b'(' + b'x' * 50 + b')', text)

    @staticmethod
    def pdf_pages(blocks):
        """Each page's decompressed content stream for a pdf of blocks only."""
        with tempfile.TemporaryDirectory() as directory:
            path = pdf_module.write_pdf([], Path(directory, 'out.pdf'), 'test', blocks=blocks)
            pdf = path.read_bytes()
        return [zlib.decompress(s) for s in re.findall(rb'stream\n(.*?)\nendstream', pdf, re.S)]

    def test_pdf_gives_each_gateway_one_page_and_shrinks_long_output(self):
        pages = self.pdf_pages([('gw1', ['short']), ('gw2', [f'line {i}' for i in range(120)])])
        self.assertEqual(len(pages), 2)
        self.assertIn(b'(short)', pages[0])
        self.assertIn(b'(line 119)', pages[1])                       # all 120 lines on one page
        self.assertIn(b'/F2 8 Tf', pages[0])                         # short output: full size
        sizes = {float(s) for s in re.findall(rb'/F2 ([\d.]+) Tf', pages[1])} - {7.0}  # 7 = footer
        self.assertEqual(len(sizes), 1)
        self.assertTrue(pdf_module.MIN_FONT <= sizes.pop() < 8)

    def test_pdf_output_past_the_minimum_font_carries_on(self):
        pages = self.pdf_pages([('gw1', [f'line {i}' for i in range(300)])])
        self.assertGreater(len(pages), 1)
        self.assertIn(b'/F2 %g Tf' % pdf_module.MIN_FONT, pages[0])
        self.assertIn(b'(line 299)', pages[-1])

    def test_cleanup_empties_subfolders(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(State, 'fout', directory):
            Path(directory, 'mail').mkdir()
            Path(directory, 'mail', 'old.zip').write_text('x')
            Path(directory, 'stdout.json').write_text('{}')
            Funcs().cleanup()
            self.assertEqual(list(Path(directory).iterdir()), [])


class TargetsHarness(main_module.Bulk):
    """Bulk with the cached inventory in a temp file and discovery faked."""

    def __init__(self, targetdomain, cached, discovered=None):
        super().__init__()
        self.targetdomain = targetdomain
        self.generate = False
        self.mv = '/tmp/script.sh'
        self.remote = '/tmp/script.sh'
        self.cached = cached
        self.discovered = discovered or {}
        self.ran = []

    def domains(self):
        self.domainlist = (list(self.cached) if self.targetdomain == 'all'
                           else str(self.targetdomain).split(','))

    def gateways(self, domain):
        if domain in self.discovered:
            self.inventory[domain] = self.discovered[domain]

    def output(self, domain, gwip):
        self.ran.append((domain, gwip))

    def mds_ip(self):
        return '10.0.0.100'


class TargetsTests(unittest.TestCase):
    cached = {'10.0.0.1': ['gw1', 'gw2'], '10.0.0.2': ['gw3'], '10.0.0.3': ['gw4']}

    def run_targets(self, bulk):
        with tempfile.TemporaryDirectory() as directory:
            invf = Path(directory) / 'inventory.json'
            invf.write_text(json.dumps(self.cached))
            with patch.object(main_module, 'invf', str(invf)):
                bulk.targets()
        return sorted(bulk.ran)

    def test_cached_inventory_is_filtered_to_requested_domains(self):
        bulk = TargetsHarness('10.0.0.2', self.cached)
        self.assertEqual(self.run_targets(bulk), [('10.0.0.2', 'gw3')])
        self.assertFalse(bulk.generate)

    def test_comma_separated_domains(self):
        bulk = TargetsHarness('10.0.0.1,10.0.0.3', self.cached)
        self.assertEqual(self.run_targets(bulk),
                         [('10.0.0.1', 'gw1'), ('10.0.0.1', 'gw2'), ('10.0.0.3', 'gw4')])

    def test_all_uses_every_cached_domain(self):
        bulk = TargetsHarness('all', self.cached)
        self.assertEqual(len(self.run_targets(bulk)), 4)

    def test_inventory_files_are_merged_in_order(self):
        bulk = TargetsHarness('all', self.cached)
        with tempfile.TemporaryDirectory() as directory:
            files = [Path(directory, 'inventory.json'), Path(directory, 'inventory_mgmt.json')]
            files[0].write_text(json.dumps({'10.0.0.1': ['gw1', 'gw2']}))
            # the MDS level, and gw2 again: worked on once, under the first
            files[1].write_text(json.dumps({'10.0.0.100': ['mlm1', 'se1'], '10.0.0.1': ['gw2']}))
            bulk.invfiles = [str(f) for f in files]
            with self.assertLogs(main_module.logger, level='WARNING'):
                bulk.targets()
        self.assertEqual(bulk.inventory, {'10.0.0.1': ['gw1', 'gw2'],
                                          '10.0.0.100': ['mlm1', 'se1']})
        self.assertEqual(len(bulk.ran), 4)
        self.assertEqual(bulk.mdsip, '10.0.0.100')

    def test_domain_missing_from_inventory_files_is_an_error(self):
        bulk = TargetsHarness('10.0.0.9', self.cached)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'inventory_mgmt.json')
            path.write_text(json.dumps({'10.0.0.100': ['mlm1']}))
            bulk.invfiles = [str(path)]
            with self.assertRaisesRegex(RuntimeError, '10.0.0.9'):
                bulk.targets()
        self.assertFalse(bulk.generate)

    def test_domain_missing_from_cache_is_discovered(self):
        bulk = TargetsHarness('10.0.0.9', self.cached, discovered={'10.0.0.9': ['gw9']})
        self.assertEqual(self.run_targets(bulk), [('10.0.0.9', 'gw9')])
        self.assertTrue(bulk.generate)


class InventoryCacheTests(unittest.TestCase):
    def write(self, targetdomain, inventory, cached):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as cwd:
            invf = Path(cwd) / 'inventory.json'  # outside fout, as in config.py
            invf.write_text(json.dumps(cached))
            report = ReportHarness()
            report.generate, report.targetdomain, report.inventory = True, targetdomain, inventory
            report.devtype = report.gwscount = report.clcount = report.smbcount = {}
            with output_dir(directory), patch.object(report_module, 'invf', str(invf)):
                report.writefiles()
            return json.loads(invf.read_text())

    def test_single_domain_rebuild_merges_into_cache(self):
        cache = self.write('10.0.0.2', {'10.0.0.2': ['new']},
                           {'10.0.0.1': ['gw1'], '10.0.0.2': ['old']})
        self.assertEqual(cache, {'10.0.0.1': ['gw1'], '10.0.0.2': ['new']})

    def test_all_rebuild_replaces_cache(self):
        cache = self.write('all', {'10.0.0.2': ['new']},
                           {'10.0.0.1': ['gw1'], '10.0.0.2': ['old']})
        self.assertEqual(cache, {'10.0.0.2': ['new']})

    def test_cache_is_replaced_atomically_and_temp_file_removed_on_error(self):
        with tempfile.TemporaryDirectory() as cwd:
            invf = Path(cwd) / 'inventory.json'
            invf.write_text('{"keep": ["gw"]}')
            report_module.write_json_atomic(str(invf), {'new': ['gw2']})
            self.assertEqual(json.loads(invf.read_text()), {'new': ['gw2']})
            self.assertEqual([p.name for p in Path(cwd).iterdir()], ['inventory.json'])
            with patch.object(report_module.os, 'replace', side_effect=OSError('busy')):
                with self.assertRaises(OSError):
                    report_module.write_json_atomic(str(invf), {'x': []})
            with patch.object(report_module.json, 'dump', side_effect=ValueError('bad')):
                with self.assertRaises(ValueError):
                    report_module.write_json_atomic(str(invf), {'x': []})
            self.assertEqual(json.loads(invf.read_text()), {'new': ['gw2']})   # untouched
            self.assertEqual([p.name for p in Path(cwd).iterdir()], ['inventory.json'])

    def test_writefiles_goes_through_the_atomic_writer(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as cwd:
            invf = Path(cwd) / 'inventory.json'
            report = ReportHarness()
            report.generate, report.targetdomain, report.inventory = True, 'all', {'a': ['b']}
            report.devtype = report.gwscount = report.clcount = report.smbcount = {}
            with output_dir(directory), patch.object(report_module, 'invf', str(invf)), \
                 patch.object(report_module, 'write_json_atomic',
                              wraps=report_module.write_json_atomic) as spy:
                report.writefiles()
            self.assertEqual(spy.call_count, 1)
            self.assertEqual(json.loads(invf.read_text()), {'a': ['b']})


class MainTests(unittest.TestCase):
    def test_gateway_failures_return_partial_failure_status(self):
        fake = SimpleNamespace(failures={"gw": "failed"}, gwcount=1, stdout={}, run=lambda: None)
        with patch.object(main_module, "Bulk", return_value=fake):
            self.assertEqual(main_module.main(), 2)

    def test_unhandled_error_returns_one(self):
        def boom():
            raise RuntimeError("nope")
        fake = SimpleNamespace(run=boom)
        with patch.object(main_module, "Bulk", return_value=fake):
            self.assertEqual(main_module.main(), 1)


class FakeSMTP:
    """Stands in for ProgressSMTP: records each message; replies (a dict of
    refused recipients or an exception) are used in order."""
    size = ''
    sent = None
    replies = None

    def __init__(self, host, timeout=None):
        self.esmtp_features = {'size': self.size} if self.size else {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def ehlo(self):
        pass

    def send_message(self, msg):
        self.sent.append(msg)
        reply = self.replies.pop(0) if self.replies else {}
        if isinstance(reply, Exception):
            raise reply
        return reply


class MailTests(unittest.TestCase):
    def send(self, directory, server_size='', replies=(), sent=None, **config):
        """Run writefiles; return the messages handed to the server (also
        appended to sent, which survives an exception)."""
        sent = [] if sent is None else sent
        smtp = type('Server', (FakeSMTP,), {'size': server_size, 'sent': sent,
                                            'replies': list(replies)})
        report = ReportHarness()
        with output_dir(directory), ExitStack() as stack:
            stack.enter_context(patch.object(mail_module, 'ProgressSMTP', smtp))
            for name, value in config.items():
                stack.enter_context(patch.object(mail_module, name, value))
            report.writefiles()
        return smtp.sent

    def test_only_the_summary_is_mailed_with_the_report_and_pdf(self):
        with tempfile.TemporaryDirectory() as directory:
            summary, = self.send(directory)
            # the zip is still written (for the upload), never mailed
            archive = next(Path(directory, 'mail').glob('bulk_*.zip'))
            with zipfile.ZipFile(archive) as bundle:
                names = sorted(bundle.namelist())
                deflated = all(i.compress_type == zipfile.ZIP_DEFLATED for i in bundle.infolist())

        self.assertEqual(summary['Subject'], 'test subject | Summary')
        html = summary.get_body(('html',)).get_content()
        text = summary.get_body(('plain',)).get_content()
        self.assertIn(BUNDLE_HTML, html)
        self.assertIn('Timeout', html)
        self.assertIn('Command: uptime', text)
        self.assertEqual([(a.get_content_type(), a.get_filename())
                          for a in summary.iter_attachments()],
                         [('application/pdf', 'bulk.pdf')])
        # no upload (upload_url empty): the files are in the run's output folder
        self.assertIn('and in report.html with the files.\n'
                      f'Files can be found in {directory} on the management server '
                      '(not uploaded: upload_url is empty).', text)
        self.assertNotIn('Output"', text)
        self.assertIn('report.html', names)
        self.assertIn('stdout.json', names)
        self.assertFalse(any(n.startswith('mail/') for n in names))
        self.assertTrue(deflated)

    def test_output_keeps_line_breaks_and_columns(self):
        # Outlook / webmail drop white-space:pre-wrap: lines must be <br>, columns &nbsp;
        netstat = ['tcp        0      0 127.0.0.1:257           127.0.0.1:51714         ESTABLISHED 17006/fwd',
                   'tcp        0      0 127.0.0.1:51714         127.0.0.1:257           ESTABLISHED 22255/dtlsd']
        html = mail_module.html_table(('Output',), [('\n'.join(netstat),)], pre=('Output',))
        rows = re.search(r'<td[^>]*>(.*)</td>', html).group(1).split('<br>')
        self.assertEqual([r.replace('&nbsp;', ' ') for r in rows], netstat)
        self.assertTrue(rows[0].startswith('tcp' + '&nbsp;' * 8 + '0'))
        self.assertEqual(mail_module.output_lines('\ta\x1b\n\n  b  \n'), ['        a', '  b'])

    def test_summary_caps_output_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            summary, = self.send(directory, email_lines=1)
        html = summary.get_body(('html',)).get_content()
        self.assertIn('line one', html)
        self.assertNotIn('line two', html)
        self.assertIn('2 more lines in report.html', html)

    def test_over_the_size_limit_sends_without_attachments(self):
        with tempfile.TemporaryDirectory() as directory:
            messages = self.send(directory, mail_max_size=100)
        self.assertEqual(len(messages), 1)
        for msg in messages:
            self.assertEqual(list(msg.iter_attachments()), [])
            self.assertIn('Not attached:', msg.get_body(('plain',)).get_content())

    def test_server_advertised_size_is_honoured(self):
        with tempfile.TemporaryDirectory() as directory:
            messages = self.send(directory, server_size='100')
        self.assertTrue(all(list(m.iter_attachments()) == [] for m in messages))

    def test_a_failed_summary_fails_the_run_after_the_files_are_written(self):
        sent = []
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(RuntimeError, 'Summary.*relay down'):
                self.send(directory, replies=[OSError('relay down')], sent=sent)
            # the zip was written first (it is uploaded before the mail goes)
            self.assertTrue(list(Path(directory, 'mail').glob('bulk_*.zip')))
        self.assertEqual([m['Subject'] for m in sent], ['test subject | Summary'])


class RunsHarness(unittest.TestCase):
    """A temp runs_root and the retention settings; per-run folders and logs."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = str(Path(self.tmp.name) / 'runs')
        config = patch.multiple(runs_module.config, runs_root=self.root,
                                run_retention_days=7, stale_marker_days=2, create=True)
        config.start()
        self.addCleanup(config.stop)

    def handlers(self):
        return list(funcs_module.logger.handlers)

    def old_folder(self, name, days, marker_days=None):
        """A run folder last modified days ago, optionally with a marker marker_days old."""
        folder = Path(self.root, name)
        folder.mkdir(parents=True)
        (folder / 'output').mkdir()
        if marker_days is not None:
            marker = folder / 'running'
            marker.write_text('pid=1\n')
            stamp = time.time() - marker_days * 86400
            os.utime(str(marker), (stamp, stamp))
        stamp = time.time() - days * 86400
        os.utime(str(folder), (stamp, stamp))
        return folder


class RunFolderTests(RunsHarness):
    def test_same_second_same_caller_get_different_folders(self):
        with patch.object(runs_module.time, 'time', return_value=1700000000.0):
            a = runs_module.Run('x').start()
            b = runs_module.Run('x').start()
        try:
            self.assertNotEqual(a.path, b.path)
            self.assertTrue(Path(a.output).is_dir() and Path(b.output).is_dir())
            self.assertTrue(runs_module.RUN_RE.match(a.name))
            self.assertTrue(runs_module.RUN_RE.match(b.name))  # the suffixed name too
        finally:
            b.finish(0)
            a.finish(0)

    def test_caller_is_sanitised_and_written_in_the_first_log_line(self):
        self.assertEqual(runs_module.sanitize_caller('my tool/../x!'), 'my_tool____x')
        self.assertEqual(runs_module.sanitize_caller('a b'), 'a_b')
        self.assertEqual(runs_module.sanitize_caller('///'), 'bulk')
        self.assertEqual(runs_module.sanitize_caller(None), 'bulk')
        run = runs_module.Run('we ird/name').start()
        run.finish(0)
        self.assertTrue(run.name.startswith('we_ird_name_'))
        self.assertRegex(run.name, runs_module.RUN_RE)
        first = Path(run.log_path).read_text().splitlines()[0]
        self.assertIn('caller=we_ird_name', first)

    def test_run_dir_is_used_and_nothing_outside_it_is_touched(self):
        owned = Path(self.tmp.name) / 'mine'
        old = self.old_folder('x_20200101-000000_1', days=30)
        run = runs_module.Run('x', run_dir=str(owned)).start()
        run.finish(0)
        self.assertTrue((owned / 'output').is_dir())
        self.assertTrue((owned / 'run.log').is_file())
        self.assertTrue(old.exists())                          # no pruning
        self.assertFalse(Path(self.root, 'index.log').exists())  # no index outside it
        self.assertEqual(len((owned / 'index.log').read_text().splitlines()), 1)
        self.assertFalse((owned / 'running').exists())

    def test_marker_exists_during_the_run_and_is_gone_after(self):
        run = runs_module.Run('x').start()
        marker = Path(run.path, 'running')
        self.assertIn('pid=%s' % os.getpid(), marker.read_text())
        run.finish(0)
        self.assertFalse(marker.exists())

    def test_marker_removed_and_error_logged_when_the_run_raises(self):
        class Boom(main_module.Bulk):
            def run(self):
                self.args()
                raise RuntimeError('boom')

        with patch.object(main_module, 'Bulk', Boom), redirect_stdout(io.StringIO()):
            code, path = main_module.execute(
                ['-m', 'all', '-c', 'x', '-ne', '--run-dir', str(Path(self.tmp.name, 'r'))],
                caller='tester')
        self.assertEqual(code, 1)
        self.assertFalse(Path(path, 'running').exists())
        self.assertIn('boom', Path(path, 'run.log').read_text())
        self.assertEqual(self.handlers(), [])

    def test_cli_caller_and_library_caller(self):
        class Quiet(main_module.Bulk):
            def run(self):
                self.args()

        with patch.object(main_module, 'Bulk', Quiet), redirect_stdout(io.StringIO()):
            _, lib = main_module.execute(['-m', 'all', '-c', 'x', '-ne'], caller='from-lib')
            _, cli = main_module.execute(['-m', 'all', '-c', 'x', '-ne', '--caller', 'from-cli'],
                                         caller='from-lib')
            _, default = main_module.execute(['-m', 'all', '-c', 'x', '-ne'])
        self.assertTrue(os.path.basename(lib).startswith('from-lib_'))
        self.assertTrue(os.path.basename(cli).startswith('from-cli_'))
        self.assertTrue(os.path.basename(default).startswith('bulk_'))
        self.assertEqual(os.path.dirname(lib), self.root)

    def test_index_line_is_appended(self):
        a = runs_module.Run('one').start()
        a.finish(0)
        b = runs_module.Run('two').start()
        b.finish(2)
        lines = Path(self.root, 'index.log').read_text().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIn('caller=one', lines[0])
        self.assertIn('run=' + a.name, lines[0])
        self.assertIn('pid=%s' % os.getpid(), lines[0])
        self.assertIn('result=ok exit=0', lines[0])
        self.assertIn('result=partial exit=2', lines[1])
        self.assertRegex(lines[1], r'duration=\d+\.\ds$')

    def test_index_failure_does_not_fail_the_run(self):
        run = runs_module.Run('x').start()
        with patch.object(runs_module.os, 'open', side_effect=OSError('full')):
            run.finish(0)
        self.assertFalse(Path(run.path, 'running').exists())
        self.assertEqual(self.handlers(), [])


class RunDirGuardTests(RunsHarness):
    class Cleaning(main_module.Bulk):
        def run(self):
            self.args()
            self.createdir()
            self.cleanup()

    def go(self, folder):
        argv = ['-m', 'all', '-c', 'x', '-ne', '--run-dir', str(folder)]
        with patch.object(main_module, 'Bulk', self.Cleaning), \
             redirect_stdout(io.StringIO()), patch.object(sys, 'stderr', io.StringIO()) as err:
            try:
                return main_module.execute(argv)[0], err.getvalue()
            except SystemExit as exc:
                return exc.code, err.getvalue()

    def test_unrelated_non_empty_output_is_refused_and_nothing_is_deleted(self):
        folder = Path(self.tmp.name, 'home')
        (folder / 'output' / 'sub').mkdir(parents=True)
        precious = folder / 'output' / 'sub' / 'precious.txt'
        precious.write_text('keep')
        code, err = self.go(folder)
        self.assertNotEqual(code, 0)
        self.assertIn('refusing --run-dir', err)
        self.assertEqual(precious.read_text(), 'keep')
        self.assertFalse((folder / 'run.log').exists())     # nothing was written into it
        self.assertFalse((folder / 'running').exists())
        self.assertEqual(self.handlers(), [])

    def test_a_run_log_that_is_not_bulks_does_not_satisfy_the_check(self):
        folder = Path(self.tmp.name, 'home')
        (folder / 'output').mkdir(parents=True)
        (folder / 'output' / 'a.txt').write_text('keep')
        (folder / 'run.log').write_text('somebody else\n')
        code, _ = self.go(folder)
        self.assertNotEqual(code, 0)
        self.assertTrue((folder / 'output' / 'a.txt').exists())

    def test_previous_bulk_run_folder_is_emptied_and_the_run_proceeds(self):
        folder = Path(self.tmp.name, 'prev')
        first = runs_module.Run('x', run_dir=str(folder)).start()
        first.finish(0)
        (folder / 'output' / 'mail').mkdir()
        (folder / 'output' / 'mail' / 'old.zip').write_text('x')
        (folder / 'output' / 'stdout.json').write_text('{}')
        code, _ = self.go(folder)
        self.assertEqual(code, 0)
        self.assertEqual(list((folder / 'output').iterdir()), [])
        self.assertEqual(len((folder / 'index.log').read_text().splitlines()), 2)

    def test_previous_run_recognised_by_index_log_alone(self):
        folder = Path(self.tmp.name, 'prev')
        (folder / 'output').mkdir(parents=True)
        (folder / 'output' / 'a.txt').write_text('x')
        (folder / 'index.log').write_text(
            '2026-01-01 00:00:00 caller=x pid=1 run=r result=ok exit=0 duration=1.0s\n')
        self.assertEqual(self.go(folder)[0], 0)
        self.assertFalse((folder / 'output' / 'a.txt').exists())

    def test_empty_or_missing_output_proceeds(self):
        empty = Path(self.tmp.name, 'empty')
        (empty / 'output').mkdir(parents=True)
        (empty / 'other.txt').write_text('mine')
        missing = Path(self.tmp.name, 'missing')
        missing.mkdir()
        absent = Path(self.tmp.name, 'absent')
        for folder in (empty, missing, absent):
            self.assertEqual(self.go(folder)[0], 0)
            self.assertTrue((folder / 'output').is_dir())
        self.assertEqual((empty / 'other.txt').read_text(), 'mine')


class UsageErrorTests(RunsHarness):
    def fail(self, argv):
        with patch.object(sys, 'stderr', io.StringIO()), redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                main_module.execute(argv)
        return ctx.exception.code

    def test_usage_errors_and_help_leave_no_run_folder(self):
        self.assertEqual(self.fail(['-m', 'not-an-ip', '-c', 'x']), 2)
        self.assertEqual(self.fail(['-m', 'all']), 2)             # no work
        self.assertEqual(self.fail(['-m', 'all', '-c', 'x', '-i', 'nope.json']), 2)
        self.assertEqual(self.fail(['--bogus']), 2)               # argparse's own error
        self.assertEqual(self.fail(['-h']), 0)
        self.assertFalse(os.path.exists(self.root))               # not even runs_root
        owned = Path(self.tmp.name, 'mine')
        self.fail(['-m', 'all', '--run-dir', str(owned)])
        self.assertFalse(owned.exists())
        self.assertEqual(self.handlers(), [])

    def test_auto_run_folders_are_private(self):
        run = runs_module.Run('x').start()
        run.finish(0)
        if os.name == 'posix':
            self.assertEqual(os.stat(self.root).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(run.path).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(run.output).st_mode & 0o777, 0o700)
        self.assertTrue(Path(run.output).is_dir())


class PruneTests(RunsHarness):
    def test_old_removed_recent_kept_other_names_ignored(self):
        old = self.old_folder('x_20200101-000000_1', days=10)
        new = self.old_folder('x_20260101-000000_2', days=1)
        other = self.old_folder('not_a_run_folder', days=100)
        stray = Path(self.root, 'x_20200101-000000_3')   # a file named like a run folder
        stray.write_text('x')
        index = Path(self.root, 'index.log')
        index.write_text('line\n')
        runs_module.Run('y').start().finish(0)             # prunes on start
        self.assertFalse(old.exists())
        self.assertTrue(new.exists())
        self.assertTrue(other.exists())
        self.assertTrue(stray.exists())
        self.assertTrue(index.read_text().startswith('line\n'))  # index.log is never trimmed

    def test_fresh_marker_keeps_an_old_folder_and_a_stale_one_does_not(self):
        live = self.old_folder('x_20200101-000000_1', days=10, marker_days=0.5)
        dead = self.old_folder('x_20200101-000000_2', days=10, marker_days=3)
        removed = runs_module.prune(self.root, 7, 2)
        self.assertTrue(live.exists())
        self.assertFalse(dead.exists())
        self.assertEqual(removed, [str(dead)])

    def test_pruning_can_be_disabled(self):
        old = self.old_folder('x_20200101-000000_1', days=100)
        for days in (0, None):
            self.assertEqual(runs_module.prune(self.root, days, 2), [])
        with patch.object(runs_module.config, 'run_retention_days', None):
            runs_module.Run('y').start().finish(0)
        self.assertTrue(old.exists())

    def test_a_failing_delete_does_not_stop_the_rest(self):
        first = self.old_folder('x_20200101-000000_1', days=10)
        second = self.old_folder('x_20200101-000000_2', days=10)
        real = shutil.rmtree

        def flaky(path, *a, **kw):
            if path.endswith('_1'):
                raise OSError('in use')
            return real(path, *a, **kw)

        with patch.object(runs_module.shutil, 'rmtree', flaky):
            removed = runs_module.prune(self.root, 7, 2)
        self.assertTrue(first.exists())
        self.assertFalse(second.exists())
        self.assertEqual(len(removed), 1)

    def test_a_symlink_named_like_a_run_folder_is_skipped(self):
        target = Path(self.tmp.name, 'elsewhere')
        target.mkdir()
        (target / 'keep.txt').write_text('x')
        stamp = time.time() - 100 * 86400
        os.utime(str(target), (stamp, stamp))
        Path(self.root).mkdir(parents=True)
        link = Path(self.root, 'x_20200101-000000_1')
        try:
            os.symlink(str(target), str(link))
        except (OSError, NotImplementedError, AttributeError):
            self.skipTest('symlinks cannot be created here')
        self.assertEqual(runs_module.prune(self.root, 7, 2), [])
        self.assertTrue(link.is_symlink())
        self.assertTrue((target / 'keep.txt').exists())

    def test_no_stale_marker_days_means_a_zero_grace_period(self):
        # stale_marker_days None / 0: a marked folder past retention goes as soon as its
        # marker is older than the moment of the check
        fresh = self.old_folder('x_20200101-000000_1', days=10, marker_days=-1)  # future marker
        gone = self.old_folder('x_20200101-000000_2', days=10, marker_days=0.5)
        self.assertEqual(runs_module.prune(self.root, 7, None), [str(gone)])
        self.assertTrue(fresh.exists())


class RunLogTests(RunsHarness):
    def test_handlers_are_removed_and_runs_do_not_share_a_log(self):
        before = self.handlers()
        a = runs_module.Run('a').start()
        funcs_module.logger.info('first-run-record')
        a.finish(0)
        self.assertEqual(self.handlers(), before)
        b = runs_module.Run('b').start()
        funcs_module.logger.info('second-run-record')
        b.finish(0)
        self.assertEqual(self.handlers(), before)
        first, second = Path(a.log_path).read_text(), Path(b.log_path).read_text()
        self.assertIn('first-run-record', first)
        self.assertNotIn('second-run-record', first)
        self.assertIn('second-run-record', second)
        self.assertNotIn('first-run-record', second)

    def test_threads_of_two_overlapping_runs_log_to_their_own_file(self):
        results = {}
        barrier = threading.Barrier(2)

        def work(name):
            run = runs_module.Run(name).start()
            bulk = Funcs()
            bulk.runid = run.run_id
            barrier.wait()                       # both runs are open at once
            bulk.mp(lambda n: funcs_module.logger.info('from-%s', name), [1, 2, 3])
            funcs_module.logger.info('main-%s', name)
            run.finish(0)
            results[name] = Path(run.log_path).read_text()

        threads = [threading.Thread(target=work, args=(n,)) for n in ('ra', 'rb')]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        for mine, other in (('ra', 'rb'), ('rb', 'ra')):
            self.assertEqual(results[mine].count('from-' + mine), 3)
            self.assertIn('main-' + mine, results[mine])
            self.assertNotIn('from-' + other, results[mine])
            self.assertNotIn('main-' + other, results[mine])
        self.assertEqual(self.handlers(), [])



class FakeDav:
    """A tiny nginx WebDAV stand-in: PUT / DELETE (folders recursively) / GET folder as
    nginx autoindex JSON, bearer token checked. files: {path: (bytes, mtime)}."""

    def __init__(self, token='tok', prefix='/bulk-upload/'):
        self.files, self.token, self.log = {}, token, []
        dav = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _empty(self, status):
                self.send_response(status)
                self.send_header('Content-Length', '0')
                self.end_headers()

            def _auth(self):
                dav.log.append((self.command, self.path))
                if self.headers.get('Authorization') != f'Bearer {dav.token}':
                    self._empty(401)
                    return False
                return True

            def do_PUT(self):
                data = self.rfile.read(int(self.headers['Content-Length']))
                if self._auth():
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
    RUN = 'bulk_20261116-101500_4242'

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dav = FakeDav()
        self.stack = ExitStack()
        self.stack.enter_context(output_dir(self.tmp.name))
        for name, value in (('upload_url', self.dav.url), ('upload_token', 'tok'),
                            ('upload_mirrors', []), ('upload_retries', 0), ('upload_keep_days', 7)):
            self.stack.enter_context(patch(f'config.{name}', value, create=True))
        self.stack.enter_context(patch('upload.socket.gethostname', return_value='MDM1.example.com'))

    def tearDown(self):
        self.stack.close()
        self.dav.close()
        self.tmp.cleanup()

    def bulk(self, caller='bulk', owned=False):
        b = ReportHarness()
        b.upload_on = True
        b.runctx = SimpleNamespace(name=self.RUN, caller=caller, owned=owned)
        return b

    def test_command_run_uploads_report_pdf_zip_and_summary_last(self):
        b = self.bulk()
        b.writefiles()
        self.assertTrue(b.uploaded)
        puts = [p for m, p in self.dav.log if m == 'PUT']
        base = f'/bulk-upload/MDM1/{self.RUN}/'
        self.assertEqual(puts[:3], [base + 'report.html', base + 'bulk.pdf', base + b.archive.name])
        self.assertEqual(puts[-1], base + 'summary.json')
        summary = json.loads(self.dav.files[base + 'summary.json'][0])
        self.assertEqual(summary['run'], self.RUN)
        self.assertEqual(summary['command'], 'uptime')
        self.assertEqual(summary['counts']['Gateways'], 2)
        self.assertEqual([g['status'] for g in summary['gateways']], ['ok', '[output] : Timeout'])
        self.assertEqual(summary['failures'], [{'gateway': 'gw2', 'reason': '[output] : Timeout : gw2'}])
        self.assertEqual(sorted(f['name'] for f in summary['files']),
                         sorted(['report.html', 'bulk.pdf', b.archive.name]))

    def test_sub_label_names_the_run_folder_and_goes_in_the_summary(self):
        b = self.bulk()
        b.label = 'pre-upgrade / hotfix check'
        b.writefiles()
        base = f'/bulk-upload/MDM1/{self.RUN}_pre-upgrade-hotfix-check/'
        self.assertIn(base + 'summary.json', self.dav.files)
        summary = json.loads(self.dav.files[base + 'summary.json'][0])
        self.assertEqual(summary['label'], 'pre-upgrade / hotfix check')
        self.assertEqual(summary['run'], f'{self.RUN}_pre-upgrade-hotfix-check')

    def test_old_run_folders_are_deleted(self):
        old, new = time.time() - 8 * 86400, time.time() - 6 * 86400
        self.dav.files['/bulk-upload/MDM1/bulk_old/summary.json'] = (b'{}', old)
        self.dav.files['/bulk-upload/MDM1/bulk_old/report.html'] = (b'x', old)
        self.dav.files['/bulk-upload/MDM1/bulk_recent/summary.json'] = (b'{}', new)
        self.dav.files['/bulk-upload/MDM2/bulk_old/summary.json'] = (b'{}', old)
        self.dav.files['/bulk-upload/MDM3/bulk_recent/summary.json'] = (b'{}', new)
        b = self.bulk()
        msg = b.upload_results()
        # MDM2 stopped uploading: its old run goes, then its empty folder; MDM3's recent run stays
        self.assertIn('deleted 3 older than 7 day(s): bulk_old MDM2/bulk_old MDM2/', msg)
        self.assertIn(('DELETE', '/bulk-upload/MDM1/bulk_old/'), self.dav.log)
        self.assertFalse(any(p.startswith('/bulk-upload/MDM1/bulk_old/') for p in self.dav.files))
        self.assertIn('/bulk-upload/MDM1/bulk_recent/summary.json', self.dav.files)
        self.assertIn(('DELETE', '/bulk-upload/MDM2/'), self.dav.log)
        self.assertFalse(any(p.startswith('/bulk-upload/MDM2/') for p in self.dav.files))
        self.assertIn('/bulk-upload/MDM3/bulk_recent/summary.json', self.dav.files)

    def test_move_run_uploads_nothing(self):
        b = self.bulk()
        b.command, b.mv, b.remote = None, '/tmp/x.sh', '/tmp/x.sh'
        self.assertIn('nothing to upload', b.upload_results())
        self.assertEqual(self.dav.log, [])

    def test_run_started_by_another_tool_uploads_nothing(self):
        for b in (self.bulk(caller='other_tool'), self.bulk(owned=True)):
            self.assertIn('off: called by', b.upload_results())
        self.assertEqual(self.dav.log, [])

    def test_failed_upload_is_logged_and_flagged(self):
        b = self.bulk()
        with patch('config.upload_token', 'wrong', create=True):
            b.writefiles()
        self.assertFalse(b.uploaded)
        # the Summary still goes, and says the files stayed on the management server
        summary, = mail_module.ProgressSMTP.sent
        text = summary.get_body(('plain',)).get_content()
        self.assertIn('Files can be found in ', text)
        self.assertIn('on the management server (the upload to nginx failed, see run.log).', text)

    def test_summary_is_sent_after_the_upload_and_links_the_run_page(self):
        b = self.bulk()
        b.writefiles()
        page = self.dav.url.replace('/bulk-upload/', '/bulk/') + f'#MDM1/{self.RUN}'
        self.assertEqual(b.upload_pages, (page,))
        summary, = mail_module.ProgressSMTP.sent       # one mail: the Summary
        self.assertEqual(summary['Subject'], 'test subject | Summary')
        self.assertEqual([a.get_filename() for a in summary.iter_attachments()], ['bulk.pdf'])
        text = summary.get_body(('plain',)).get_content()
        html = summary.get_body(('html',)).get_content()
        self.assertIn(f'Files can be found at {page}.', text)
        # one upload target: the link reads bulk, no host after it
        self.assertIn(f'Files can be found at <a href="{page}" style="{mail_module.LINK}">bulk</a>.', html)
        # everything was on nginx before the mail went
        self.assertIn(f'/bulk-upload/MDM1/{self.RUN}/summary.json', self.dav.files)

    def test_links_read_the_page_name_and_name_the_host_when_there_are_two(self):
        urls = ['https://reports.example.com/bulk/#MDM1/r_1', 'https://mirror.example.net/bulk/#MDM1/r_1']
        text, html = mail_module.links('Files can be found at ', urls, '.')
        self.assertEqual(text, f'Files can be found at {urls[0]} and {urls[1]}.')
        self.assertEqual(html, f'Files can be found at <a href="{urls[0]}" style="{mail_module.LINK}">bulk</a> '
                               f'(reports.example.com) and <a href="{urls[1]}" style="{mail_module.LINK}">bulk</a> '
                               '(mirror.example.net).')

    def test_page_url_is_the_bulk_page_of_the_run(self):
        self.assertEqual(upload_module.page_url('https://reports.example.com/bulk-upload/', 'MDM1', 'r_1'),
                         'https://reports.example.com/bulk/#MDM1/r_1')
        self.assertEqual(upload_module.page_url('https://h/x/', 'MDM1', 'r_1'), 'https://h/x/MDM1/r_1/')
        self.assertEqual(self.dav.files, {})

    def test_failed_mail_still_uploads_then_fails_the_run(self):
        b = self.bulk()
        smtp = type('Server', (FakeSMTP,), {'sent': [], 'replies': [OSError('down'), OSError('down')]})
        with patch.object(mail_module, 'ProgressSMTP', smtp), self.assertRaises(RuntimeError):
            b.writefiles()
        self.assertTrue(any(p.endswith('/summary.json') for p in self.dav.files))

    def test_failed_upload_makes_exit_code_2(self):
        fake = SimpleNamespace(failures={}, gwcount=1, stdout={'gw': 'x'}, run=lambda: None,
                               uploaded=False, upload_on=True)
        with patch.object(main_module, 'Bulk', return_value=fake):
            self.assertEqual(main_module.main(), 2)


class UploadArgumentTests(unittest.TestCase):
    def parse(self, argv, url='https://dash/bulk-upload/', token='t'):
        with tempfile.TemporaryDirectory() as directory, \
                patch('config.upload_url', url, create=True), \
                patch('config.upload_token', token, create=True):
            return ArgumentTests.parse(self, argv, directory)

    def test_upload_on_by_default(self):
        self.assertTrue(self.parse(['-m', 'all', '-c', 'uptime']).upload_on)

    def test_no_upload_flag(self):
        parsed = self.parse(['-m', 'all', '-c', 'uptime', '-nu'])
        self.assertFalse(parsed.upload_on)
        self.assertTrue(parsed.no_upload)

    def test_off_without_url(self):
        self.assertFalse(self.parse(['-m', 'all', '-c', 'uptime'], url='').upload_on)

    def test_url_needs_token(self):
        with self.assertRaises(SystemExit), patch('sys.stderr'):
            self.parse(['-m', 'all', '-c', 'uptime'], token='')

if __name__ == "__main__":
    unittest.main()
