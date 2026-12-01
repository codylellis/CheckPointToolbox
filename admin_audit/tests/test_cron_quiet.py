"""Running from cron: no CP.sh prefix, no run.out, no dependence on the working directory.

    python -m unittest discover -s tests -v      (from projects/admin_audit)
"""
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT))

import admin_audit as main_module                 # noqa: E402
import funcs as funcs_module                      # noqa: E402
import report_html                                # noqa: E402
from funcs import (LogStream, is_interactive, log_uncaught, logger,  # noqa: E402
                   quiet_output)
from version import BUILD                         # noqa: E402


class ListHandler(logging.Handler):
    """Collects the messages of the shared logger."""

    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append((record.levelno, record.getMessage()))

    def messages(self):
        return [m for _, m in self.records]


class CaptureLogger(unittest.TestCase):
    def setUp(self):
        self.handler = ListHandler()
        self.old_level = logger.level
        logger.setLevel(logging.DEBUG)
        logger.addHandler(self.handler)
        self.addCleanup(logger.removeHandler, self.handler)
        self.addCleanup(logger.setLevel, self.old_level)


class BuildTests(unittest.TestCase):
    def test_build_is_eight_hex_digits(self):
        self.assertRegex(BUILD, r'^[0-9a-f]{8}$')

    def test_html_shows_the_build(self):
        page = report_html._page(['<tr><td>x</td></tr>'], 600)
        self.assertIn(f'Build: {BUILD}', page)


class CpEnvironmentTests(unittest.TestCase):
    """A: every command sources CP.sh itself, so cron's bare environment is enough."""

    def test_every_command_starts_with_the_cp_profile(self):
        self.assertEqual(funcs_module.cpprofile, 'source /etc/profile.d/CP.sh')
        done = SimpleNamespace(returncode=0, stdout='ok\n', stderr='')
        with patch.object(funcs_module.subprocess, 'run', return_value=done) as run:
            funcs_module.Funcs().runcmd('echo ok')
        argv = run.call_args[0][0]
        self.assertEqual(argv[:2], ['/bin/bash', '-c'])
        self.assertTrue(argv[2].startswith('source /etc/profile.d/CP.sh\n'))
        self.assertNotIn('env', run.call_args[1])   # the caller's environment, plus the profile

    def test_no_other_way_to_start_a_process_or_read_the_environment(self):
        for path in PROJECT.glob('*.py'):
            if path.name == 'funcs.py':
                continue
            text = path.read_text(encoding='utf-8')
            for word in ('os.system', 'Popen', 'subprocess.run', 'os.environ', 'getenv'):
                self.assertNotIn(word, text, f'{word} in {path.name}')


class StderrOfChildrenTests(CaptureLogger):
    def run_with(self, stderr, **kwargs):
        done = SimpleNamespace(returncode=0, stdout='out\n', stderr=stderr)
        with patch.object(funcs_module.subprocess, 'run', return_value=done):
            return funcs_module.Funcs().runcmd('mgmt_cli show x', **kwargs)

    def test_stderr_of_a_successful_child_is_logged(self):
        self.run_with('warning: something odd\n')
        self.assertTrue(any('stderr of' in m and 'something odd' in m
                            for m in self.handler.messages()))

    def test_no_stderr_no_line(self):
        self.run_with('')
        self.assertFalse(any('stderr of' in m for m in self.handler.messages()))

    def test_each_call_logs_its_duration(self):
        self.run_with('')
        self.assertTrue(any(m.startswith('[runcmd] rc=0 bytes=4 secs=') for m in self.handler.messages()))

    def test_a_timeout_is_logged_and_raised(self):
        with patch.object(funcs_module.subprocess, 'run',
                          side_effect=subprocess.TimeoutExpired('bash', 120)), \
             self.assertRaises(subprocess.TimeoutExpired):
            funcs_module.Funcs().runcmd('mgmt_cli show logs')
        self.assertIn('[runcmd] timed out after 120s', self.handler.messages())

    def test_the_session_id_is_masked(self):
        self.run_with('bad sid SECRET123\n', secret='SECRET123')
        self.assertFalse(any('SECRET123' in m for n, m in self.handler.records
                             if n >= logging.INFO))


class InteractiveTests(unittest.TestCase):
    def test_a_terminal_is_interactive(self):
        with patch.object(sys, 'stdout', SimpleNamespace(isatty=lambda: True)):
            self.assertTrue(is_interactive())

    def test_a_pipe_or_file_is_not(self):
        with patch.object(sys, 'stdout', SimpleNamespace(isatty=lambda: False)):
            self.assertFalse(is_interactive())

    def test_no_stdout_at_all_is_not(self):
        with patch.object(sys, 'stdout', None):
            self.assertFalse(is_interactive())


class LogStreamTests(CaptureLogger):
    def test_complete_lines_are_logged_with_the_tag(self):
        stream = LogStream(logger, logging.ERROR, '[stderr]')
        stream.write('usage: x\nx: error: bad\n')
        self.assertEqual(self.handler.records,
                         [(logging.ERROR, '[stderr] usage: x'),
                          (logging.ERROR, '[stderr] x: error: bad')])

    def test_a_partial_line_waits_for_its_end_or_flush(self):
        stream = LogStream(logger, logging.INFO, '[stdout]')
        stream.write('Monitor ')
        self.assertEqual(self.handler.records, [])
        stream.write('progress\n')
        self.assertEqual(self.handler.messages(), ['[stdout] Monitor progress'])
        stream.write('tail')
        stream.flush()
        self.assertEqual(self.handler.messages()[-1], '[stdout] tail')

    def test_it_is_not_a_tty(self):
        self.assertFalse(LogStream(logger, logging.INFO, 't').isatty())


class QuietOutputTests(CaptureLogger):
    """quiet_output in this process, with the descriptors and hooks put back after."""

    def quiet(self, **kwargs):
        stack = [patch.object(sys, 'stdout', sys.stdout), patch.object(sys, 'stderr', sys.stderr),
                 patch.object(sys, 'excepthook', sys.excepthook),
                 patch.object(funcs_module.os, 'dup2')]
        for p in stack:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(logging.captureWarnings, False)
        self.addCleanup(lambda: logging.getLogger('py.warnings').handlers.clear())
        with patch.object(funcs_module, 'logfile', os.devnull):
            quiet_output(**kwargs)
        return funcs_module.os.dup2

    def test_stdout_and_stderr_go_to_the_log(self):
        self.quiet()
        print('Monitor progress in separate session')
        sys.stderr.write('usage: admin_audit.py\n')
        self.assertIn('[stdout] Monitor progress in separate session', self.handler.messages())
        self.assertIn((logging.ERROR, '[stderr] usage: admin_audit.py'), self.handler.records)

    def test_descriptors_1_and_2_are_pointed_at_the_log(self):
        dup2 = self.quiet()
        self.assertEqual([c[0][1] for c in dup2.call_args_list], [1, 2])

    def test_info_request_keeps_stdout(self):
        before = sys.stdout
        dup2 = self.quiet(info_request=True)
        self.assertIs(sys.stdout, before)
        self.assertIsInstance(sys.stderr, LogStream)
        self.assertEqual([c[0][1] for c in dup2.call_args_list], [2])

    def test_warnings_are_logged(self):
        import warnings
        self.quiet()
        warnings.warn('careful now', UserWarning)
        self.assertTrue(any('careful now' in m for m in self.handler.messages()))

    def test_uncaught_exception_is_one_critical_record(self):
        self.quiet()
        self.assertIs(sys.excepthook, log_uncaught)
        try:
            raise RuntimeError('boom')
        except RuntimeError:
            log_uncaught(*sys.exc_info())
        self.assertEqual(self.handler.records[-1], (logging.CRITICAL, '[uncaught]'))


class CliTests(unittest.TestCase):
    def run_cli(self, argv, interactive):
        with patch.object(sys, 'argv', ['admin_audit.py'] + argv), \
             patch.object(main_module, 'is_interactive', return_value=interactive), \
             patch.object(main_module, 'setup_logger') as setup, \
             patch.object(main_module, 'quiet_output') as quiet, \
             patch.object(main_module, 'main', return_value=2):
            code = main_module.cli()
        return code, setup, quiet

    def test_from_a_terminal_nothing_is_redirected(self):
        code, _, quiet = self.run_cli(['-x'], interactive=True)
        self.assertEqual(code, 2)
        quiet.assert_not_called()

    def test_from_cron_output_is_quiet_and_the_exit_code_is_kept(self):
        code, setup, quiet = self.run_cli(['-x'], interactive=False)
        self.assertEqual(code, 2)
        quiet.assert_called_once_with(info_request=False)
        # attached in append mode: the log is replaced only after the arguments parse
        setup.assert_called_with(truncate=False)

    def test_version_and_help_keep_stdout_and_append_to_the_log(self):
        for flag in ('-V', '--version', '-h', '--help'):
            _, setup, quiet = self.run_cli([flag], interactive=False)
            quiet.assert_called_once_with(info_request=True)
            setup.assert_called_with(truncate=False)


class FromAnotherDirectoryTests(unittest.TestCase):
    """The script in one directory, started from another with no terminal. A copy of the
    code only (no config_local.py), so the real log.log and output/ are not touched."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.project = Path(self.root, 'project')
        self.elsewhere = Path(self.root, 'elsewhere')
        self.project.mkdir()
        self.elsewhere.mkdir()
        for source in PROJECT.glob('*.py'):
            if source.name != 'config_local.py':
                shutil.copy(source, self.project / source.name)
        self.script = str(self.project / 'admin_audit.py')

    def start(self, *argv):
        return subprocess.run([sys.executable, self.script, *argv], cwd=str(self.elsewhere),
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, timeout=120)

    def log(self):
        return Path(self.project, 'log.log').read_text(encoding='utf-8')

    def test_bad_flag_is_silent_exits_2_and_is_appended_to_the_log(self):
        Path(self.project, 'log.log').write_text('run in progress\n')
        r = self.start('--bogus')
        self.assertEqual((r.returncode, r.stdout, r.stderr), (2, '', ''))
        log = self.log()
        self.assertTrue(log.startswith('run in progress\n'))   # the running run's log survives
        self.assertIn('unrecognized arguments: --bogus', log)
        self.assertIn('[stderr] usage:', log)
        self.assertGreater(log.index('[stderr] usage:'), len('run in progress\n'))   # appended
        self.assertEqual(list(self.elsewhere.iterdir()), [])

    def test_bad_value_is_silent_exits_2_and_is_appended(self):
        Path(self.project, 'log.log').write_text('run in progress\n')
        r = self.start('-D', '0')
        self.assertEqual((r.returncode, r.stdout, r.stderr), (2, '', ''))
        self.assertTrue(self.log().startswith('run in progress\n'))
        self.assertIn('--days must be more than 0', self.log())

    def test_a_normal_run_still_starts_a_fresh_log(self):
        Path(self.project, 'log.log').write_text('old marker\n')
        r = self.start('-ne', '-nu')    # no Check Point here: the login fails after the arguments parsed
        self.assertIn(r.returncode, (1, 2))
        self.assertEqual((r.stdout, r.stderr), ('', ''))
        log = self.log()
        self.assertNotIn('old marker', log)
        # the first line is this run's start line; the argument line and banner follow
        self.assertRegex(log.splitlines()[0], r'Start Time: .* build=[0-9a-f]{8}')
        self.assertIn('mode=', log.splitlines()[1])
        self.assertIn('[stdout] Monitor progress in separate session', log)
        self.assertIn('Total Run Time', log)

    def test_version_still_prints_and_appends_to_the_log(self):
        Path(self.project, 'log.log').write_text('earlier run\n')
        for flag in ('-V', '--version'):
            r = self.start(flag)
            self.assertEqual(r.returncode, 0)
            self.assertEqual(r.stdout, f'admin_audit build {BUILD}\n')
            self.assertEqual(r.stderr, '')
        self.assertTrue(self.log().startswith('earlier run\n'))

    def test_help_still_prints(self):
        r = self.start('-h')
        self.assertEqual(r.returncode, 0)
        self.assertIn('usage:', r.stdout)
        self.assertEqual(r.stderr, '')

    def test_stray_writes_and_exceptions_land_in_the_log(self):
        snippet = (
            'import os, sys, warnings\n'
            f'sys.path.insert(0, {str(self.project)!r})\n'
            'import funcs\n'
            'funcs.setup_logger()\n'
            'funcs.quiet_output()\n'
            'print("stray print")\n'
            'warnings.warn("careful now")\n'
            'os.write(2, b"raw child stderr\\n")\n'
            'os.write(1, b"raw child stdout\\n")\n'
            'raise RuntimeError("boom")\n')
        r = subprocess.run([sys.executable, '-c', snippet], cwd=str(self.elsewhere),
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, text=True, timeout=60)
        self.assertEqual(r.returncode, 1)
        self.assertEqual((r.stdout, r.stderr), ('', ''))
        log = self.log()
        for text in ('stray print', 'careful now', 'raw child stderr', 'raw child stdout',
                     'RuntimeError: boom', '[uncaught]'):
            self.assertIn(text, log)
        self.assertEqual(list(self.elsewhere.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
