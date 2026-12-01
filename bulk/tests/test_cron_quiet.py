"""Running from cron: no CP.sh prefix, no output redirect, no dependence on the working directory.

    python -m unittest discover -s tests -v      (from the bulk folder)
"""
import logging
import os
import re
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

import funcs as funcs_module                      # noqa: E402
import bulk as main_module                     # noqa: E402
import mail as mail_module                        # noqa: E402
from funcs import (LogStream, is_interactive, log_uncaught, logger,  # noqa: E402
                   quiet_output)
from version import BUILD                         # noqa: E402


class ListHandler(logging.Handler):
    """Collects the formatted messages of the shared logger."""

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


class CpEnvironmentTests(unittest.TestCase):
    """A: every command sources CP.sh itself, so cron's bare environment is enough."""

    def test_every_command_starts_with_the_cp_profile(self):
        self.assertEqual(funcs_module.cpprofile, 'source /etc/profile.d/CP.sh')
        self.assertTrue(funcs_module.Funcs._script('x').startswith('source /etc/profile.d/CP.sh\n'))

    def test_no_python_level_read_of_check_point_variables(self):
        # the one environment read is bulk's own switch for a calling tool (CALLER_ENV)
        allowed = 'os.environ.get(CALLER_ENV)'
        for path in PROJECT.glob('*.py'):
            text = path.read_text(encoding='utf-8').replace(allowed, '')
            self.assertNotIn('os.environ', text, path.name)
            self.assertNotIn('os.system', text, path.name)

    def test_the_only_subprocess_calls_go_through_bash_with_the_profile(self):
        for path in PROJECT.glob('*.py'):
            if path.name == 'funcs.py':
                continue
            self.assertNotIn('subprocess.run', path.read_text(encoding='utf-8'), path.name)
            self.assertNotIn('Popen', path.read_text(encoding='utf-8'), path.name)


class ChildStderrTests(CaptureLogger):
    def run_with(self, stderr, returncode=0):
        done = SimpleNamespace(returncode=returncode, stdout='out\n', stderr=stderr)
        with patch.object(funcs_module.subprocess, 'run', return_value=done):
            return funcs_module.Funcs().runcmd('cprid_util x', check=False)

    def test_stderr_of_a_successful_child_is_logged(self):
        self.run_with('warning: something odd\n')
        self.assertTrue(any('stderr of' in m and 'something odd' in m
                            for m in self.handler.messages()))

    def test_no_stderr_no_line(self):
        self.run_with('')
        self.assertFalse(any('stderr of' in m for m in self.handler.messages()))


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

    def test_blank_lines_and_bytes(self):
        stream = LogStream(logger, logging.INFO, '[stdout]')
        stream.write('\n  \n')
        stream.write(b'caf\xc3\xa9\n')
        self.assertEqual(self.handler.messages(), ['[stdout] caf\xe9'])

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
        sys.stderr.write('usage: bulk.py\n')
        self.assertIn('[stdout] Monitor progress in separate session', self.handler.messages())
        self.assertIn((logging.ERROR, '[stderr] usage: bulk.py'), self.handler.records)

    def test_descriptors_1_and_2_are_pointed_at_the_log(self):
        dup2 = self.quiet()
        self.assertEqual([c[0][1] for c in dup2.call_args_list], [1, 2])

    def test_info_request_keeps_stdout(self):
        before = sys.stdout
        dup2 = self.quiet(info_request=True)
        self.assertIs(sys.stdout, before)
        self.assertIsInstance(sys.stderr, LogStream)
        self.assertEqual([c[0][1] for c in dup2.call_args_list], [2])

    def test_uncaught_exception_is_one_critical_record(self):
        self.quiet()
        self.assertIs(sys.excepthook, log_uncaught)
        try:
            raise RuntimeError('boom')
        except RuntimeError:
            log_uncaught(*sys.exc_info())
        self.assertEqual(self.handler.records[-1], (logging.CRITICAL, '[uncaught]'))


class QuietLogTests(unittest.TestCase):
    def test_the_log_is_emptied_once_the_run_starts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'log.log')
            Path(path).write_text('earlier run\n')
            with patch.object(funcs_module, 'logfile', path):
                funcs_module.setup_quiet_log(truncate=False)
                try:
                    self.assertIn('earlier run', Path(path).read_text())   # attached, not emptied
                    funcs_module.restart_quiet_log()
                    self.assertEqual(Path(path).read_text(), '')
                finally:
                    for handler in [h for h in logger.handlers if getattr(h, '_quiet_log', False)]:
                        logger.removeHandler(handler)
                        handler.close()


class CliTests(unittest.TestCase):
    def run_cli(self, argv, interactive):
        with patch.object(sys, 'argv', ['bulk.py'] + argv), \
             patch.object(main_module, 'is_interactive', return_value=interactive), \
             patch.object(main_module, 'setup_quiet_log') as setup, \
             patch.object(main_module, 'quiet_output') as quiet, \
             patch.object(main_module, 'main', return_value=2):
            code = main_module.cli()
        return code, setup, quiet

    def test_from_a_terminal_nothing_is_redirected(self):
        code, setup, quiet = self.run_cli(['-m', 'all'], interactive=True)
        self.assertEqual(code, 2)
        quiet.assert_not_called()
        setup.assert_not_called()

    def test_from_cron_output_is_quiet_and_the_exit_code_is_kept(self):
        code, setup, quiet = self.run_cli(['-m', 'all', '-ne'], interactive=False)
        self.assertEqual(code, 2)
        quiet.assert_called_once_with(info_request=False)
        # never truncated here: args() empties log.log once the command line is good
        setup.assert_called_with(debug=False, truncate=False)

    def test_a_calling_tool_keeps_its_pipe(self):
        with patch.dict(os.environ, {main_module.CALLER_ENV: '1'}):
            code, setup, quiet = self.run_cli(['-m', 'all'], interactive=False)
        self.assertEqual(code, 2)
        quiet.assert_not_called()
        setup.assert_not_called()

    def test_version_and_help_keep_stdout_and_append_to_the_log(self):
        for flag in ('-V', '--version', '-h', '--help'):
            _, setup, quiet = self.run_cli([flag], interactive=False)
            quiet.assert_called_once_with(info_request=True)
            setup.assert_called_with(debug=False, truncate=False)


class BuildTests(unittest.TestCase):
    def test_build_is_eight_hex_digits(self):
        self.assertRegex(BUILD, r'^[0-9a-f]{8}$')

    def test_build_is_in_the_mail_body_and_the_pdf_footer(self):
        class Harness(mail_module.Mail):
            subject = 'S'
            sms = False
            targetdomain = 'all'
            inventory = {}
            failures = {}
            stdout = {}
            cprid = {}
            failed = {}
            command = None
            mv = None
            exc = False
            invfiles = []
            remote = None
            started = 0.0

        h = Harness()
        text, html = h._report('S', capped=True)
        self.assertIn(f'Build: {BUILD}', text)
        self.assertIn(f'Build: {BUILD}</p>', html)
        self.assertFalse(hasattr(h, '_output_bodies'))   # one mail only: no Output mail


def copy_project(dest):
    """The deployed files only: *.py at the top, as on the server."""
    for source in PROJECT.glob('*.py'):
        shutil.copy(source, Path(dest, source.name))


class FromAnotherDirectoryTests(unittest.TestCase):
    """The script in one directory, started from another with no terminal: everything
    lands beside the script and nothing reaches stdout / stderr. A copy of the project,
    so the real log.log is not touched. Only runs that stop at argument parsing."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.project = Path(self.root, 'project')
        self.elsewhere = Path(self.root, 'elsewhere')
        self.project.mkdir()
        self.elsewhere.mkdir()
        copy_project(self.project)
        self.script = str(self.project / 'bulk.py')

    def start(self, *argv):
        return subprocess.run([sys.executable, self.script, *argv], cwd=str(self.elsewhere),
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, timeout=120)

    def log(self):
        return Path(self.project, 'log.log').read_text(encoding='utf-8')

    def test_bad_flag_is_silent_exits_2_and_is_in_the_log(self):
        r = self.start('--bogus')
        self.assertEqual((r.returncode, r.stdout, r.stderr), (2, '', ''))
        log = self.log()
        self.assertIn('[stderr] usage:', log)
        self.assertIn('error:', log)
        self.assertEqual(os.listdir(self.elsewhere), [])
        self.assertFalse(Path(self.project, 'runs').exists())

    def test_a_usage_error_is_appended_and_never_wipes_the_log(self):
        # a bad start must not wipe the log of a run that is still going
        Path(self.project, 'log.log').write_text('earlier run\n')
        self.start('--bogus')
        log = self.log()
        self.assertTrue(log.startswith('earlier run\n'))
        self.assertIn('[stderr] usage:', log)

    def test_version_still_prints_and_appends_to_the_log(self):
        Path(self.project, 'log.log').write_text('earlier run\n')
        r = self.start('-V')
        self.assertEqual(r.returncode, 0)
        self.assertRegex(r.stdout, r'^bulk build [0-9a-f]{8}\n$')
        self.assertEqual(r.stderr, '')
        self.assertTrue(self.log().startswith('earlier run\n'))   # appended to, not replaced

    def test_help_still_prints(self):
        r = self.start('-h')
        self.assertEqual(r.returncode, 0)
        self.assertIn('[Cron]', r.stdout)
        self.assertEqual(r.stderr, '')


if __name__ == '__main__':
    unittest.main()
