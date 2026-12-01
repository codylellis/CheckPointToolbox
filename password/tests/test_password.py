"""Tests for the password scripts.

They run the real scripts with bash, with clish, cpopenssl, ssh, bulk.py and the other
Check Point commands replaced by small stubs on PATH, so they need only Python 3.7+ and
bash (Git Bash works on Windows; set BASH to pick a specific bash).

    cd password
    python -m unittest discover -s tests -v
"""

import base64
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPTS = ['update_password.sh', 'check_password.sh', 'bulk_check_password.sh']
BASH = os.environ.get('BASH_BIN') or shutil.which('bash')
PASSWORD = "n3w P@ss'w\"o$rd!"


def read(name):
    with open(os.path.join(ROOT, name), encoding='utf-8') as fh:
        return fh.read()


def write(path, text, mode=0o755):
    with open(path, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(text)
    os.chmod(path, mode)


def sh_single_quote(value):
    """The value as a bash single-quoted word ('...' with ' written as '\\'')."""
    return "'" + value.replace("'", "'\\''") + "'"


def bash_path(path):
    """A path that bash on this system understands (Git Bash wants /c/..., not C:\\...)."""
    if os.name != 'nt':
        return path
    out = subprocess.run([BASH, '-c', 'cygpath -u "$1"', '_', path],
                         capture_output=True, text=True)
    return out.stdout.strip() or path.replace('\\', '/')


@unittest.skipUnless(BASH, 'bash not found')
class ScriptCase(unittest.TestCase):
    """A temp folder with a stub bin/ that each test fills."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.bin = os.path.join(self.tmp, 'bin')
        os.mkdir(self.bin)
        self.calls = os.path.join(self.tmp, 'calls.txt')

    def stub(self, name, body):
        write(os.path.join(self.bin, name), '#!/bin/bash\n' + body + '\n')

    def recording_stub(self, name, body=''):
        # one line per call: name and arguments, tab separated
        self.stub(name, 'printf "%s" ' + name + ' >> "$CALLS"\n'
                        'for a in "$@"; do printf "\\t%s" "$a" >> "$CALLS"; done\n'
                        'printf "\\n" >> "$CALLS"\n' + body)

    def recorded(self):
        if not os.path.exists(self.calls):
            return []
        with open(self.calls, encoding='utf-8') as fh:
            return [line.rstrip('\n').split('\t') for line in fh]

    def copy_script(self, name, replace=()):
        text = read(name)
        for old, new in replace:
            self.assertIn(old, text)
            text = text.replace(old, new)
        path = os.path.join(self.tmp, name)
        write(path, text)
        return path

    def run_bash(self, args, stdin='', env=None):
        full = dict(os.environ)
        full['STUBS'] = bash_path(self.bin)
        full['CALLS'] = bash_path(self.calls)
        full.update(env or {})
        # stubs go first on PATH, set inside bash so Windows PATH conversion is untouched
        # bytes, not text=True: on Windows text mode would turn \n into \r\n
        out = subprocess.run([BASH, '-c', 'PATH="$STUBS:$PATH"; exec bash "$@"', '_'] + args,
                             input=stdin.encode(), capture_output=True, env=full, timeout=60)
        out.stdout = out.stdout.decode()
        out.stderr = out.stderr.decode()
        return out


@unittest.skipUnless(BASH, 'bash not found')
class TestShipped(unittest.TestCase):

    def test_syntax(self):
        for name in SCRIPTS:
            with self.subTest(name):
                out = subprocess.run([BASH, '-n', os.path.join(ROOT, name)],
                                     capture_output=True, text=True)
                self.assertEqual(out.returncode, 0, out.stderr)

    def test_no_password_shipped(self):
        for name in SCRIPTS:
            for line in read(name).splitlines():
                m = re.match(r"\s*(?:expert_)?password='(.*)'\s*$", line)
                if m:
                    self.assertEqual(m.group(1), 'CHANGE_ME', f'{name}: {line}')

    def test_unix_line_endings(self):
        for name in SCRIPTS:
            with open(os.path.join(ROOT, name), 'rb') as fh:
                self.assertNotIn(b'\r', fh.read(), name)


class TestUpdatePassword(ScriptCase):

    def setUp(self):
        super().setUp()
        self.log = os.path.join(self.tmp, 'update_password.log')
        self.smb = os.path.join(self.tmp, 'pfrm2.0')
        self.recording_stub('clish')
        self.recording_stub('bashUser')
        self.stub('cpopenssl', 'echo \'$6$salt$adminhash\'')
        self.stub('cryptpw', 'echo \'$1$salt$experthash\'')
        self.stub('grub2-mkpasswd-pbkdf2',
                  'read -r a; read -r b; [[ $a == "$b" ]] || exit 1\n'
                  'echo "PBKDF2 hash of your password is grub.pbkdf2.sha512.10000.AA.BB"')

    def script(self, password=PASSWORD, smb=False):
        replace = [('log=/tmp/update_password.log', 'log=' + bash_path(self.log)),
                   ('[[ -d /pfrm2.0 ]]', '[[ -d ' + bash_path(self.smb) + ' ]]')]
        if password is not None:
            replace.append(("password='CHANGE_ME'\n", 'password=' + sh_single_quote(password) + '\n'))
        if smb:
            os.mkdir(self.smb)
        return self.copy_script('update_password.sh', replace)

    def log_text(self):
        with open(self.log, encoding='utf-8') as fh:
            return fh.read()

    def test_refuses_placeholder(self):
        path = self.script(password=None)
        out = self.run_bash([bash_path(path)])
        self.assertEqual(out.returncode, 1)
        self.assertIn('set password=', out.stderr)
        self.assertEqual(self.recorded(), [])
        self.assertTrue(os.path.exists(path))

    def test_gaia(self):
        path = self.script()
        out = self.run_bash([bash_path(path)])
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.recorded(), [
            ['clish', '-s', '-c', 'lock database override'],
            ['clish', '-s', '-c', 'set user admin shell /bin/bash'],
            ['clish', '-s', '-c', 'set grub2-password-hash grub.pbkdf2.sha512.10000.AA.BB'],
            ['clish', '-s', '-c', 'set user admin password-hash $6$salt$adminhash'],
            ['clish', '-s', '-c', 'set expert-password-hash $6$salt$adminhash'],
        ])
        log = self.log_text()
        self.assertIn('GAIA', log)
        self.assertNotIn(PASSWORD, log)
        self.assertNotIn('adminhash', log.replace('adminhash rc', ''))
        self.assertFalse(os.path.exists(path), 'the script must delete itself')

    def test_gaia_without_grub2_tool(self):
        os.remove(os.path.join(self.bin, 'grub2-mkpasswd-pbkdf2'))
        out = self.run_bash([bash_path(self.script())])
        self.assertEqual(out.returncode, 0, out.stderr)
        commands = [call[3] for call in self.recorded()]
        self.assertFalse(any('grub2' in c for c in commands), commands)
        self.assertIn('set user admin password-hash $6$salt$adminhash', commands)

    def test_smb(self):
        path = self.script(smb=True)
        out = self.run_bash([bash_path(path)])
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.recorded(), [
            ['bashUser', 'on'],
            ['clish', '-c', "set administrator username admin password-hash '$6$salt$adminhash'"],
            ['clish', '-c', "set expert password-hash '$1$salt$experthash'"],
        ])
        log = self.log_text()
        self.assertIn('SMB', log)
        self.assertNotIn(PASSWORD, log)
        self.assertFalse(os.path.exists(path))

    def test_smb_sets_user(self):
        self.recording_stub('bashUser', 'echo "USER=$USER LOGNAME=$LOGNAME"')
        self.run_bash([bash_path(self.script(smb=True))], env={'USER': '', 'LOGNAME': ''})
        self.assertIn('USER=admin LOGNAME=admin', self.log_text())


class TestCheckPassword(ScriptCase):

    def setUp(self):
        super().setUp()
        self.stub('sleep', ':')
        self.stub('setsid', 'exec "$@"')
        # FAKE_SSH: ok = clish and expert work, noexpert = expert password refused,
        # denied = SSH login refused. Records what ssh read from SSH_ASKPASS and stdin.
        self.stub('ssh',
                  'pw=$("$SSH_ASKPASS"); typed=$(cat)\n'
                  'printf "%s\\n" "$pw" > "$CALLS.askpass"; printf "%s" "$typed" > "$CALLS.typed"\n'
                  'case $FAKE_SSH in\n'
                  '  ok) echo "[Expert@box:0]# EXPERT_42";;\n'
                  '  noexpert) echo "Wrong password.";;\n'
                  '  denied) echo "admin@localhost: Permission denied (password)."; exit 255;;\n'
                  'esac')

    def script(self, password=PASSWORD):
        replace = []
        if password is not None:
            replace.append(("password='CHANGE_ME'\n", 'password=' + sh_single_quote(password) + '\n'))
        return self.copy_script('check_password.sh', replace)

    def test_refuses_placeholder(self):
        path = self.script(password=None)
        out = self.run_bash([bash_path(path)], env={'FAKE_SSH': 'ok'})
        self.assertEqual(out.returncode, 3)
        self.assertTrue(os.path.exists(path))

    def test_ok(self):
        path = self.script()
        out = self.run_bash([bash_path(path)], env={'FAKE_SSH': 'ok'})
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout, 'CLISH:  OK\nEXPERT: OK\n')
        with open(self.calls + '.askpass', encoding='utf-8') as fh:
            self.assertEqual(fh.read(), PASSWORD + '\n')
        with open(self.calls + '.typed', encoding='utf-8') as fh:
            typed = fh.read().split('\n')
        self.assertEqual(typed[:3], ['clish', 'expert', PASSWORD])
        self.assertIn('echo EXPERT_$((6*7))', typed)
        self.assertFalse(os.path.exists(path), 'the script must delete itself')

    def test_expert_wrong(self):
        out = self.run_bash([bash_path(self.script())], env={'FAKE_SSH': 'noexpert'})
        self.assertEqual(out.returncode, 2)
        self.assertEqual(out.stdout, 'CLISH:  OK\nEXPERT: FAIL\n')

    def test_clish_wrong(self):
        out = self.run_bash([bash_path(self.script())], env={'FAKE_SSH': 'denied'})
        self.assertEqual(out.returncode, 1)
        self.assertEqual(out.stdout, 'CLISH:  FAIL\n')


class TestBulkCheckPassword(ScriptCase):

    def setUp(self):
        super().setUp()
        self.bulk = os.path.join(self.tmp, 'bulk.py')
        # a fake bulk.py that prints each argument on its own line, NUL separated
        write(self.bulk, '#!/bin/bash\nprintf "%s\\0" "$@"\n')
        self.script = bash_path(os.path.join(ROOT, 'bulk_check_password.sh'))

    def run_wrapper(self, args, password=PASSWORD):
        return self.run_bash([self.script] + args, stdin=password + '\n',
                             env={'BULK': bash_path(self.bulk)})

    def test_builds_bulk_command(self):
        out = self.run_wrapper(['-m', 'all', '-i', '/x/inventory.json'])
        self.assertEqual(out.returncode, 0, out.stderr)
        argv = out.stdout.split('\0')[:-1]
        self.assertEqual(argv[:7], ['-m', 'all', '-i', '/x/inventory.json', '-ne', '-nu', '-c'])
        command = argv[7]
        m = re.match(r'B=([A-Za-z0-9+/=]+); ', command)
        self.assertTrue(m, command[:40])
        self.assertEqual(base64.b64decode(m.group(1)).decode(), PASSWORD)
        self.assertNotIn('"', command, 'cprid_util rexec mangles double quotes')
        self.assertNotIn('\n', command)
        self.assertNotIn(PASSWORD, command)
        self.assertTrue(command.endswith('echo ${x%%:*}: $r; done'))

    def test_long_password_is_not_wrapped(self):
        out = self.run_wrapper(['-m', 'all'], password='x' * 200)
        command = out.stdout.split('\0')[5]
        b64 = re.match(r'B=(\S+); ', command).group(1)
        self.assertEqual(base64.b64decode(b64).decode(), 'x' * 200)

    def test_empty_password(self):
        out = self.run_wrapper(['-m', 'all'], password='')
        self.assertEqual(out.returncode, 1)
        self.assertEqual(out.stdout, '')

    def test_missing_bulk(self):
        out = self.run_bash([self.script, '-m', 'all'], stdin='pw\n',
                            env={'BULK': bash_path(os.path.join(self.tmp, 'nope.py'))})
        self.assertEqual(out.returncode, 1)
        self.assertIn('set BULK=', out.stderr)

    def test_help(self):
        out = self.run_bash([self.script])
        self.assertEqual(out.returncode, 0)
        self.assertIn('Output per gateway', out.stdout)


@unittest.skipUnless(BASH, 'bash not found')
class TestGatewayCheck(ScriptCase):
    """The command bulk runs on each gateway, pointed at temp hash files.

    The cpopenssl branch (SMB) runs with a cpopenssl stub over openssl, the python3 crypt
    branch (full Gaia) only where python3 still has the crypt module (removed in 3.13).
    """

    def setUp(self):
        super().setUp()
        text = read('bulk_check_password.sh')
        self.check = re.search(r"<<'CHECK_EOF'\n(.*)\nCHECK_EOF", text, re.S).group(1)
        self.shadow = os.path.join(self.tmp, 'shadow')
        self.active = os.path.join(self.tmp, 'active')

    def openssl_hash(self, password, salt):
        out = subprocess.run(['openssl', 'passwd', '-6', '-salt', salt, '-stdin'],
                             input=password, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout.strip()

    def run_check(self, password, admin_hash, expert_hash, python):
        write(self.shadow, f'root:x:0:\nadmin:{admin_hash}:19000:0:99999:7:::\n', 0o600)
        write(self.active, f'expertpwd:PWD:{expert_hash}\n' if expert_hash else '', 0o600)
        cmd = (self.check.replace('/etc/shadow', bash_path(self.shadow))
                         .replace('/config/active', bash_path(self.active))
                         .replace('/pfrm2.0', bash_path(os.path.join(self.tmp, 'nosmb'))))
        if not python:
            cmd = cmd.replace('command -v python3', 'command -v no_python3_here')
        b64 = base64.b64encode(password.encode()).decode()
        return self.run_bash(['-c', f'B={b64}; {cmd}'])

    @unittest.skipUnless(shutil.which('openssl'), 'openssl not found')
    def test_cpopenssl_branch(self):
        self.stub('cpopenssl', 'exec openssl "$@"')
        good = self.openssl_hash(PASSWORD, 'saltA')
        other = self.openssl_hash('something else', 'saltB')
        out = self.run_check(PASSWORD, good, other, python=False)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout, 'CLISH: OK\nEXPERT: FAIL\n')
        out = self.run_check(PASSWORD, other, '', python=False)
        self.assertEqual(out.stdout, 'CLISH: FAIL\nEXPERT: NO_HASH\n')

    @unittest.skipUnless(shutil.which('openssl'), 'openssl not found')
    def test_python_branch(self):
        probe = subprocess.run(['python3', '-c', 'import crypt'], capture_output=True)
        if probe.returncode != 0:
            self.skipTest('python3 has no crypt module')
        good = self.openssl_hash(PASSWORD, 'saltA')
        rounds = subprocess.run(['python3', '-W', 'ignore', '-c',
                                 'import crypt,sys;print(crypt.crypt(sys.argv[1],"$6$rounds=6000$saltC"))',
                                 PASSWORD], capture_output=True, text=True).stdout.strip()
        out = self.run_check(PASSWORD, rounds, good, python=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout, 'CLISH: OK\nEXPERT: OK\n')


if __name__ == '__main__':
    unittest.main()
