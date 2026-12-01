"""Shell commands inside the Check Point environment (bash, /etc/profile.d/CP.sh sourced).

runcmd is the one place a shell is started; the tests replace shell.runcmd with a fake, and every caller
looks it up as shell.runcmd.
"""
import subprocess

from config import cmd_timeout
from log import logger, mask

CPPROFILE = 'source /etc/profile.d/CP.sh'


class ShellError(RuntimeError):
    """A command finished with a non-zero exit code."""

    def __init__(self, returncode, stdout='', stderr=''):
        super().__init__(f'exit code {returncode}: {(stderr or stdout).strip()[:300] or "no output"}')
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def runcmd(cmd, timeout=cmd_timeout, check=True):
    """Run cmd (several lines allowed) in bash after sourcing CP.sh; returns stdout. ShellError on a
    non-zero exit when check is True; subprocess.TimeoutExpired is raised on a timeout."""
    script = f'{CPPROFILE}\n{cmd}\n'
    logger.debug('[shell]\n%s', script)
    r = subprocess.run(['/bin/bash', '-c', script], capture_output=True, text=True, timeout=timeout)
    logger.debug('[shell] rc=%s\n%s\n%s', r.returncode, mask(r.stdout), mask(r.stderr))
    if r.returncode != 0 and check:
        raise ShellError(r.returncode, mask(r.stdout), mask(r.stderr))
    return r.stdout
