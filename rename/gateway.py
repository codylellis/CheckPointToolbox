"""Commands on a gateway or cluster member through CPRID (cprid_util) from this management server.

On a Multi-Domain Server the call is made from the domain's context (mdsenv <CMA IP>); on an SMS from the
plain shell. cprid_util authenticates with SIC, so every call here fails once SIC is gone: that is why the
hostname is changed and the policy read before the SIC reset, and why the script that resets SIC on the
gateway runs detached (CPD is restarted under it).

NEVER used anywhere: cpstop, cpstart, cprestart, cpconfig, fwm sic_reset, reboot. Only CPD is restarted
(sk86521), the firewall keeps running and passing traffic.
"""
import os
import re
import shlex
import tempfile
from secrets import token_hex
from subprocess import TimeoutExpired

import shell
from config import cmd_timeout, gateway_tmp, hostname_attempts
from log import logger

CPENV = '. /etc/profile.d/CP.sh; '

# The SIC reset on the gateway (sk86521). @OTP@ and @STATUS@ are filled in when it is made. It is started
# detached (setsid nohup): stopping CPD ends the cprid session that started it. It removes itself when done
# (the one-time password then no longer exists on the gateway); its output stays in @STATUS@ until the run
# has verified SIC and removes the directory.
SIC_SCRIPT = '''#!/bin/bash
# rename: SIC reset of this gateway for a rename (sk86521: only CPD is restarted, traffic keeps flowing)
. /etc/profile.d/CP.sh
{
echo "START $(date)"
cp_conf sic init @OTP@ norestart
echo "SIC_INIT rc=$?"
cpwd_admin stop  -name CPD -path "$CPDIR/bin/cpd_admin" -command "cpd_admin stop"
cpwd_admin start -name CPD -path "$CPDIR/bin/cpd" -command "cpd"
cpwd_admin list | grep CPD
cp_conf sic state
echo "DONE $(date)"
} > @STATUS@ 2>&1
rm -f "$0"
'''
REDACTED = '<OTP-REDACTED>'
BAD_POLICIES = ('initialpolicy', 'defaultfilter')
SNAP_MARKS = ('__RENAME_HOST__', '__RENAME_SIC__', '__RENAME_FW__', '__RENAME_HA__')
SNAP_CMD = (f'echo {SNAP_MARKS[0]}; hostname; '
            f'echo {SNAP_MARKS[1]}; cp_conf sic state; '
            f'echo {SNAP_MARKS[2]}; fw stat; '
            f'echo {SNAP_MARKS[3]}; cphaprob state; true')


class CpridError(RuntimeError):
    pass


def sic_script(status_path, otp):
    """The gateway-side SIC reset script; otp=None gives the copy that is saved (password redacted)."""
    return SIC_SCRIPT.replace('@STATUS@', status_path).replace('@OTP@', otp or REDACTED)


def parse_snapshot(out):
    """Split a combined snapshot command output into (hostname, sic_state, fw_policy, (ha_mine, ha_states))."""
    parts = {}
    cur = None
    for line in out.splitlines():
        s = line.strip()
        if s in SNAP_MARKS:
            cur = s
            parts[cur] = []
        elif cur is not None:
            parts[cur].append(line)
    section = lambda m: '\n'.join(parts.get(m, []))
    return (parse_hostname(section(SNAP_MARKS[0])),
            parse_sic_state(section(SNAP_MARKS[1])),
            parse_fw_policy(section(SNAP_MARKS[2])),
            parse_ha(section(SNAP_MARKS[3])))


def parse_hostname(out):
    lines = [x.strip() for x in out.splitlines() if x.strip()]
    return lines[0] if lines else ''


def parse_sic_state(out):
    """'Trust State: Trust established' -> 'Trust established'; '' when there is no such line."""
    m = re.search(r'Trust State:\s*(.+)', out)
    return m.group(1).strip() if m else ''


def parse_fw_policy(out):
    """The installed policy name from fw stat ('localhost branch-policy  7Nov2026 11:15:39 : ...'); '' if none."""
    for line in out.splitlines():
        m = re.match(r'\s*\S+\s+(.+?)\s+\d{1,2}[A-Za-z]{3}\d{4}\b', line)
        if m and m.group(1).strip().upper() != 'POLICY':
            return m.group(1).strip()
    return ''


def parse_cert_dns(out):
    """[DN] from myself_objects.C lines such as  :dn ("CN=gw1 VPN Certificate,O=mgmt.example.com.5kq2xa")."""
    return re.findall(r':dn \("([^"]*)"\)', out)


def parse_ha(out):
    """(state of this member, [every member's state]) from cphaprob state; ('', []) when the gateway is
    no cluster member."""
    if 'not started' in out or 'not configured as cluster' in out:
        return '', []
    states, mine = [], ''
    for line in out.splitlines():
        m = re.match(r'\s*(\d+)\s*(\(local\))?\s+\S+\s+\S+\s+([A-Za-z]+)', line)
        if m:
            states.append(m.group(3).upper())
            if m.group(2):
                mine = m.group(3).upper()
    return mine, states


class Gateway:
    """One gateway / member, reached from `cma` (a CMA IP; '' on an SMS)."""

    def __init__(self, ip, cma='', timeout=cmd_timeout):
        self.ip, self.cma, self.timeout = ip, cma, timeout
        self.prefix = f'mdsenv {shlex.quote(cma)}\n' if cma else ''

    def _local(self, cmd, check=True):
        try:
            return shell.runcmd(f'{self.prefix}{cmd}', timeout=self.timeout, check=check)
        except TimeoutExpired:
            raise CpridError(f'{self.ip}: no answer in {self.timeout}s')
        except shell.ShellError as e:
            if 'NULL' in e.stdout:
                raise CpridError(f'{self.ip}: cprid_util NULL BUF (no SIC trust / cprid not reachable)')
            raise CpridError(f'{self.ip}: {e}')

    def rexec(self, cmd):
        """Run cmd on the gateway (bash, CP.sh sourced) and return its output."""
        out = self._local(f'cprid_util -server {shlex.quote(self.ip)} -verbose rexec '
                          f'-rcmd bash -c {shlex.quote(CPENV + cmd)}')
        if 'NULL BUF' in out:
            raise CpridError(f'{self.ip}: cprid_util NULL BUF (no SIC trust / cprid not reachable)')
        return out

    # reads
    def snapshot(self):
        """Read hostname, SIC state, installed policy and HA state in ONE cprid_util call (4x faster)."""
        return parse_snapshot(self.rexec(SNAP_CMD))

    def hostname(self):
        return parse_hostname(self.rexec('hostname'))

    def sic_state(self):
        return parse_sic_state(self.rexec('cp_conf sic state'))

    def policy(self):
        return parse_fw_policy(self.rexec('fw stat'))

    def ha(self):
        return parse_ha(self.rexec('cphaprob state'))

    def cert_dns(self):
        """DNs of the certificates in the policy installed on the gateway: $FWDIR/database/myself_objects.C has
        :dn ("<DN>") for each (lab: a gateway its own IKE certificate, a cluster member the cluster's). No quotes
        in the command: cprid_util rexec turns double quotes into single ones."""
        return parse_cert_dns(self.rexec('grep -F -e :dn $FWDIR/database/myself_objects.C; true'))

    # changes
    def set_hostname(self, name, current=''):
        """clish -sc "set hostname <name>" (-s saves the configuration); when the clish database is locked
        by another session, lock database override and try again. Returns the clish output.
        Lab finding: Gaia compares hostnames case-insensitively, so GW1 -> gw1 is silently a no-op (rc 0, no
        output). For a case-only change `current` is passed and a temporary name is set first."""
        out = ''
        if current and current != name and current.lower() == name.lower():
            self.rexec(f'clish -sc "set hostname {name}-tmp" 2>&1')
        for attempt in range(max(1, hostname_attempts)):
            out = self.rexec(f'clish -sc "set hostname {name}" 2>&1')
            if not re.search(r'lock', out, re.I):
                break
            logger.warning('[gateway] %s: clish database is locked (%s): lock database override, retry %s',
                           self.ip, out.strip()[:120], attempt + 1)
            self.rexec('clish -c "lock database override" 2>&1')
        return out

    def make_dir(self):
        """A private (0700) working directory on the gateway; its path."""
        path = f'{gateway_tmp}/rename.{token_hex(6)}'
        self.rexec(f'umask 077; mkdir -m 700 {shlex.quote(path)}')
        return path

    def put_script(self, remote, text):
        """Copy text to the gateway as an executable (0700) file."""
        fd, local = tempfile.mkstemp(prefix='rename_', suffix='.sh')
        try:
            with os.fdopen(fd, 'w', newline='\n') as f:
                f.write(text)
            os.chmod(local, 0o600)
            out = self._local(f'cprid_util -server {shlex.quote(self.ip)} putfile -local_file {shlex.quote(local)} '
                              f'-remote_file {shlex.quote(remote)} -perms 0700')
            if 'NULL BUF' in out:
                raise CpridError(f'{self.ip}: putfile failed (NULL BUF)')
        finally:
            try:
                os.remove(local)
            except OSError:
                pass

    def start_detached(self, remote):
        """Start remote in its own session, with every file descriptor redirected, so it outlives the
        cprid session (CPD is restarted under it)."""
        self.rexec(f'setsid nohup {shlex.quote(remote)} </dev/null >/dev/null 2>&1 &')

    def read_file(self, remote):
        return self.rexec(f'cat {shlex.quote(remote)} 2>&1')

    def remove_dir(self, path):
        self.rexec(f'rm -rf {shlex.quote(path)}')
