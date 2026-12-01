"""--install: copy this log_filter to the Multi-Domain Log Servers over CPRID.

Run it on the Multi-Domain Server that holds the working copy:

    ./log_filter.py --install               every Multi-Domain Log Server
    ./log_filter.py --install MLM1,10.1.1.5 the servers named (name or IP)

The servers come from the Management API (mgmt_cli show mdss, System Data):
'all' means every one whose server-type is 'multi-domain log server'. When the
API does not answer, mdsquerydb MDSs still gives names and IPs, so named
servers can be installed; 'all' then stops, since the types are unknown.
This server itself is never a target.

What is copied: every *.py file in this folder except the tests, so the
code, config.py and config_local.py (when there is one) as they are here.
Line endings are converted to LF on the way. Nothing else on the target is
touched: its log.log, output/ and any extra file stay as they are.

How, for each server (cprid_util from the MDS level, authenticated by SIC):
  1. putfile    one .tgz to /var/tmp/log_filter_install_<random>.tgz (0600)
  2. rexec      mkdir -p <install_dir>; tar -xzf into it; rm the .tgz;
                rm -rf __pycache__; python3 -B -c 'import log_filter' (the
                target's python can load the code); md5sum of every file
  3. the md5 sums are compared with the copy sent

The remote command has no '$' and no '"': cprid_util leaves '$' inside
double quotes unexpanded and breaks on '\\"'.

Every step and its output is logged to log.log. Exit code 0 when every server
was installed and verified, 1 otherwise.
"""
import hashlib
import io
import json
import os
import shlex
import subprocess
import tarfile
import tempfile
from pathlib import Path
from secrets import token_hex

import config
from funcs import CommandError, cpprofile, logger

LOG_SERVER = 'multi-domain log server'


def setting(name, default):
    """A config.py value, read when it is needed (config_local.py and the tests can change it)."""
    return getattr(config, name, default)


def install_dir():
    """Where the code goes on each server: install_dir, or this copy's own path."""
    return setting('install_dir', '') or config.cwd


def run(cmd, timeout):
    """Run cmd in the Check Point shell and return its stdout as text.
    Raises CommandError (non-zero exit) or subprocess.TimeoutExpired."""
    logger.debug('[install] run: %s', cmd)
    proc = subprocess.run(['/bin/bash', '-c', f'{cpprofile}\n{cmd}\n'],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout)
    out = proc.stdout.decode('utf-8', 'replace')
    if proc.returncode != 0:
        raise CommandError(cmd, proc.returncode,
                           proc.stderr.decode('utf-8', 'replace') or out)
    return out


### what is copied ###

def package_files(src):
    """The file names an install copies: every *.py in src except test_*.py."""
    return sorted(p.name for p in Path(src).glob('*.py')
                  if p.is_file() and not p.name.startswith('test_'))


def package(src, names, dest):
    """Write dest (.tgz) with names from src, LF line endings, log_filter.py
    executable. Returns {name: md5 of the bytes packed}."""
    sums = {}
    with tarfile.open(dest, 'w:gz') as tar:
        for name in names:
            data = Path(src, name).read_bytes().replace(b'\r\n', b'\n')
            sums[name] = hashlib.md5(data).hexdigest()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755 if name == 'log_filter.py' else 0o644
            info.mtime = int(os.path.getmtime(Path(src, name)))
            info.uname = info.gname = 'admin'
            tar.addfile(info, io.BytesIO(data))
    return sums


### which servers ###

def parse_mdss(payload):
    """[(name, IPv4, server-type)] from 'show mdss details-level full'."""
    return [(o.get('name', ''), o.get('ipv4-address') or '', o.get('server-type') or '')
            for o in payload.get('objects', []) if isinstance(o, dict)]


def parse_mdsquerydb(text):
    """[(name, IP, '')] from 'mdsquerydb MDSs' (name<TAB>IP per line)."""
    servers = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            servers.append((parts[0], parts[1], ''))
    return servers


def discover(runner, timeout):
    """(this server's IP, [(name, IP, type)]). Raises CommandError when this
    is not a Multi-Domain Server."""
    self_ip = runner('$MDSVERUTIL MDSIp', timeout).strip()
    try:
        out = runner("mgmt_cli -r true -d 'System Data' show mdss limit 500 "
                     'details-level full --format json', timeout)
        servers = parse_mdss(json.loads(out))
        if servers:
            return self_ip, servers
        logger.warning('[install] show mdss returned no servers; trying mdsquerydb MDSs')
    except (CommandError, subprocess.TimeoutExpired, ValueError) as exc:
        logger.warning('[install] show mdss failed (%s); trying mdsquerydb MDSs', exc)
    return self_ip, parse_mdsquerydb(runner('mdsquerydb MDSs', timeout))


def pick(servers, target, self_ip):
    """([(name, IP)] to install, [problem]) for --install <target>.
    'all' = every Multi-Domain Log Server; otherwise names or IPs."""
    others = [s for s in servers if s[1] != self_ip]
    wanted = [t.strip() for t in target.split(',') if t.strip()]
    if not wanted or [w.lower() for w in wanted] == ['all']:
        if not any(t for _, _, t in servers):
            return [], ['server types unknown (Management API did not answer): name the '
                        'log servers, e.g. --install MLM1,MLM2']
        picked = [(n, ip) for n, ip, t in others if t == LOG_SERVER]
        return picked, ([] if picked else ['no Multi-Domain Log Servers found'])
    picked, problems = [], []
    for item in wanted:
        hits = [(n, ip) for n, ip, _ in servers if item.lower() in (n.lower(), ip)]
        if not hits:
            problems.append(f'{item}: not a Multi-Domain Server / Log Server here '
                            f'({", ".join(n for n, _, _ in servers)})')
        elif hits[0][1] == self_ip:
            problems.append(f'{item}: is this server')
        elif hits[0] not in picked:
            picked.append(hits[0])
    return picked, problems


### one server ###

def remote_command(tgz, dest, names):
    """The rexec command that unpacks tgz into dest and checks it."""
    q = shlex.quote
    files = ' '.join(q(n) for n in names)
    return (f'mkdir -p {q(dest)} && tar -xzf {q(tgz)} --no-same-owner -C {q(dest)} '
            f'&& echo INSTALL_EXTRACTED; rm -f {q(tgz)}; rm -rf {q(dest + "/__pycache__")}; '
            f"cd {q(dest)} && python3 -B -c 'import log_filter' 2>&1 && echo INSTALL_IMPORTED; "
            f'md5sum {files} 2>&1')


def parse_md5(text):
    """{name: md5} from md5sum output."""
    sums = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and len(parts[0]) == 32:
            sums[parts[1].lstrip('*')] = parts[0]
    return sums


def check(out, sums):
    """None when the rexec output shows a good install, else the problem."""
    if 'NULL BUF' in out:
        return 'cprid_util NULL BUF (no SIC trust / cprid not reachable)'
    if 'INSTALL_EXTRACTED' not in out:
        return 'unpacking failed'
    if 'INSTALL_IMPORTED' not in out:
        return "python3 cannot import log_filter (see the output above)"
    got = parse_md5(out)
    bad = [n for n, s in sums.items() if got.get(n) != s]
    return f'md5 differs: {", ".join(bad)}' if bad else None


def install_one(name, ip, tgz, sums, dest, runner, timeout):
    """Copy tgz to one server and unpack it there; None when installed and
    verified, else the problem."""
    q = shlex.quote
    remote = f'/var/tmp/log_filter_install_{token_hex(6)}.tgz'
    try:
        logger.info('[install] %s %s: putfile %s -> %s', name, ip, tgz, remote)
        out = runner(f'cprid_util -server {q(ip)} putfile -local_file {q(tgz)} '
                     f'-remote_file {q(remote)} -perms 0600', timeout)
        if 'NULL BUF' in out:
            return 'putfile: cprid_util NULL BUF (no SIC trust / cprid not reachable)'
        cmd = remote_command(remote, dest, list(sums))
        logger.info('[install] %s %s: rexec %s', name, ip, cmd)
        out = runner(f'cprid_util -server {q(ip)} -verbose rexec -rcmd bash -c {q(cmd)}',
                     timeout)
        logger.info('[install] %s %s: output\n%s', name, ip, out.strip())
        return check(out, sums)
    except subprocess.TimeoutExpired:
        return f'no answer in {timeout}s'
    except CommandError as exc:
        if 'NULL' in exc.stderr:
            return 'cprid_util NULL BUF (no SIC trust / cprid not reachable)'
        return str(exc)


### --install ###

def install(target='all', runner=run, src=None):
    """Install this copy on the servers --install names. Returns the exit code."""
    src = src or config.cwd
    timeout = setting('install_timeout', 120)
    dest = install_dir()
    try:
        self_ip, servers = discover(runner, timeout)
    except (CommandError, subprocess.TimeoutExpired, OSError) as exc:
        logger.error('[install] runs on a Multi-Domain Server (with cprid_util): %s', exc)
        return 1
    logger.info('[install] this server %s; servers: %s', self_ip,
                ', '.join(f'{n} {ip} ({t or "type unknown"})' for n, ip, t in servers))
    targets, problems = pick(servers, target, self_ip)
    for p in problems:
        logger.error('[install] %s', p)
    if problems or not targets:
        return 1

    names = package_files(src)
    fd, tgz = tempfile.mkstemp(prefix='log_filter_install_', suffix='.tgz')
    os.close(fd)
    results = {}
    try:
        sums = package(src, names, tgz)
        logger.info('[install] %s -> %s on %s\n%s', src, dest,
                    ', '.join(f'{n} {ip}' for n, ip in targets),
                    '\n'.join(f'  {s}  {n}' for n, s in sums.items()))
        for name, ip in targets:
            results[(name, ip)] = install_one(name, ip, tgz, sums, dest, runner, timeout)
    finally:
        try:
            os.unlink(tgz)
        except OSError:
            pass

    for (name, ip), problem in results.items():
        if problem:
            logger.error('[install] %s %s: FAILED: %s', name, ip, problem)
        else:
            logger.info('[install] %s %s: installed and verified (%s files in %s)',
                        name, ip, len(names), dest)
    failed = sum(1 for p in results.values() if p)
    logger.info('[install] done: %s installed, %s failed', len(results) - failed, failed)
    return 1 if failed else 0
