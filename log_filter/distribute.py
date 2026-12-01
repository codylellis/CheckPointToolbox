"""-d: log_filter for whole domains, run on the log servers that hold their logs.

    ./log_filter.py -d HQ,Branches -t last-6-months      (on the Multi-Domain Server)
    ./log_filter.py -d all -t last-30-days

1. Plan. For each domain (mgmt_cli show domains, System Data) every internal
   gateway and cluster (show simple-gateways / simple-clusters, details-level full;
   location 'internal', not externally managed / interoperable) names the
   log servers it sends its logs to (send-logs-to-server; cluster members log as
   their cluster). A gateway that sends to two log servers has the same logs on
   both, so only one copy is read: per domain the fewest log servers that cover
   every gateway, preferring a Multi-Domain Log Server over a domain management
   server, then the server with the fewest jobs so far (spreads the domains over
   the MLMs). Backup log servers only get logs while the primaries are down, so
   they are not read. The first log server picked for a domain is read whole; one
   picked after it (some gateways log only there) is read with -O for just those
   gateways (the CN of OriginSicName: a gateway's SIC name, a cluster's members'),
   so no gateway's logs are counted twice. A gateway that is not covered (no log
   server, a log server outside the Multi-Domain Servers) is a note in the log and
   the pdf.
2. Commands. One './log_filter.py -s <log server> -t <window> -nu ...' per log server
   chosen, in log.log and in output/commands.sh (to run by hand again later).
3. Run. Every server first gets this copy of the code and config.py (as --install),
   so a query changed in config.py here is what every server runs. Then its
   jobs run one at a time, all servers in parallel: a job script is put on the
   server (cprid_util putfile) and started detached (setsid nohup, rexec), then
   polled every job_poll seconds until it writes its exit code; its output/ and
   log.log come back with cprid_util getfile. A log server on this MDS itself runs
   in <this folder>/mds_job (a copy of the code), so this run's output/ and
   log.log are not touched.
4. Report. Each job's pdf, records.csv, groups.csv, report.json and log land in
   output/ as <DOMAIN>_<log server>.*; their records are added up into the
   combined records.csv, groups.csv, report.json and log_filter.pdf. -e mails the
   combined report; the upload puts every file of output/ into one folder.

Commands sent with rexec have no '$' and no '"' (cprid_util leaves '$' inside
double quotes unexpanded and breaks on '\\"'); the job script is a file, so it
can use both.
"""
import json
import os
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path
from secrets import token_hex

import config
from config import fout
from funcs import CommandError, State, logger
from install import discover, install_dir, install_one, package, package_files, run
from records import sic_cn

JOB_TMP = '/var/tmp'
# show domains: the type of a domain's log server (on an MLM) vs 'management server'
DOMAIN_LOG_SERVER = 'log server'
NULL_BUF = 'cprid_util NULL BUF (no SIC trust / cprid not reachable)'
# what a job brings back: member of its .tgz -> suffix of the file in output/
RESULTS = {'output/log_filter.pdf': '.pdf', 'output/records.csv': '.records.csv',
           'output/groups.csv': '.groups.csv', 'output/report.json': '.report.json'}


def setting(name, default):
    """A config.py value, read when it is needed (config_local.py and the tests can change it)."""
    return getattr(config, name, default)


class DistError(Exception):
    pass


def slug(text):
    """A name as a file name part: [A-Za-z0-9._-] only."""
    return re.sub(r'[^A-Za-z0-9._-]+', '-', str(text)).strip('-._') or 'x'


### discovery ###

def mgmt_json(runner, domain, words, timeout):
    """One read-only mgmt_cli call in a domain; its JSON."""
    out = runner(f'mgmt_cli -r true -d {shlex.quote(domain)} {words} --format json', timeout)
    payload = json.loads(out)
    if isinstance(payload, dict) and payload.get('code'):
        raise DistError(f"{domain}: {words}: {payload['code']} {payload.get('message', '')}")
    return payload


def list_all(runner, domain, what, timeout):
    """Every object of 'show <what>' (details-level full), page by page."""
    objects, offset = [], 0
    while True:
        payload = mgmt_json(runner, domain, f'show {what} details-level full limit 500 '
                            f'offset {offset}', timeout)
        page = payload.get('objects') or []
        objects += page
        if not page or len(objects) >= payload.get('total', len(objects)):
            return objects
        offset += len(page)


def parse_domains(objects):
    """{domain: {server name: (multi-domain server name, server type)}} from show domains."""
    return {d['name']: {s['name']: (s.get('multi-domain-server', ''), s.get('type', ''))
                        for s in d.get('servers') or [] if s.get('name')}
            for d in objects if isinstance(d, dict) and d.get('name')}


def gateway_logs(gateways, clusters):
    """Only gateways / clusters with location 'internal' (GuiDBedit) are read: in the
    API 'externally-managed': false. An externally managed gateway (location
    'external', true) is left out; interoperable devices are not simple-gateways, so
    they never get here. A cluster has no such field (always internal); a gateway
    without it (an older API) counts as internal and is listed in unsure.

    Returns ({gateway / cluster name: [log servers it sends logs to]}, [external
    names], [unsure names]). Internal objects without log settings are left out."""
    out, external, unsure = {}, [], []
    for obj, cluster in [(g, False) for g in gateways] + [(c, True) for c in clusters]:
        flag = obj.get('externally-managed')
        if flag not in (None, False):
            external.append(obj['name'])
            continue
        if flag is None and not cluster:
            unsure.append(obj['name'])
        names = obj.get('send-logs-to-server')
        if names is not None:
            out[obj['name']] = list(names)
    return out, external, unsure


def gateway_origins(gateways, clusters):
    """{gateway / cluster name: [the CNs its logs carry in OriginSicName]}: a
    gateway's SIC name, a cluster's members' (the object name when it has none)."""
    out = {}
    for obj in gateways:
        out[obj['name']] = [sic_cn(obj.get('sic-name')) or obj['name'].lower()]
    for obj in clusters:
        members = [sic_cn(m.get('sic-name')) or str(m.get('name', '')).lower()
                   for m in obj.get('cluster-members') or []]
        out[obj['name']] = [m for m in members if m] or [obj['name'].lower()]
    return out


def pick_domains(known, wanted):
    """(domain names in known order, unknown names) for -d; 'all' = every domain."""
    if [w.lower() for w in wanted] == ['all']:
        return list(known), []
    by_lower = {d.lower(): d for d in known}
    picked, unknown = [], []
    for w in wanted:
        d = by_lower.get(w.lower())
        if d is None:
            unknown.append(w)
        elif d not in picked:
            picked.append(d)
    return picked, unknown


def choose(domain, logs, servers, load):
    """Which of a domain's log servers to read, so every gateway's logs are read once.

    logs: {gateway: [log server names]}; servers: {server name: (host, type)} of the
    servers on the Multi-Domain Servers; load: {host: jobs so far}, updated.
    Returns ({chosen server: [gateways read there]}, [notes]) in the order picked:
    the first server is read whole (every gateway that logs there); each one after
    it only for its gateways, the ones that log to no server picked before it."""
    notes, cand = [], {}
    for gw, names in logs.items():
        outside = [n for n in names if n not in servers]
        if outside:
            notes.append(f'{domain}: {gw} sends logs to {", ".join(outside)}, not a server on a '
                         f'Multi-Domain Server (not read there)')
        known = [n for n in names if n in servers]
        if known:
            cand[gw] = known
        elif not names:
            notes.append(f'{domain}: {gw} sends its logs to no log server (not read)')
    chosen, left = {}, set(cand)
    while left:
        score = Counter(s for gw in left for s in cand[gw])
        best = min(score, key=lambda s: (-score[s], servers[s][1] != DOMAIN_LOG_SERVER,
                                         load.get(servers[s][0], 0), s))
        load[servers[best][0]] = load.get(servers[best][0], 0) + 1
        chosen[best] = sorted(gw for gw in left if best in cand[gw])
        left -= set(chosen[best])
    picked = list(chosen)
    for i, server in enumerate(picked[1:], 1):
        before = picked[:i]
        others = sorted(gw for gw in cand if server in cand[gw] and gw not in chosen[server])
        notes.append(f'{domain}: {server} is read only for {", ".join(chosen[server])} (they log '
                     f'to no server read before it: {", ".join(before)})'
                     + (f'; the other {len(others)} gateway(s) that log there are read on '
                        f'{", ".join(before)}' if others else ''))
    return chosen, notes


### one server ###

class Host:
    """A Multi-Domain Server / Log Server that runs jobs: over CPRID, or this MDS
    itself (local) in its own copy of the code."""

    def __init__(self, name, ip, local, folder, runner, timeout):
        self.name, self.ip, self.local, self.dir = name, ip, local, folder
        self.runner, self.timeout = runner, timeout

    def __repr__(self):
        return f'{self.name} {self.ip}' + (' (this server)' if self.local else '')

    def _cprid(self, cmd):
        out = self.runner(cmd, self.timeout)
        if 'NULL BUF' in out:
            raise DistError(NULL_BUF)
        return out

    def shell(self, cmd):
        """Run cmd there (bash, CP.sh sourced); its output."""
        if self.local:
            return self.runner(cmd, self.timeout)
        return self._cprid(f'cprid_util -server {shlex.quote(self.ip)} -verbose rexec '
                           f'-rcmd bash -c {shlex.quote(cmd)}')

    def put(self, src, dest):
        """Copy a local file there (0600)."""
        if self.local:
            shutil.copyfile(src, dest)
            os.chmod(dest, 0o600)
            return
        self._cprid(f'cprid_util -server {shlex.quote(self.ip)} putfile -local_file '
                    f'{shlex.quote(src)} -remote_file {shlex.quote(dest)} -perms 0600')

    def get(self, src, dest):
        """Copy a file from there to dest."""
        if self.local:
            shutil.copyfile(src, dest)
            return
        self._cprid(f'cprid_util getfile -server {shlex.quote(self.ip)} -remote_file '
                    f'{shlex.quote(src)} -local_file {shlex.quote(dest)}')
        if not os.path.isfile(dest):
            raise DistError(f'getfile {src}: nothing came back')

    def prepare(self, tgz, sums):
        """This copy of the code in self.dir there; None when done, else the problem."""
        if not self.local:
            problem = install_one(self.name, self.ip, tgz, sums, self.dir, self.runner,
                                  self.timeout)
            if not problem:
                logger.info('[jobs] %r: code and config.py installed and verified in %s '
                            '(%s files)', self, self.dir, len(sums))
            return problem
        try:
            Path(self.dir, 'output').mkdir(parents=True, exist_ok=True)
            shutil.rmtree(Path(self.dir, '__pycache__'), ignore_errors=True)
            with tarfile.open(tgz) as tar:
                for m in tar.getmembers():
                    if m.isfile() and '/' not in m.name and not m.name.startswith('.'):
                        target = Path(self.dir, m.name)
                        target.write_bytes(tar.extractfile(m).read())
                        os.chmod(target, m.mode)
            logger.info('[jobs] %r: code copied to %s', self, self.dir)
            return None
        except (OSError, tarfile.TarError) as exc:
            return f'copy to {self.dir}: {exc}'


class Job:
    """One ./log_filter.py run for one domain's log server."""

    def __init__(self, domain, server, host, gateways):
        self.domain, self.server, self.host, self.gateways = domain, server, host, gateways
        self.id = token_hex(6)
        self.prefix = f'{slug(domain)}_{slug(server)}'
        self.origins = []         # -O: only these gateways' logs ([] = the whole log server)
        self.cmd = ''
        self.status = 'planned'   # planned / running / ok / partial / failed
        self.error = ''
        self.rc = None
        self.report = None        # the job's report.json
        self.seconds = 0.0

    @property
    def base(self):
        return f'{JOB_TMP}/log_filter_job_{self.id}'


def job_command(job, window, title, extra):
    """./log_filter.py ... for one job: that log server's logs in the window, no upload,
    -O when only some gateways are read there, the pass-through flags, and a title
    naming the domain and log server."""
    words = ['./log_filter.py', '-s', job.server, '-t', window, '-nu',
             '-T', ' '.join(p for p in (title, job.domain, job.server) if p)]
    if job.origins:
        words += ['-O', ','.join(job.origins)]
    words += list(extra)
    return ' '.join(shlex.quote(w) for w in words)


def job_script(job, mds):
    """The script the job runs there (a file, so '$' and '"' are fine)."""
    q = shlex.quote
    return f'''#!/bin/bash
# log_filter job {job.id}: domain {job.domain}, log server {job.server}, started from {mds}
. /etc/profile.d/CP.sh
J={job.base}
echo $$ > $J.pid
cd {q(job.host.dir)} || {{ echo 97 > $J.rc; exit 0; }}
rm -f output/*
{job.cmd} > $J.out 2>&1
rc=$?
mkdir -p output && cp -f $J.out output/console.out
tar -czf $J.tgz output log.log 2>/dev/null
echo $rc > $J.rc.tmp && mv -f $J.rc.tmp $J.rc
'''


def parse_rc(out):
    """The exit code a job wrote ('' before it is done): the first line, if digits."""
    first = out.strip().splitlines()[0].strip() if out.strip() else ''
    return int(first) if first.isdigit() else None


def last_line(text):
    """The last line worth showing: an error line if there is one."""
    lines = [x.strip() for x in text.splitlines() if x.strip()]
    errors = [x for x in lines if 'error' in x.lower()]
    return (errors or lines or [''])[-1][:300]


def collect(job, tgz, dest):
    """Unpack a job's .tgz into dest as <prefix>.*; sets job.report and returns the
    console output."""
    console, log = '', ''
    with tarfile.open(tgz) as tar:
        for m in tar.getmembers():
            if not m.isfile():
                continue
            name = m.name[2:] if m.name.startswith('./') else m.name
            data = tar.extractfile(m).read()
            if name in RESULTS:
                Path(dest, job.prefix + RESULTS[name]).write_bytes(data)
                if name == 'output/report.json':
                    job.report = json.loads(data.decode('utf-8', 'replace'))
            elif name == 'output/console.out':
                console = data.decode('utf-8', 'replace')
            elif name == 'log.log':
                log = data.decode('utf-8', 'replace')
    text = f'# log_filter job {job.id} on {job.host!r}: {job.cmd}\n{log}'
    if console.strip():
        text += f'\n# console\n{console}'
    Path(dest, job.prefix + '.log').write_text(text, encoding='utf-8')
    return console + log


def run_job(job, mds, poll, limit, retries=10):
    """Start one job there, wait for it, bring its results back. Sets job.status."""
    host, base, start = job.host, job.base, time.time()
    job.status = 'running'
    fd, local = tempfile.mkstemp(prefix=f'log_filter_job_{job.id}_')
    os.close(fd)
    try:
        Path(local).write_text(job_script(job, mds), encoding='utf-8', newline='\n')
        logger.info('[jobs] %s on %r: start: %s', job.prefix, host, job.cmd)
        host.put(local, f'{base}.sh')
        host.shell(f'setsid nohup bash {base}.sh </dev/null >/dev/null 2>&1 &')
        errors, polls = 0, 0
        while True:
            time.sleep(poll)
            polls += 1
            try:
                job.rc = parse_rc(host.shell(f'cat {base}.rc 2>/dev/null; echo JOB_POLL'))
                errors = 0
            except (DistError, CommandError, subprocess.TimeoutExpired) as exc:
                errors += 1
                logger.warning('[jobs] %s on %r: poll %s failed (%s/%s): %s', job.prefix, host,
                               polls, errors, retries, exc)
                if errors >= retries:
                    raise DistError(f'lost contact after {errors} failed polls: {exc}')
            if job.rc is not None:
                break
            if time.time() - start > limit:
                pid = host.shell(f'cat {base}.pid 2>/dev/null').strip()
                if pid.isdigit():
                    host.shell(f'kill -TERM -- -{pid} 2>&1')
                raise DistError(f'not done after {limit / 3600:g} h (job_timeout_hours): stopped')
            if polls % 20 == 0:
                logger.info('[jobs] %s on %r: still running (%.0f min)', job.prefix, host,
                            (time.time() - start) / 60)
        logger.info('[jobs] %s on %r: finished, exit code %s, after %.1f min', job.prefix, host,
                    job.rc, (time.time() - start) / 60)
        host.get(f'{base}.tgz', local)
        text = collect(job, local, fout)
        if job.report is None:
            job.status = 'failed'
            job.error = f'exit code {job.rc}: {last_line(text) or "no report"}'
        else:
            job.status = 'ok' if job.rc == 0 else 'partial'
    except (DistError, CommandError, subprocess.TimeoutExpired, OSError, tarfile.TarError,
            ValueError) as exc:
        job.status, job.error = 'failed', str(exc)
    except Exception as exc:  # noqa: BLE001 - one job must never stop the others
        logger.exception('[jobs] %s on %r', job.prefix, host)
        job.status, job.error = 'failed', f'{type(exc).__name__}: {exc}'
    finally:
        job.seconds = time.time() - start
        try:
            os.unlink(local)
        except OSError:
            pass
        if job.status != 'failed' or job.rc is not None:
            try:
                host.shell(f'rm -f {base}.sh {base}.rc {base}.pid {base}.out {base}.tgz')
            except Exception as exc:  # noqa: BLE001 - clean-up only
                logger.warning('[jobs] %s on %r: could not remove %s.*: %s', job.prefix, host,
                               base, exc)
    level = logger.error if job.status == 'failed' else logger.info
    level('[jobs] %s on %r: %s%s (%.1f min)', job.prefix, host, job.status.upper(),
          f': {job.error}' if job.error else '', job.seconds / 60)


def run_host(host, jobs, tgz, sums, mds, poll, limit):
    """Bring the code up to date there, then its jobs one after the other."""
    try:
        problem = host.prepare(tgz, sums)
    except Exception as exc:  # noqa: BLE001 - this server's jobs fail, the others go on
        logger.exception('[jobs] %r: prepare', host)
        problem = f'{type(exc).__name__}: {exc}'
    if problem:
        for job in jobs:
            job.status, job.error = 'failed', f'code not installed on {host.name}: {problem}'
        logger.error('[jobs] %r: code not installed: %s; its %s job(s) skipped', host, problem,
                     len(jobs))
        return
    for job in jobs:
        run_job(job, mds, poll, limit)


### the -d run ###

def commands_text(jobs, header):
    """output/commands.sh: each job as run on its server, and as CPRID from this MDS."""
    q = shlex.quote
    lines = ['#!/bin/bash', f'# {header}', '#',
             '# Each job is the ./log_filter.py line, run in log_filter\'s folder on the server named',
             '# above it. Run from this MDS, the cprid_util lines do the same over CPRID (rexec',
             '# waits until the run is done) and fetch its pdf; one job per server at a time.', '']
    by_host = {}
    for job in jobs:
        by_host.setdefault(repr(job.host), []).append(job)
    for host, host_jobs in by_host.items():
        lines.append(f'# ===== {host}: {len(host_jobs)} job(s), one at a time =====')
        for job in host_jobs:
            h = job.host
            which = 'only gateways' if job.origins else 'gateways'
            lines.append(f'# {job.domain}: log server {job.server} '
                         f'({which}: {", ".join(job.gateways)})')
            lines.append(f'#   on {h.name}: cd {h.dir} && {job.cmd}')
            run_there = f'cd {q(h.dir)} && {job.cmd}'
            if h.local:
                lines.append(f'(cd {q(h.dir)} && {job.cmd})')
                lines.append(f'cp -f {q(h.dir)}/output/log_filter.pdf ./{job.prefix}.pdf')
            else:
                lines.append(f'cprid_util -server {h.ip} -verbose rexec -rcmd bash -c {q(run_there)}')
                lines.append(f'cprid_util getfile -server {h.ip} -remote_file '
                             f'{q(h.dir + "/output/log_filter.pdf")} -local_file ./{job.prefix}.pdf')
            lines.append('')
    return '\n'.join(lines) + '\n'


class Distribute(State):

    def plan_jobs(self, runner, timeout):
        """[Job] for self.domains, with self.notes filled. Raises DistError when the
        domains or servers cannot be read."""
        self_ip, mdss = discover(runner, timeout)
        hosts_ip = {n: ip for n, ip, _ in mdss}
        self_name = next((n for n, ip, _ in mdss if ip == self_ip), '')
        domains = parse_domains(list_all(runner, 'System Data', 'domains', timeout))
        picked, unknown = pick_domains(domains, self.domains)
        if unknown:
            raise DistError(f'no such domain: {", ".join(unknown)} (domains: {", ".join(domains)})')
        logger.info('[plan] this server %s %s; domains %s', self_name, self_ip, ', '.join(picked))

        local_dir = setting('mds_job_dir', '') or f'{config.cwd}/mds_job'
        hosts, jobs, load = {}, [], {}
        for domain in picked:
            servers = {s: (mds, t) for s, (mds, t) in domains[domain].items() if mds in hosts_ip}
            try:
                gws = list_all(runner, domain, 'simple-gateways', timeout)
                cls = list_all(runner, domain, 'simple-clusters', timeout)
                (logs, external, unsure), origins = gateway_logs(gws, cls), gateway_origins(gws, cls)
            except (DistError, CommandError, subprocess.TimeoutExpired, ValueError) as exc:
                self.notes.append(f'{domain}: gateways not read: {exc}')
                logger.error('[plan] %s: gateways not read: %s', domain, exc)
                continue
            if external:
                logger.info('[plan] %s: %s externally managed (location external), not read: %s',
                            domain, len(external), ', '.join(external))
            if unsure:
                self.notes.append(f'{domain}: the API does not say whether {", ".join(unsure)} '
                                  f'are externally managed; read as internal')
            logger.info('[plan] %s: servers %s; gateway logs %s', domain,
                        ', '.join(f'{s} ({t} on {m})' for s, (m, t) in servers.items()), logs)
            if not logs:
                self.notes.append(f'{domain}: no gateways with log settings (nothing to read)')
            chosen, notes = choose(domain, logs, servers, load)
            self.notes += notes
            for i, (server, gateways) in enumerate(chosen.items()):
                mds = servers[server][0]
                if mds not in hosts:
                    local = mds == self_name
                    hosts[mds] = Host(mds, hosts_ip[mds], local,
                                      local_dir if local else install_dir(), runner, timeout)
                job = Job(domain, server, hosts[mds], gateways)
                if i:   # read after the domain's first log server: only its own gateways
                    job.origins = sorted({o for gw in gateways for o in origins.get(gw, [])})
                job.cmd = job_command(job, self.window, self.title_text, self.remote_args)
                jobs.append(job)
        for note in self.notes:
            logger.warning('[plan] %s', note)
        return jobs

    def distribute(self, runner=run):
        """The -d run: plan, write the commands, run every job, add up the results."""
        timeout = setting('install_timeout', 120)
        try:
            jobs = self.plan_jobs(runner, timeout)
        except (DistError, CommandError, subprocess.TimeoutExpired, OSError, ValueError) as exc:
            logger.error('[plan] %s', exc)
            self.failures['plan'] = f'[plan] : {exc}'
            return
        if not jobs:
            logger.error('[plan] nothing to run')
            self.failures['plan'] = '[plan] : no log server to read for the domains given'
            return

        header = (f'log_filter -d {",".join(self.domains)} -t {self.window}: {len(jobs)} job(s), '
                  f'{time.strftime("%Y-%m-%d %H:%M")}')
        text = commands_text(jobs, header)
        Path(fout, 'commands.sh').write_text(text, encoding='utf-8', newline='\n')
        logger.info('[plan] %s, also in %s/commands.sh\n%s', header, fout, text)

        names = package_files(config.cwd)
        fd, tgz = tempfile.mkstemp(prefix='log_filter_install_', suffix='.tgz')
        os.close(fd)
        poll = setting('job_poll', 30)
        limit = setting('job_timeout_hours', 24) * 3600
        mds = os.uname().nodename if hasattr(os, 'uname') else 'this MDS'
        by_host = {}
        for job in jobs:
            by_host.setdefault(job.host, []).append(job)
        try:
            sums = package(config.cwd, names, tgz)
            threads = [threading.Thread(target=run_host, name=f'host-{h.name}',
                                        args=(h, js, tgz, sums, mds, poll, limit))
                       for h, js in by_host.items()]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        finally:
            try:
                os.unlink(tgz)
            except OSError:
                pass
        self.merge(jobs)

    def merge(self, jobs):
        """Add every job's records up into self.rows; stats, failures, sources."""
        for job in jobs:
            r = job.report
            if r is not None and r.get('fields') != self.fields:
                job.status = 'failed'
                job.error = f"fields {r.get('fields')} differ from {self.fields}"
                r = None
            if r is not None:
                for rec in r.get('records', []):
                    self.rows[tuple(rec[:-1])] += rec[-1]
                for path, s in r.get('files', {}).items():
                    self.stats[f'{job.host.name}:{path}'] = Counter(s)
                for item, reason in r.get('failures', {}).items():
                    self.failures[f'{job.prefix}: {item}'] = reason
            if job.status == 'failed':
                self.failures[job.prefix] = job.error
            totals = (r or {}).get('totals', {})
            gws = ('only ' if job.origins else '') + ', '.join(job.gateways)
            self.sources.append([job.domain, job.server, job.host.name, gws,
                                 job.status, totals.get('Logs read', 0),
                                 totals.get('Logs matched', 0), round(job.seconds / 60, 1)])
        self.inputs = list(self.stats)
        logger.info('[merge] %s job(s): %s ok, %s partial, %s failed; %s distinct rows from '
                    '%s files', len(jobs), *(sum(1 for j in jobs if j.status == s)
                                             for s in ('ok', 'partial', 'failed')),
                    len(self.rows), len(self.stats))
