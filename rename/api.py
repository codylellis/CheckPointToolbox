"""Management API calls through mgmt_cli on this server.

Reads use `-r true` (root login on the server; `-d <domain>` on a Multi-Domain Server), one process per
call. Changes use a read-write session (writer): login with session-name "rename", the session file
goes to mgmt_cli with -s (so the session id is never on a command line), publish, and on any failure
discard; the session is always logged out.
"""
import json
import os
import subprocess
import tempfile
import time
from contextlib import contextmanager

from config import cmd_timeout, install_timeout, page, retries, retry_wait, session_timeout
from funcs import Clock
from log import logger, mask

SESSION_NAME = 'rename'
# mgmt_cli waits for these tasks itself (install-policy returns the finished task), so they get install_timeout,
# not cmd_timeout (in testing a retried install took over 120 s and was cut off although it succeeded)
LONG_COMMANDS = ('install-policy', 'publish')


def call_timeout(cmd):
    """Seconds one mgmt_cli process for cmd may take."""
    return max(install_timeout, cmd_timeout) if cmd in LONG_COMMANDS else cmd_timeout
SECRET_KEYS = ('one-time-password', 'password', 'sid')


class ApiError(Exception):
    pass


def loggable(body):
    """A request body for the debug log, without its passwords."""
    return json.dumps({k: ('<hidden>' if k.split('.')[-1] in SECRET_KEYS else v)
                       for k, v in (body or {}).items()})


class ApiBase:
    """Everything built on call(): paging, publish / discard, tasks. Api and the tests' FakeApi implement
    call(), for_domain() and writer()."""

    changed = False             # something was set in this session and is not published yet
    published = False           # publish() succeeded at least once in this session

    def call(self, cmd, body=None):
        raise NotImplementedError

    def close(self):
        """Release any cached read-only sessions (no-op on fakes)."""
        pass

    def paged(self, cmd, body, key='objects'):
        offset = 0
        while True:
            r = self.call(cmd, dict(body, limit=page, offset=offset))
            yield from r.get(key, [])
            offset += page
            if offset >= r.get('total', 0):
                return

    def task_result(self, reply, timeout, poll=3, clock=None):
        """Wait for every task in an API reply ({'task-id': ..} or {'tasks': [{'task-id': ..}]}); returns the
        finished tasks. A reply without a task returns []."""
        ids = [t['task-id'] for t in reply.get('tasks', []) if t.get('task-id')]
        if reply.get('task-id'):
            ids.append(reply['task-id'])
        return [self.wait_task(i, timeout, poll, clock) for i in ids]

    def wait_task(self, task_id, timeout, poll=3, clock=None):
        """show-task until it is no longer in progress; the task. ApiError when it is still running after
        `timeout` seconds."""
        clock = clock or Clock()
        end = clock.now() + timeout
        while True:
            reply = self.call('show-task', {'task-id': task_id, 'details-level': 'full'})
            task = (reply.get('tasks') or [{}])[0]
            if task.get('status') != 'in progress':
                return task
            if clock.now() >= end:
                raise ApiError(f'task {task_id} still running after {timeout}s')
            clock.sleep(poll)

    def publish(self, timeout=cmd_timeout, clock=None):
        reply = self.call('publish')
        for task in self.task_result(reply, timeout, clock=clock):
            if task.get('status') not in ('succeeded', None):
                raise ApiError(f'publish {task.get("status")}: {task_messages(task)}')
        self.changed = False
        self.published = True

    def discard(self):
        try:
            self.call('discard')
        except ApiError as e:
            logger.warning('[api] discard failed: %s', e)


def task_messages(task):
    """The comments / messages inside a finished task, for an error line (lab: a failed install-policy has
    the reason in task-details[].stagesInfo[].messages[] with type "err", and the summary in comments)."""
    out = [str(task['comments'])] if task.get('comments') else []
    for d in task.get('task-details', []):
        for stage in d.get('stagesInfo', []) if isinstance(d, dict) else []:
            for m in stage.get('messages', []):
                if m.get('type') == 'err' and m.get('message'):
                    out.append(str(m['message']))
    for d in task.get('task-details', []):
        for key in ('statusDescription', 'message', 'comments'):
            if d.get(key):
                out.append(str(d[key]))
        for r in d.get('gatewayInstallationResults', []) if isinstance(d, dict) else []:
            out.append(str(r))
    return '; '.join(out) or json.dumps(task.get('task-details', ''))[:300]


class Api(ApiBase):
    """mgmt_cli calls: with a session file (-s), or as -r true (and -d <domain>).

    Read calls via for_domain(domain) reuse a cached read-only session (-s <sid>, read-only true) per domain
    to avoid a login/logout round-trip on every show/test-sic-status call (~2x faster). Whenever a writer()
    publishes in a domain, that domain's cached read-only session is logged out and dropped so subsequent
    reads see the freshly published revision. Call close() when the run ends to log out all cached readers.
    """

    def __init__(self, session=None, domain=None, _readers=None, _readonly=False):
        self.session = session
        self.domain_name = domain           # -d for a -r true login
        self._readers = _readers if _readers is not None else {}
        self._readonly = _readonly

    def for_domain(self, domain):
        """Reads in `domain` (None on an SMS), reusing a cached read-only session when available."""
        cached = self._readers.get(domain)
        if cached is not None:
            return cached
        login = Api(domain=domain, _readers=self._readers)
        try:
            out = login.call('login', {'read-only': True, 'session-timeout': session_timeout,
                                       'session-name': f'{SESSION_NAME}-ro'})
            reader = Api(self._save(out), domain, _readers=self._readers, _readonly=True)
            self._readers[domain] = reader
            return reader
        except ApiError as e:
            logger.debug('[api] read-only session for %s unavailable (%s); using -r true per call',
                         domain or '(server)', e)
            return Api(domain=domain, _readers=self._readers)

    def _drop_reader(self, domain):
        """Log out and discard the cached read-only session for `domain`, if any."""
        reader = self._readers.pop(domain, None)
        if reader and reader.session:
            try:
                reader.call('logout')
            except ApiError as e:
                logger.debug('[api] read-only logout failed (%s): %s', domain or '(server)', e)
            try:
                os.remove(reader.session)
            except OSError:
                pass
            reader.session = None

    def close(self):
        """Log out and remove every cached read-only session file."""
        for domain in list(self._readers):
            self._drop_reader(domain)

    def call(self, cmd, body=None):
        argv = ['mgmt_cli', cmd]
        for k, v in (body or {}).items():
            argv += [k, json.dumps(v) if isinstance(v, bool) else str(v)]
        if self.session:
            argv += ['-s', self.session]
        else:
            argv += ['-r', 'true'] + (['-d', self.domain_name] if self.domain_name else [])
        argv += ['--format', 'json']
        if self.session and not self._readonly and cmd.split('-')[0] in ('set', 'add', 'delete', 'reset', 'rename'):
            self.changed = True
        logger.debug('[api] %s %s%s', cmd, loggable(body), f' -d {self.domain_name}' if self.domain_name else '')
        timeout = call_timeout(cmd)
        t0 = time.time()
        for attempt in range(retries + 1):
            try:
                p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            except FileNotFoundError:
                raise ApiError('mgmt_cli not found: run this in expert on the management server') from None
            except subprocess.TimeoutExpired:
                raise ApiError(f'{cmd}: no answer in {timeout}s (the task may still run on the server: '
                               f'show-tasks)') from None
            try:
                out = json.loads(p.stdout)
            except ValueError:
                raise ApiError(mask(f'{cmd}: {(p.stdout + p.stderr).strip()[:300]}'))
            if p.returncode == 0:
                dt = time.time() - t0
                if not cmd.startswith('show-') and cmd != 'login':
                    logger.debug('[api] %s ok (%.2fs) reply: %s', cmd, dt, json.dumps(out)[:4000])
                else:
                    logger.debug('[api] %s ok (%.2fs)', cmd, dt)
                return out
            msgs = [m.get('message', '') for k in ('blocking-errors', 'errors', 'warnings')
                    for m in out.get(k, [])]
            # mgmt_cli install-policy / publish wait for the task and exit non-zero when it fails: the reply is
            # then the finished task(s) (lab), whose text is the reason
            msgs += [task_messages(t) for t in out.get('tasks', []) if isinstance(t, dict) and t.get('status') == 'failed']
            msg = '; '.join(filter(None, [out.get('message')] + msgs))
            if 'Too many requests' in msg and attempt < retries:
                logger.warning('[api] %s: too many requests, retry %s/%s in %ss', cmd, attempt + 1, retries, retry_wait)
                time.sleep(retry_wait)
                continue
            if self._readonly and cmd != 'logout' and ('session' in msg.lower() or out.get('code') == 'err_session_expired'):
                # read-only session expired: drop it and retry once with -r true
                logger.debug('[api] read-only session expired on %s (%s); falling back to -r true', cmd, msg)
                self._drop_reader(self.domain_name)
                return Api(domain=self.domain_name, _readers=self._readers).call(cmd, body)
            raise ApiError(mask(f'{cmd}: {msg}'))
        raise ApiError(f'{cmd}: no answer')

    def _save(self, out):
        """Keep a login reply as the session file for -s (readable by this user only)."""
        fd, path = tempfile.mkstemp(prefix='rename_', suffix='.sid')
        with os.fdopen(fd, 'w') as f:
            json.dump(out, f)
        return path

    @contextmanager
    def writer(self, domain, description=''):
        """A read-write session in `domain`, as an Api. Leaving the block with an exception discards what
        was not published; the session is always logged out and its file removed. If changes were published,
        any cached read-only session for `domain` is dropped so later reads see the new revision."""
        login = Api(domain=domain, _readers=self._readers)
        out = login.call('login', {'session-timeout': session_timeout, 'session-name': SESSION_NAME,
                                   'session-description': f'{SESSION_NAME} {description}'.strip()})
        sess = Api(self._save(out), domain, _readers=self._readers)
        try:
            yield sess
            if sess.changed:
                logger.warning('[api] session left with unpublished changes: discarded')
                sess.discard()
        except BaseException:
            sess.discard()
            raise
        finally:
            if sess.published:
                self._drop_reader(domain)
            try:
                sess.call('logout')
            except ApiError as e:
                logger.warning('[api] logout failed (the session times out): %s', e)
            try:
                os.remove(sess.session)
            except OSError:
                pass


def domains_on(api):
    """(every domain, {domain: MDS its active management server is on}, {domain: CMA IP on each MDS name}),
    or ([None], {}, {}) on a single-domain server. The Global domain is not listed: it has no gateways."""
    try:
        doms = list(api.paged('show-domains', {'details-level': 'full'}))
    except ApiError:
        return [None], {}, {}               # not a Multi-Domain server
    active, cma = {}, {}
    for d in doms:
        for s in d.get('servers', []):
            if s.get('type') != 'management server':
                continue
            cma.setdefault(d['name'], {})[s.get('multi-domain-server')] = s.get('ipv4-address', '')
            if s.get('active'):
                active[d['name']] = s.get('multi-domain-server')
    return [d['name'] for d in doms if d.get('domain-type', 'domain') == 'domain'], active, cma


def local_ips():
    try:
        out = subprocess.run(['ip', '-o', '-4', 'addr', 'show'], capture_output=True, text=True).stdout
    except OSError:
        return set()
    return {f.split('/')[0] for line in out.splitlines() for f in line.split()[3:4]}


def this_mds(api):
    """Name of the MDS this runs on: the show-mdss entry whose address is one of ours."""
    try:
        mine = local_ips()
        for m in api.paged('show-mdss', {'details-level': 'full'}):
            if m.get('ipv4-address') in mine and m.get('server-type') == 'multi-domain server':
                return m['name']
    except ApiError:
        pass
    return None
