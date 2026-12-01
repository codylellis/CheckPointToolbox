import json
import re
import shlex
from fnmatch import fnmatchcase
from ipaddress import ip_address
from datetime import datetime, timedelta, timezone
from subprocess import TimeoutExpired

from config import (exclude_admins, ignore_log_servers, last_login_days, login_products,
                    new_admin_grace_days, session_timeout, skip_auth_methods, slow_workers,
                    timeout_retries)
from funcs import ISO, Funcs, logger, new_tag

# failure reason of a window search that timed out (retried by audit_logins)
TIMEOUT = '[last_login] : Timeout'


def _is_ip(value):
    try:
        ip_address(value)
        return True
    except ValueError:
        return False


def _incident_ip(message):
    """Server IP from a show logs incident, e.g. 'Log server is disconnected (IP: 10.1.1.1)'."""
    found = re.search(r'IP:\s*([0-9A-Fa-f:.]+)', message)
    return found.group(1) if found else None


def login_filter(name):
    """Audit-log filter for one administrator's logins (login_products).

    A quoted value is an exact match, so "admin" does not also match
    "admin2". Other products are dropped in the query rather than in Python,
    so the newest matching record is always on the first page.
    """
    products = ' OR '.join(f'product:"{p}"' for p in login_products)
    return f'administrator:"{name}" AND operation:"Log In" AND ({products})'


def excluded(name):
    """The exclude_admins entry matching name (case-insensitive, wildcards allowed)."""
    return next((p for p in exclude_admins if fnmatchcase(name.lower(), p.lower())), None)


def _name(value):
    """Profile name from a profile object, or a list of them (SMS)."""
    if isinstance(value, dict):
        return value.get('name', '')
    if isinstance(value, list):
        return ', '.join(filter(None, (_name(v) for v in value)))
    return value or ''


class Checkpoint(Funcs):

    @staticmethod
    def _decode(output):
        payload = json.loads(output)
        if isinstance(payload, dict) and payload.get('code'):
            raise RuntimeError(
                f"Management API error {payload['code']}: {payload.get('message', '')}")
        return payload

    # one API session for the whole run: System Data on an MDM (it sees the
    # administrators and the audit logs of every domain), the default on an SMS
    def login(self):
        domain = '' if self.sms else "-d 'System Data' "
        payload = self._decode(self.runcmd(
            f'mgmt_cli login -r true {domain}session-timeout {session_timeout} --format json'))
        self.sid = payload['sid']
        # mgmt_cli needs the API port when it is not given -r true
        port = re.search(r':(\d+)/', payload.get('url', ''))
        self.api_port = port.group(1) if port else '443'
        logger.info('[login] %s session, port %s, timeout %ss',
                    'SMS' if self.sms else 'System Data', self.api_port, session_timeout)

    def logout(self):
        if not self.sid:
            return
        try:
            self._mgmt_cli('logout')
            logger.info('[logout] session closed')
        except Exception:
            logger.exception('[logout] could not close the session; it expires after %ss',
                             session_timeout)
        self.sid = ''

    def _mgmt_cli(self, *words):
        """Run one mgmt_cli call on the run's session and return the decoded JSON."""
        if not self.sid:
            raise RuntimeError('no API session; login() first')
        cmd = (f'mgmt_cli --session-id {shlex.quote(self.sid)} --port {self.api_port} '
               + ' '.join(shlex.quote(str(w)) for w in words)
               + ' --format json')
        return self._decode(self.runcmd(cmd, secret=self.sid))

    def window(self):
        """UTC [start, end] of the audit search, as the API's ISO-8601 strings."""
        now = datetime.now(timezone.utc).replace(microsecond=0)
        self.start = (now - timedelta(days=self.days)).strftime(ISO)
        self.end = now.strftime(ISO)
        # administrators created after this, with no login yet, are 'new' (no strike)
        self.grace_start = (now - timedelta(days=new_admin_grace_days)).strftime(ISO)
        # how far back to look for the last login of an inactive administrator
        self.history_start = (now - timedelta(days=last_login_days)).strftime(ISO)
        logger.info('[window] %s -> %s (%s days), grace from %s, last login since %s',
                    self.start, self.end, self.days, self.grace_start, self.history_start)

    def _objects(self, command):
        """Every object from a paginated 'show <command>' (full details)."""
        found, offset, limit = [], 0, 500
        while True:
            payload = self._mgmt_cli('show', command, 'details-level', 'full',
                                     'limit', limit, 'offset', offset)
            page = payload.get('objects')
            if not isinstance(page, list):
                raise ValueError(f'show {command} returned no object list')
            found.extend(page)
            if not page or len(found) >= payload.get('total', len(found)):
                return found
            offset += len(page)

    # show logs only takes log server IPs: turn -l names (MDM1, MLM1) into IPs
    def resolve_log_servers(self):
        names = [s for s in self.log_servers if not _is_ip(s)]
        known = {}
        if names:
            # MDS / MLM servers (MDM only), then every other Check Point host
            # (domain servers appear as e.g. H1_._._HOME, so H1 matches too)
            for command in ([] if self.sms else ['mdss']) + ['checkpoint-hosts']:
                for obj in self._objects(command):
                    ip = obj.get('ipv4-address')
                    if ip:
                        known.setdefault(obj['name'].lower(), ip)
                        known.setdefault(obj['name'].split('_._._')[0].lower(), ip)
        self.log_server_ips = []
        for server in self.log_servers:
            if _is_ip(server):
                self.log_server_ips.append(server)
            elif server.lower() in known:
                self.log_server_ips.append(known[server.lower()])
            else:
                raise ValueError(f'unknown log server {server!r}; known: '
                                 + ', '.join(sorted(set(known) - {k for k in known if '_._._' in k})))
        logger.info('[log_servers] %s -> %s', self.log_servers or 'all', self.log_server_ips or 'all')

    # every administrator, from the paginated 'show administrators'
    def administrators(self):
        found = self._objects('administrators')

        for a in found:
            created = a.get('meta-info', {}).get('creation-time', {}).get('posix')
            auth = a.get('authentication-method', '')
            pattern = excluded(a['name'])
            if pattern:
                status, note = 'skipped', f'exclude_admins: {pattern}'
            elif auth in skip_auth_methods:
                status, note = 'skipped', f'authentication: {auth}'
            else:
                status, note = '', ''
            self.admins[a['name']] = {
                'name': a['name'],
                # the address warning / deletion notices are sent to
                'email': (a.get('email') or '').strip(),
                'authentication': auth,
                'profile': _name(a.get('multi-domain-profile') or a.get('permissions-profile')),
                'created': (datetime.fromtimestamp(created / 1000, timezone.utc).strftime(ISO)
                            if created else ''),
                'comments': a.get('comments', ''),
                'last_login': '',
                'product': '',
                'log_server': '',
                'client_ip': '',
                'status': status,
                'note': note,
                'strikes': 0,
            }
        logger.info('[administrators] %s found, skipped %s', len(found),
                    [n for n, a in self.admins.items() if a['status'] == 'skipped'])

    def to_audit(self):
        """Administrators whose logins are checked."""
        return [n for n, a in self.admins.items() if a['status'] != 'skipped']

    # remove an administrator; a session discards unpublished changes at
    # logout, so each deletion is published on its own
    def delete_admin(self, name):
        self._mgmt_cli('delete', 'administrator', 'name', name)
        try:
            self._mgmt_cli('publish')
        except Exception:
            self._mgmt_cli('discard')
            raise
        logger.info('[delete_admin] deleted and published %s', name)

    def _latest_login(self, name, start, end):
        """Newest login record (login_products) for name between two UTC timestamps.

        Returns (record or None, incidents). incidents lists log servers the
        query could not search (e.g. DISCONNECTED_SOLR_SERVER): when it is not
        empty, "no record" does not mean "no login".
        """
        # the System Data session sees the audit logs of every domain; -l
        # narrows the search to given log servers (by IP). Results are newest first.
        frame = ['new-query.time-frame', 'custom',
                 'new-query.custom-start', start, 'new-query.custom-end', end]
        servers = [w for i, ip in enumerate(self.log_server_ips, 1)
                   for w in (f'new-query.log-servers.{i}', ip)]
        payload = self._mgmt_cli(
            'show', 'logs', 'new-query.type', 'audit', *frame, *servers,
            'new-query.filter', login_filter(name),
            'new-query.max-logs-per-request', 10)
        reported = [i.get('message') or i.get('code', 'unknown incident')
                    for i in payload.get('incidents') or [] if isinstance(i, dict)]
        # the API leaves 'logs' out entirely when a log server is disconnected
        logs = payload.get('logs', [] if reported else None)
        if not isinstance(logs, list):
            raise ValueError(f'show logs returned no log list: {json.dumps(payload)[:500]}')
        # belt and braces: keep only records for exactly this administrator
        hit = next((log for log in logs
                    if str(log.get('administrator', '')).lower() == name.lower()), None)
        # servers that hold no audit logs (ignore_log_servers) cannot hide a login
        incidents = [m for m in reported if _incident_ip(m) not in ignore_log_servers]
        if len(incidents) < len(reported):
            logger.info('[last_login] %s : ignored (ignore_log_servers) : %s', name,
                        [m for m in reported if m not in incidents])
        if incidents:
            self.log_incidents.update(incidents)
            logger.warning('[last_login] %s : incomplete audit logs : %s', name, incidents)
        return hit, incidents

    def _retry_shorter(self, name, start, end):
        """After a timeout, search smaller slices newest first, sharing endpoints."""
        oldest = datetime.strptime(start, ISO)
        cursor = datetime.strptime(end, ISO)
        span = cursor - oldest
        incidents = []
        for attempt in range(1, timeout_retries + 1):
            seconds = max(1, int(span.total_seconds()) // 2)
            width = min(timedelta(days=180), timedelta(seconds=seconds))
            while True:
                lower = max(oldest, cursor - width)
                logger.info('[retry] %s : step %s/%s : %s -> %s',
                            name, attempt, timeout_retries, lower.strftime(ISO), cursor.strftime(ISO))
                try:
                    hit, reported = self._latest_login(name, lower.strftime(ISO), cursor.strftime(ISO))
                except TimeoutExpired:
                    if attempt == timeout_retries:
                        raise
                    span = cursor - lower
                    break  # narrow the outstanding slice, keeping completed coverage
                incidents.extend(m for m in reported if m not in incidents)
                if hit or lower == oldest:
                    return hit, incidents
                cursor = lower

    def audit_logins(self, names):
        """Every administrator's login check, in three passes:

        1. the window search for each (workers in parallel): decides the status
        2. timed-out window searches in smaller slices (slow_workers)
        3. the last login (last_login_days) of every inactive / new one
           (slow_workers): report only, and the slowest search, so it runs last
           and never competes with the searches that decide a status
        """
        self.mp(self.last_login, names)
        timed_out = [n for n in names if self.failures.get(n) == TIMEOUT]
        if timed_out and timeout_retries > 0:
            logger.warning('[retry] %s timed-out window search(es), %s in parallel: %s',
                           len(timed_out), slow_workers, timed_out)
            self.mp(self.retry_login, timed_out, slow_workers)
        timed_out = [n for n in names if self.failures.get(n) == TIMEOUT]
        if timed_out:
            logger.error('[retry] still timing out after %s retries: %s', timeout_retries, timed_out)
        if last_login_days > self.days:
            older = [n for n in names if self.admins[n]['status'] in ('inactive', 'new')]
            logger.info('[history] last login since %s for %s inactive / new, %s in parallel',
                        self.history_start, len(older), slow_workers)
            self.mp(self.history_login, older, slow_workers)

    def retry_login(self, name):
        self.last_login(name, retry=True)

    # login (login_products) inside the window for one administrator: sets its status
    def last_login(self, name, retry=False):
        new_tag()  # log tag for this administrator's lines
        logger.info('[last_login] admin=%s%s', name, ' (retry)' if retry else '')
        admin = self.admins[name]
        if retry:
            self.failures.pop(name, None)
            admin['status'] = ''
        try:
            if '"' in name:
                raise ValueError('name contains a double quote; cannot build an audit filter')
            search = self._retry_shorter if retry else self._latest_login
            hit, incidents = search(name, self.start, self.end)
            if hit:
                # a login on any reachable log server is enough
                admin['status'] = 'active'
                self._found(admin, hit)
            elif incidents:
                # the login may be on the server that could not be searched
                admin['status'] = 'error'
                self.failures[name] = f"[last_login] : audit logs incomplete : {'; '.join(incidents)}"
            elif admin['created'] and admin['created'] >= self.grace_start:
                admin['status'] = 'new'  # created recently, no login yet
            else:
                admin['status'] = 'inactive'
            detail = self.failures.get(name) or admin['last_login'] or f'none in {self.days} days'
            logger.info('[last_login] %s : %s %s', name, admin['status'], detail)

        except TimeoutExpired:
            logger.error('[last_login] Timeout : %s%s', name, ' (retry)' if retry else '')
            admin['status'] = 'error'
            self.failures[name] = TIMEOUT
        except Exception as e:
            logger.exception('[last_login] %s', name)
            admin['status'] = 'error'
            self.failures[name] = f'[last_login] : Error : {e}'
        finally:
            if not retry:
                with self.progress_lock:
                    self.processed += 1
                    done = self.processed
                logger.info('[progress] %s/%s administrators processed (%s: %s)',
                            done, self.total, name, admin['status'])

    # last login before the window of an inactive / new administrator. Only
    # fills in the report, so a failure leaves the last login unknown instead
    # of making it an error.
    def history_login(self, name):
        new_tag()
        admin = self.admins[name]
        hit = None
        try:
            try:
                hit, incidents = self._latest_login(name, self.history_start, self.end)
            except TimeoutExpired:
                if timeout_retries <= 0:
                    raise
                hit, incidents = self._retry_shorter(name, self.history_start, self.end)
            if incidents:
                admin['note'] = ('more recent login possible (audit logs incomplete)' if hit
                                 else 'last login unknown (audit logs incomplete)')
        except TimeoutExpired:
            logger.warning('[history] %s : last login search timed out', name)
            admin['note'] = 'last login unknown (search timed out)'
        except Exception as e:
            logger.warning('[history] %s : last login search failed: %s', name, e)
            admin['note'] = 'last login unknown (search failed)'
        if hit:
            admin['status'] = 'inactive'  # logged in before, so not 'new'
            self._found(admin, hit)
        logger.info('[history] %s : %s %s', name, admin['status'],
                    admin['last_login'] or admin['note'] or f'none in {last_login_days} days')

    @staticmethod
    def _found(admin, hit):
        admin.update(last_login=hit.get('time', ''),
                     product=hit.get('product', ''),
                     log_server=hit.get('orig_log_server', ''),
                     client_ip=hit.get('client_ip', ''))
