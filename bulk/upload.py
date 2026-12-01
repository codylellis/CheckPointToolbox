"""Upload a run's results to nginx (WebDAV PUT), where people read them at /bulk/.

When upload_url is set in config.py, every run that ran a command (-c / -f; -nu for
none) PUTs, to <upload_url><server>/<run folder>[_<-sub label>]/ with 'Authorization:
Bearer <upload_token>':

  1. report.html (every gateway's status and output), mail/bulk.pdf and the zip
     of every output file (mail/bulk_<time>.zip)
  2. summary.json last (run, -sub label, target, command, counts, every gateway's status,
     failures, files): the page at /bulk/ reads it, so a run only shows up once
     every file it names is there
  3. lists every server's folder (nginx autoindex, JSON) and DELETEs every run folder
     there older than upload_keep_days, and a server folder left empty (7: nginx only
     holds the last week, even for a server that stopped uploading; no cron needed; 0 keeps
     everything)

Runs that only move / start a file (-mv / -rm / -ex) or rebuild the inventory (-g)
have no output and upload nothing. Runs started by another tool (--caller /
--run-dir) upload nothing either: that tool publishes its own results.

nginx writes each PUT to a temporary file and renames it, so a reader never gets
half a file. A failed PUT stops that target's upload before summary.json and the
clean-up. A failed upload is logged and makes the exit code 2.

The upload runs before the mail: the Summary (the only mail) links the run's page on
every target (page_url: <x>-upload/ -> <x>/#<server>/<run folder>), or says why the
files were not uploaded and where they are on the management server.

nginx side: a WebDAV location (e.g. /bulk-upload/) with dav_methods PUT DELETE,
create_full_put_path on, autoindex_format json and a bearer token check; see the
README for an example.

upload_mirrors in config.py (a list of (url, token)) repeats the whole upload, same
order and clean-up, on every further nginx. Each is tried even when one before it
failed; the upload only counts as done when all of them worked.

Every request is logged: method, URL, size, HTTP status and time, each retry, the
folder listing and every folder deleted.
"""
import http.client
import json
import os
import re
import socket
import ssl
import time
from datetime import datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import quote, urlsplit

import config
from funcs import State, logger
from mail import REPORT
from pdf import PDF
from runs import DEFAULT_CALLER
from version import BUILD

SUMMARY = 'summary.json'


def setting(name, default):
    """A config.py value; an older config.py without it gets the default."""
    return getattr(config, name, default)


class UploadError(Exception):
    pass


def size_text(n):
    """A byte count as '512 B', '14.2 KB' or '26.3 MB'."""
    if n < 1024:
        return f'{n} B'
    if n < 1024 ** 2:
        return f'{n / 1024:.1f} KB'
    return f'{n / 1024 ** 2:.1f} MB'


def listing_time(text):
    """nginx autoindex mtime ('Mon, 16 Nov 2026 15:04:05 GMT') as epoch seconds; None if unreadable."""
    try:
        return parsedate_to_datetime(text).timestamp()
    except (TypeError, ValueError, IndexError):
        return None


class Uploader:
    """PUT / DELETE / folder listing against one nginx WebDAV location, plus its mirrors."""

    USER_AGENT = 'bulk'
    LOCATION = '/bulk-upload/'

    def __init__(self, url=None, token=None, mirrors=None):
        if mirrors is None:                      # the configured target: upload_url + upload_mirrors
            mirrors = setting('upload_mirrors', []) if url is None else ()
        url = setting('upload_url', '') if url is None else url
        u = urlsplit(url)
        if u.scheme not in ('http', 'https') or not u.hostname:
            raise UploadError(f'upload_url {url!r} is not an http(s) URL')
        self.url = url
        self.mirrors = [Uploader(m_url, m_token, mirrors=()) for m_url, m_token in mirrors]
        self.scheme, self.host, self.port = u.scheme, u.hostname, u.port
        self.base = u.path.rstrip('/') + '/'
        self.token = setting('upload_token', '') if token is None else token
        self.timeout = setting('upload_timeout', 60)
        self.retries = setting('upload_retries', 2)
        self.retry_wait = setting('upload_retry_wait', 10)
        verify = setting('upload_verify', False)
        self.context = None
        if self.scheme == 'https':
            if verify is False:                 # like curl -k
                self.context = ssl._create_unverified_context()
            elif isinstance(verify, str) and verify:
                self.context = ssl.create_default_context(cafile=verify)
            else:
                self.context = ssl.create_default_context()

    def _connect(self):
        if self.scheme == 'https':
            return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout,
                                               context=self.context)
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def path(self, *parts):
        """URL path of <base>/<parts...>; a trailing '' gives a folder URL."""
        return self.base + '/'.join(quote(p) for p in parts)

    def full(self, path):
        port = f':{self.port}' if self.port else ''
        return f'{self.scheme}://{self.host}{port}{path}'

    def request(self, method, path, src=None):
        """One request (src: a local file for PUT); (status, body). Connection errors
        and 5xx answers are retried upload_retries times, upload_retry_wait s apart."""
        headers = {'Authorization': f'Bearer {self.token}', 'User-Agent': self.USER_AGENT}
        size = os.path.getsize(src) if src else 0
        for attempt in range(self.retries + 1):
            start = time.time()
            logger.debug('[upload] %s %s%s (attempt %s/%s)', method, self.full(path),
                         f' {size_text(size)}' if src else '', attempt + 1, self.retries + 1)
            conn = self._connect()
            try:
                if src:
                    headers['Content-Length'] = str(size)
                    with open(src, 'rb') as f:
                        conn.request(method, path, body=f, headers=headers)
                        r = conn.getresponse()
                else:
                    conn.request(method, path, headers=headers)
                    r = conn.getresponse()
                status, body = r.status, r.read()
            except (OSError, http.client.HTTPException) as e:
                status, body = None, f'{type(e).__name__}: {e}'.encode()
            finally:
                conn.close()
            took = time.time() - start
            if status is not None and status < 500:
                logger.info('[upload] %s %s -> HTTP %s (%s%.2fs)', method, self.full(path), status,
                            f'{size_text(size)}, ' if src else f'{size_text(len(body))} back, ', took)
                return status, body
            why = f'HTTP {status}' if status else body.decode(errors='replace')
            if attempt < self.retries:
                logger.warning('[upload] %s %s: %s after %.2fs, retry %s/%s in %ss', method,
                               self.full(path), why, took, attempt + 1, self.retries, self.retry_wait)
                time.sleep(self.retry_wait)
                continue
            logger.error('[upload] %s %s: %s after %.2fs, no retries left', method,
                         self.full(path), why, took)
            raise UploadError(f'{method} {self.full(path)}: {why}')

    def put(self, parts, src):
        path = self.path(*parts)
        status, body = self.request('PUT', path, src)
        if status not in (200, 201, 204):
            raise UploadError(f'PUT {self.full(path)}: HTTP {status} {self._why(status, body)}')

    def listing(self, parts):
        """[{name, type, mtime (epoch or None), size}] of the folder <base><parts>/ (nginx
        autoindex_format json); [] when the folder does not exist."""
        path = self.path(*parts, '')
        status, body = self.request('GET', path)
        if status == 404:
            return []
        if status != 200:
            raise UploadError(f'GET {self.full(path)}: HTTP {status} {self._why(status, body)}')
        try:
            items = json.loads(body)
            return [{'name': it['name'], 'type': it.get('type', ''),
                     'mtime': listing_time(it.get('mtime')), 'size': it.get('size')} for it in items]
        except (ValueError, TypeError, KeyError):
            raise UploadError(f'GET {self.full(path)}: not an nginx JSON listing (autoindex_format json)')

    def delete(self, parts, folder=False):
        """DELETE a file, or a whole folder (folder=True: trailing '/', nginx deletes it recursively)."""
        path = self.path(*parts, '') if folder else self.path(*parts)
        status, body = self.request('DELETE', path)
        if status not in (200, 204, 404):
            raise UploadError(f'DELETE {self.full(path)}: HTTP {status} {self._why(status, body)}')

    def _why(self, status, body):
        hint = {401: '(upload_token not accepted)', 403: '(forbidden: nginx dav_methods / folder permissions)',
                404: f'(no such location: nginx {self.LOCATION})',
                405: '(method not allowed: nginx dav_methods)',
                409: '(conflict: nginx create_full_put_path)',
                413: '(too large: nginx client_max_body_size)'}.get(status, '')
        text = body.decode(errors='replace').strip()
        return hint or text[:200]

    def targets(self):
        """This upload_url, then every upload_mirrors one."""
        return [self] + self.mirrors

    def where(self, *parts):
        """'<url><parts>' of every target, for the log."""
        rel = '/'.join(parts)
        return ' + '.join(f'{up.url}{rel}' for up in self.targets())

    def publish(self, *args):
        """_publish_one(*args) on every target, each tried even when one before it failed;
        upload_url's result; UploadError naming every target that failed."""
        result, failed = None, []
        for up in self.targets():
            start = time.time()
            logger.info('[upload] %s: start', up.url)
            try:
                r = up._publish_one(*args)
            except UploadError as e:
                logger.error('[upload] %s: NOT done after %.1fs: %s', up.url, time.time() - start, e)
                failed.append(f'{up.host}: {e}')
                continue
            logger.info('[upload] %s: done in %.1fs', up.url, time.time() - start)
            if up is self:
                result = r
        if failed:
            raise UploadError('; '.join(failed))
        return result

    def prune(self, parts, keep_days, keep=()):
        """DELETE what is in <base><parts>/ last modified more than keep_days ago (folders
        recursively), except the names in keep; (names deleted, items left). 0 / None keeps everything."""
        if not keep_days or keep_days <= 0:
            logger.info('[upload] %s %s/: keeping everything (upload_keep_days=%s)', self.host,
                        '/'.join(parts), keep_days)
            return [], None
        items = self.listing(parts)
        cutoff = time.time() - keep_days * 86400
        old = sorted((it for it in items if it['name'] not in keep
                      and it['mtime'] is not None and it['mtime'] < cutoff), key=lambda it: it['name'])
        logger.info('[upload] %s %s/: %s item(s), %s older than %s day(s) to delete', self.host,
                    '/'.join(parts), len(items), len(old), keep_days)
        for it in old:
            folder = it['type'] == 'directory'
            self.delete(list(parts) + [it['name']], folder=folder)
            logger.info('[upload] deleted %s %s/%s%s (last modified %s)', self.host, '/'.join(parts),
                        it['name'], '/' if folder else '',
                        datetime.fromtimestamp(it['mtime']).strftime('%Y-%m-%d %H:%M'))
        return [it['name'] for it in old], len(items) - len(old)

    def prune_all(self, server, keep_days, keep=()):
        """prune() every server's folder, not only this one's, so nginx holds at most
        keep_days even for a server that stopped uploading (no cron needed on the nginx
        host). keep only applies to this server's folder. Another server's folder left
        empty is deleted too. The names deleted ('<server>/<name>' for other servers)."""
        if not keep_days or keep_days <= 0:
            logger.info('[upload] %s: keeping everything (upload_keep_days=%s)', self.host, keep_days)
            return []
        servers = sorted(it['name'] for it in self.listing([]) if it['type'] == 'directory')
        if server not in servers:
            servers.append(server)
        logger.info('[upload] %s: retention %s day(s) over %s server folder(s): %s', self.host,
                    keep_days, len(servers), ' '.join(servers))
        gone = []
        for srv in servers:
            mine = srv == server
            names, left = self.prune([srv], keep_days, keep=keep if mine else ())
            gone += names if mine else [f'{srv}/{n}' for n in names]
            if not mine and left == 0:
                self.delete([srv], folder=True)
                logger.info('[upload] deleted %s %s/ (empty: nothing newer than %s day(s))',
                            self.host, srv, keep_days)
                gone.append(f'{srv}/')
        return gone

    def _publish_one(self, server, run, files, summary, keep_days):
        """files, then summary, into <server>/<run>/, then the clean-up of <server>/;
        (bytes sent, deleted names)."""
        sent = 0
        for f in files + [summary]:
            self.put([server, run, os.path.basename(f)], f)
            sent += os.path.getsize(f)
        gone = self.prune_all(server, keep_days, keep={run})
        return sent, gone


def write_summary(path, bulk, files, run):
    """summary.json: what the page at /bulk/ shows for this run."""
    results = bulk._results()
    counts = {label: n for n, label in bulk._totals(results)}
    data = {
        'build': BUILD,
        'server': server_name(),
        'run': run,
        'label': bulk.label,
        'started': int(bulk.started),
        'finished': int(time.time()),
        'target': bulk.targetdomain,
        'mode': 'SMS' if bulk.sms else 'MDM',
        'command': bulk.command,
        'inventory': list(bulk.invfiles),
        'counts': counts,
        'gateways': [{'domain': d, 'gateway': gw, 'status': s, 'lines': len(lines)}
                     for d, gw, s, lines in results],
        'failures': [{'gateway': gw, 'reason': r} for gw, r in sorted(bulk.failures.items())],
        'files': [{'name': os.path.basename(f), 'size': os.path.getsize(f)} for f in files],
    }
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=1)
    return path


def slug(text, limit=60):
    """-sub text as a folder name part: [A-Za-z0-9._-] only, '' when nothing is left."""
    return re.sub(r'[^A-Za-z0-9._-]+', '-', (text or '').strip()).strip('-._')[:limit].strip('-._')


def server_name():
    return socket.gethostname().split('.')[0] or 'server'


def page_url(url, server, run):
    """Where people read an uploaded run: the WebDAV location <x>-upload/ becomes the page
    <x>/#<server>/<run> (/bulk/ opens that run); a url that does not end in -upload/ is
    given back with the run folder."""
    base = url.rstrip('/')
    if base.endswith('-upload'):
        return f'{base[:-len("-upload")]}/#{quote(server)}/{quote(run)}'
    return f'{base}/{quote(server)}/{quote(run)}/'


class Upload(State):

    def upload_files(self):
        """What a run uploads besides summary.json: report.html, the pdf and the zip."""
        out = Path(self.fout)
        files = [out / REPORT, out / PDF]
        if self.archive is not None:
            files.append(Path(self.archive))
        return [str(f) for f in files if f.is_file()]

    def upload_results(self):
        """The run's report, pdf, zip and summary.json to <upload_url><host>/<run folder>/.
        Sets self.uploaded (False only when the upload was attempted and failed),
        self.upload_pages (the run's /bulk/ page on every target, once uploaded) and
        self.upload_note (why nothing was uploaded), for the Summary mail; returns a note
        for the log."""
        self.uploaded = True
        self.upload_pages = ()
        self.upload_note = ''
        run = self.runctx
        # (the log's note, the Summary's)
        if not self.upload_on:
            note, why = (('off (-nu)', 'not uploaded: -nu') if self.no_upload else
                         ('off (upload_url is empty)', 'not uploaded: upload_url is empty'))
        elif self.command is None:
            note, why = ('nothing to upload: no command output (-mv / -g run)',
                         'not uploaded: -mv / -g runs upload nothing')
        elif run is not None and (run.owned or run.caller != DEFAULT_CALLER):
            note, why = (f'off: called by {run.caller}, which keeps its own results',
                         f'not uploaded: started by {run.caller}')
        else:
            note = why = None
        if note:
            logger.info('[upload] %s', note)
            self.upload_note = why
            return note

        server = server_name()
        name = run.name if run is not None else time.strftime(f'{DEFAULT_CALLER}_%Y%m%d-%H%M%S')
        if slug(self.label):                     # -sub: the nginx folder carries the label
            name = f'{name}_{slug(self.label)}'
        keep_days = setting('upload_keep_days', 7)
        files = self.upload_files()
        try:
            summary = write_summary(str(Path(self.fout) / SUMMARY), self, files, name)
            up = Uploader()
            logger.info('[upload] %s file(s) -> %s, token ...%s, verify=%s, timeout=%ss, '
                        'retries=%s, keep %s day(s)', len(files) + 1, up.where(server, name, ''),
                        up.token[-4:], setting('upload_verify', False), up.timeout, up.retries,
                        keep_days)
            for f in files + [summary]:
                logger.info('[upload]   %s (%s)', f, size_text(os.path.getsize(f)))
            start = time.time()
            sent, gone = up.publish(server, name, files, summary, keep_days)
        except Exception as e:
            logger.error('[upload] NOT done: %s: %s', type(e).__name__, e)
            self.uploaded = False
            self.upload_note = 'the upload to nginx failed, see run.log'
            return 'NOT done'
        self.upload_pages = tuple(page_url(t.url, server, name) for t in up.targets())
        msg = (f'done: {len(files) + 1} file(s), {size_text(sent)} to {up.where(server, name, "")} '
               f'in {time.time() - start:.1f}s')
        if gone:
            msg += f', deleted {len(gone)} older than {keep_days} day(s): {" ".join(gone)}'
        logger.info('[upload] %s', msg)
        return msg
