"""Upload the finished report pdf to nginx (WebDAV PUT), where people can read it.

When upload_url is set in config.py, every run (-nu for none) that wrote its pdf PUTs
it, and nothing else, to

    <upload_url><server>/log_filter_<YYYYmmdd-HHMMSS>[_<-sub text> <-T text>].pdf

with 'Authorization: Bearer <upload_token>'. A -d run (log servers of whole domains,
distribute.py) uploads every file of output/ instead (combined pdf, one pdf per log
server, the csv / json files, commands.sh, logs) into the folder

    <upload_url><server>/log_filter_<YYYYmmdd-HHMMSS>[_<-sub text> <-T text>]/

Every run keeps its own file (or folder), so a listing of the server's folder shows
its reports newest first. After the PUT the uploader lists every server's folder
(nginx autoindex, JSON) and DELETEs every file there older than upload_keep_days, and
a server folder left empty (default 7: nginx only holds the last week, even for a
server that stopped uploading, with no cron job on the nginx host; 0 keeps
everything).

nginx writes each PUT to a temporary file and renames it, so a reader never gets
half a file. Each server gets its own folder (its host name).

An nginx location that accepts it (dav_methods PUT DELETE, autoindex_format json)
is in README.md.

upload_mirrors in config.py (a list of (url, token)) repeats the upload, and the
clean-up, on every further nginx server.
Each is tried even when one before it failed; the upload only counts as done when
all of them worked.

Every request is logged to log.log: method, URL, size, HTTP status and time, each
retry, the folder listing and every file deleted.
"""
import http.client
import json
import os
import re
import socket
import ssl
import time
from datetime import datetime
from pathlib import Path
from email.utils import parsedate_to_datetime
from urllib.parse import quote, urlsplit

import config
from config import fout
from funcs import State, logger


def setting(name, default):
    """A config.py value, read when it is needed (config_local.py and the tests can change it)."""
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


def slug(text, limit=60):
    """-T text as a file name part: [A-Za-z0-9._-] only, '' when nothing is left."""
    return re.sub(r'[^A-Za-z0-9._-]+', '-', (text or '').strip()).strip('-._')[:limit].strip('-._')


def remote_name(tag='', when=None):
    """log_filter_<YYYYmmdd-HHMMSS>[_<tag>].pdf: the name the pdf gets on nginx."""
    stamp = (when or datetime.now()).strftime('%Y%m%d-%H%M%S')
    tag = slug(tag)
    return f'log_filter_{stamp}_{tag}.pdf' if tag else f'log_filter_{stamp}.pdf'


def listing_time(text):
    """nginx autoindex mtime ('Mon, 16 Nov 2026 15:04:05 GMT') as epoch seconds; None if unreadable."""
    try:
        return parsedate_to_datetime(text).timestamp()
    except (TypeError, ValueError, IndexError):
        return None


class Uploader:
    """PUT / DELETE / folder listing against one nginx WebDAV location, plus its mirrors."""

    AGENT = 'log_filter'
    LOCATION = '/log_filter-upload/'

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
        headers = {'Authorization': f'Bearer {self.token}', 'User-Agent': self.AGENT}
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

    def _publish_one(self, server, items, keep, keep_days):
        """Every (parts, local file) of items as <server>/<parts...>, then the clean-up
        (keep: the name in <server>/ this upload made); (bytes sent, deleted names)."""
        sent = 0
        for parts, src in items:
            self.put([server] + list(parts), src)
            sent += os.path.getsize(src)
        gone = self.prune_all(server, keep_days, keep={keep})
        return sent, gone


class Upload(State):

    def upload_items(self):
        """(name made in <server>/, [(parts, local file)]): the finished pdf as
        log_filter_<stamp>[_tag].pdf, or with upload_all (-d runs) every file of output/
        in the folder log_filter_<stamp>[_tag]/."""
        name = remote_name(self.tag)
        if not self.upload_all:
            return name, [([name], self.pdf)]
        folder = name[:-len('.pdf')]
        return folder, [([folder, p.name], str(p)) for p in sorted(Path(fout).iterdir()) if p.is_file()]

    def upload_results(self):
        """The finished pdf (-d runs: every file of output/) to <upload_url><host name>/.
        Sets self.uploaded (False only when the upload was attempted and failed) and
        returns a note for the log."""
        self.uploaded = True
        if not self.upload_on:
            note = 'off (-nu)' if self.no_upload else 'off (upload_url is empty)'
            logger.info('[upload] %s', note)
            return note
        if not self.upload_all and not (self.pdf and os.path.isfile(self.pdf)):
            logger.error('[upload] NOT done: no finished pdf to upload (%s)', self.pdf or 'pdf failed')
            self.uploaded = False
            return 'NOT done'
        server = socket.gethostname().split('.')[0] or 'server'
        name, items = self.upload_items()
        keep_days = setting('upload_keep_days', 7)
        try:
            up = Uploader()
            logger.info('[upload] %s file(s), %s -> %s, token ...%s, verify=%s, timeout=%ss, '
                        'retries=%s, keep %s day(s)\n%s', len(items),
                        size_text(sum(os.path.getsize(src) for _, src in items)),
                        up.where(server, name), up.token[-4:], setting('upload_verify', False),
                        up.timeout, up.retries, keep_days,
                        '\n'.join(f'  {src} ({size_text(os.path.getsize(src))})' for _, src in items))
            start = time.time()
            sent, gone = up.publish(server, items, name, keep_days)
        except Exception as e:
            logger.error('[upload] NOT done: %s: %s', type(e).__name__, e)
            self.uploaded = False
            return 'NOT done'
        msg = f'done: {name} ({size_text(sent)}) to {up.where(server, "")} in {time.time() - start:.1f}s'
        if gone:
            msg += f', deleted {len(gone)} older than {keep_days} day(s): {" ".join(gone)}'
        logger.info('[upload] %s', msg)
        return msg
