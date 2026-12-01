"""Upload the run's files to nginx (WebDAV PUT), where people read them at /admin_audit/.

When upload_url is set in config.py, every run (-nu for none) PUTs its files
to <upload_url><server>/ with 'Authorization: Bearer <upload_token>':

  1. admin_audit.html (the summary report as a page), admins.csv and the
     admins / inactive / deleted / notified / failures .json
  2. summary.json last (server, window, enforcement, counts, every
     administrator, deletions, notices, failures): the page at /admin_audit/
     reads it, so it only changes once every file it names is there
  3. lists the folder (nginx autoindex, JSON) and DELETEs what this run did not
     write

nginx writes each PUT to a temporary file and renames it, so a reader never
gets half a file. A failed PUT stops the upload before summary.json and the
deletes, so the folder keeps the last complete run's summary.

Each server gets its own folder (its host name), so two MDSes never delete
each other's files.

nginx side: a WebDAV location such as /admin_audit-upload/; README.md has an example.

upload_mirrors in config.py (a list of (url, token)) repeats the whole upload,
same order and deletes, to every further nginx. Each is tried even when one before it failed;
the upload only counts as done when all of them worked.
"""
import http.client
import json
import os
import ssl
import time
from urllib.parse import quote, urlsplit

from config import (delete_after, fout, upload_retries, upload_retry_wait, upload_timeout, upload_token,
                    upload_url, upload_verify)
try:
    from config import upload_mirrors
except ImportError:                              # a config.py from before upload_mirrors
    upload_mirrors = []
from funcs import LOGINS, State, logger
from report import COLUMNS, HTML
from version import BUILD

SUMMARY = 'summary.json'
# what a run uploads besides summary.json, in this order
FILES = [HTML, 'admins.csv', 'admins.json', 'inactive.json', 'deleted.json', 'notified.json', 'failures.json']


class UploadError(Exception):
    pass


def size_text(n):
    """A byte count as '512 B', '14.2 KB' or '26.3 MB'."""
    if n < 1024:
        return f'{n} B'
    if n < 1024 ** 2:
        return f'{n / 1024:.1f} KB'
    return f'{n / 1024 ** 2:.1f} MB'


def write_summary(path, audit, files):
    """summary.json: what the page at /admin_audit/ shows for this server."""
    counts = {}
    for a in audit.admins.values():
        counts[a['status']] = counts.get(a['status'], 0) + 1
    data = {
        'build': BUILD,
        'server': audit.hostname,
        'started': int(audit.started),
        'finished': int(time.time()),
        'window_start': audit.start,
        'window_end': audit.end,
        'days': audit.days,
        'logins': LOGINS,
        'log_servers': list(audit.log_servers),
        'mode': audit.mode(),
        'delete_after': delete_after,
        'counts': counts,
        'admins': [{c: a.get(c, '') for c in COLUMNS}
                   for a in sorted(audit.admins.values(), key=lambda a: a['name'].lower())],
        'deleted': audit.deleted,
        'notified': audit.notified,
        'failures': audit.failures,
        'log_incidents': sorted(audit.log_incidents),
        'files': [{'name': os.path.basename(f), 'size': os.path.getsize(f)} for f in files],
    }
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=1)
    return path


class Uploader:
    """PUT / DELETE / folder listing against the nginx WebDAV location at upload_url."""

    def __init__(self, url=None, token=None, verify=None, timeout=None, mirrors=None):
        if mirrors is None:                      # the configured target: upload_url + upload_mirrors
            mirrors = upload_mirrors if url is None else ()
        url = upload_url if url is None else url
        u = urlsplit(url)
        if u.scheme not in ('http', 'https') or not u.hostname:
            raise UploadError(f'upload_url {url!r} is not an http(s) URL')
        self.url = url
        self.mirrors = [Uploader(m_url, m_token, verify, timeout, mirrors=()) for m_url, m_token in mirrors]
        self.scheme, self.host, self.port = u.scheme, u.hostname, u.port
        self.base = u.path.rstrip('/') + '/'
        self.token = upload_token if token is None else token
        self.timeout = upload_timeout if timeout is None else timeout
        verify = upload_verify if verify is None else verify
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

    def request(self, method, path, src=None):
        """One request (src: a local file for PUT); (status, body). Connection errors
        and 5xx answers are retried upload_retries times, upload_retry_wait s apart."""
        headers = {'Authorization': f'Bearer {self.token}', 'User-Agent': 'admin_audit'}
        for attempt in range(upload_retries + 1):
            conn = self._connect()
            try:
                if src:
                    headers['Content-Length'] = str(os.path.getsize(src))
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
            if status is not None and status < 500:
                return status, body
            why = f'HTTP {status}' if status else body.decode(errors='replace')
            if attempt < upload_retries:
                logger.warning('[upload] %s %s: %s, retry %s/%s in %ss', method, path, why,
                               attempt + 1, upload_retries, upload_retry_wait)
                time.sleep(upload_retry_wait)
                continue
            raise UploadError(f'{method} {path}: {why}')

    def put(self, folder, src):
        path = self.path(folder, os.path.basename(src))
        status, body = self.request('PUT', path, src)
        if status not in (200, 201, 204):
            raise UploadError(f'PUT {path}: HTTP {status} {self._why(status, body)}')

    def listing(self, folder):
        """File names in <base><folder>/ (nginx autoindex_format json)."""
        path = self.path(folder, '')
        status, body = self.request('GET', path)
        if status != 200:
            raise UploadError(f'GET {path}: HTTP {status} {self._why(status, body)}')
        try:
            return [it['name'] for it in json.loads(body) if it.get('type') == 'file']
        except (ValueError, TypeError, KeyError):
            raise UploadError(f'GET {path}: not an nginx JSON listing (autoindex_format json)')

    def delete(self, folder, name):
        path = self.path(folder, name)
        status, body = self.request('DELETE', path)
        if status not in (200, 204, 404):
            raise UploadError(f'DELETE {path}: HTTP {status} {self._why(status, body)}')

    @staticmethod
    def _why(status, body):
        hint = {401: '(upload_token not accepted)', 403: '(forbidden: nginx dav_methods / folder permissions)',
                404: '(no such location: nginx /admin_audit-upload/)',
                405: '(method not allowed: nginx dav_methods)',
                413: '(too large: nginx client_max_body_size)'}.get(status, '')
        text = body.decode(errors='replace').strip()
        return hint or text[:200]

    def targets(self):
        """This upload_url, then every upload_mirrors one."""
        return [self] + self.mirrors

    def where(self, folder):
        """'<url><folder>/' of every target, for the log."""
        return ' + '.join(f'{up.url}{folder}/' for up in self.targets())

    def publish(self, folder, *args):
        """_publish_one to every target, each tried even when one before it failed; upload_url's
        (bytes sent, deleted); UploadError naming every target that failed."""
        result, failed = None, []
        for up in self.targets():
            try:
                r = up._publish_one(folder, *args)
            except UploadError as e:
                if self.mirrors:
                    logger.error('[upload] %s NOT done: %s', up.host, e)
                failed.append(f'{up.host}: {e}' if self.mirrors else str(e))
                continue
            if up is self:
                result = r
        if failed:
            raise UploadError('; '.join(failed))
        return result

    def _publish_one(self, folder, files, summary):
        """files, then summary, then delete the folder's other files; (bytes sent, deleted names)."""
        sent = 0
        for f in files:
            start = time.time()
            self.put(folder, f)
            sent += os.path.getsize(f)
            logger.info('[upload] %s %s/%s %s (%.1fs)', self.host, folder, os.path.basename(f),
                        size_text(os.path.getsize(f)), time.time() - start)
        self.put(folder, summary)
        keep = {os.path.basename(f) for f in files} | {os.path.basename(summary)}
        gone = sorted(n for n in self.listing(folder) if n not in keep)
        for n in gone:
            self.delete(folder, n)
            logger.info('[upload] deleted %s %s/%s (not written by this run)', self.host, folder, n)
        return sent + os.path.getsize(summary), gone


class Upload(State):

    def upload_results(self):
        """The run's files and summary.json to <upload_url><host name>/. Sets self.uploaded
        (False only when the upload was attempted and failed) and returns a note for the log."""
        self.uploaded = True
        if not self.upload_on:
            return 'off (-nu)' if self.no_upload else 'off (upload_url is empty)'
        files = [f'{fout}/{n}' for n in FILES if os.path.isfile(f'{fout}/{n}')]
        try:
            summary = write_summary(f'{fout}/{SUMMARY}', self, files)
            up = Uploader()
            logger.info('[upload] %s file(s) to %s', len(files) + 1, up.where(self.hostname))
            start = time.time()
            sent, gone = up.publish(self.hostname, files, summary)
        except Exception as e:
            logger.error('[upload] NOT done: %s: %s', type(e).__name__, e)
            self.uploaded = False
            return 'NOT done'
        msg = (f'done: {len(files) + 1} file(s), {size_text(sent)} to {up.where(self.hostname)} '
               f'in {time.time() - start:.1f}s')
        if gone:
            msg += f', deleted {len(gone)} old: {" ".join(gone)}'
        logger.info('[upload] %s', msg)
        return msg
