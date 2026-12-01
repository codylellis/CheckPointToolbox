"""Upload the run's files to nginx (WebDAV PUT), so people can read them on a web server.

When upload_url is set in config.py, every full run (-nu for none; -d runs
are partial and never upload) PUTs its files to <upload_url><server>/ with
'Authorization: Bearer <upload_token>':

  1. ike_expire.csv / .pdf and ike_expire.html
  2. summary.json last (server, build, run time, thresholds, every certificate,
     failures): a page that reads it only sees it change once every file it
     names is there
  3. lists the folder (nginx autoindex, JSON) and DELETEs what this run did not
     write

nginx writes each PUT to a temporary file and renames it, so a reader never
gets half a file. A failed PUT stops the upload before summary.json and the
deletes, so the folder keeps the last complete run's summary.

Each server gets its own folder (its host name), so two MDSes never delete
each other's files.

nginx side: see the example location in README.md.

upload_mirrors in config.py (a list of (url, token)) repeats the whole upload,
same order and deletes, to every further nginx (a second site or a test server).
Each is tried even when one before it failed;
the upload only counts as done when all of them worked.
"""
import http.client
import json
import os
import ssl
import time
from urllib.parse import quote, urlsplit

from certs import counts
from config import (upload_mirrors, upload_retries, upload_retry_wait, upload_timeout, upload_token, upload_url,
                    upload_verify)
from log import logger
from version import BUILD

SUMMARY = 'summary.json'


class UploadError(Exception):
    pass


def size_text(n):
    """A byte count as '512 B', '14.2 KB' or '26.3 MB'."""
    if n < 1024:
        return f'{n} B'
    if n < 1024 ** 2:
        return f'{n / 1024:.1f} KB'
    return f'{n / 1024 ** 2:.1f} MB'


def write_summary(path, server, started, rows, checked, failed, files, warn_days, alert_days):
    """summary.json: what the page at /ike_expire/ shows for this server."""
    data = {
        'server': server,
        'build': BUILD,
        'started': int(started),
        'finished': int(time.time()),
        'warn_days': warn_days,
        'alert_days': alert_days,
        'checked': list(checked),
        'failed': list(failed),
        'counts': counts(rows),
        'certs': rows,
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
        headers = {'Authorization': f'Bearer {self.token}', 'User-Agent': 'ike_expire'}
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
                404: '(no such location: check upload_url and nginx)',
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
