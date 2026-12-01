"""Upload the run's output/ tree to nginx (WebDAV PUT), where people read it at /inventory/.

When upload_url is set in config.py, every run of all domains (-nu for none;
-m <some domains> and -r runs never upload) PUTs every file under output/ to
<upload_url><server>/<folder>/<file> with 'Authorization: Bearer <upload_token>':

  1. every file (blackbox/, feeds/, informational/, objects/, topology/, mail/)
  2. mail/mail.json last (run time, counts, failures): it marks the run as
     complete, so it only changes once every other file is there
  3. lists the server's folders (nginx autoindex, JSON) and DELETEs what this
     run did not write: files, and whole folders the run has nothing in

A -g run sends only the files it wrote and deletes only the stale ones among
the files a -g run writes (report.FW_MGMT_FILES, mail/); the rest of the
last full run stays on nginx.

nginx writes each PUT to a temporary file and renames it, so a reader never
gets half a file. A failed PUT stops the upload before mail.json and the
deletes, so the folder keeps the last complete run's mail.json.

Each server gets its own folder (the host name), so two management servers
never delete each other's files.

nginx side: a WebDAV location (e.g. /inventory-upload/) with
dav_methods PUT DELETE, create_full_put_path on, autoindex_format json and a
bearer token check; see the README for an example.
The Summary mail links the page of every target (page_urls), not the files.

upload_mirrors in config.py (a list of (url, token)) repeats the whole upload,
same order and deletes, to every further nginx. Each is tried even when one
before it failed;
the upload only counts as done when all of them worked.
"""
import http.client
import json
import os
import re
import socket
import ssl
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

from config import upload_retries, upload_retry_wait, upload_timeout, upload_token, upload_url, upload_verify
try:
    from config import upload_mirrors
except ImportError:                              # a config.py from before upload_mirrors
    upload_mirrors = []
from funcs import logger

LAST = 'mail/mail.json'     # uploaded after every other file


class UploadError(Exception):
    pass


def size_text(n):
    """A byte count as '512 B', '14.2 KB' or '26.3 MB'."""
    if n < 1024:
        return f'{n} B'
    if n < 1024 ** 2:
        return f'{n / 1024:.1f} KB'
    return f'{n / 1024 ** 2:.1f} MB'


def tree(root):
    """{'folder/file': Path} for every file under root (temporary dotfiles left out)."""
    root = Path(root)
    return {p.relative_to(root).as_posix(): p for p in sorted(root.rglob('*'))
            if p.is_file() and not any(part.startswith('.') for part in p.relative_to(root).parts)}


def server_folder():
    """This server's folder on nginx: its host name, [A-Za-z0-9._-] only."""
    return re.sub(r'[^A-Za-z0-9._-]+', '_', socket.gethostname()).strip('_') or 'server'


def page_url(url, folder):
    """Where people read an upload: the WebDAV location <x>-upload/ becomes the page
    <x>/#<folder>/ (nginx /inventory/ opens that server); a url that does not
    end in -upload/ is given back with the folder."""
    base = url.rstrip('/')
    if base.endswith('-upload'):
        return f'{base[:-len("-upload")]}/#{folder}/'
    return f'{base}/{folder}/'


def page_urls(folder=None):
    """page_url of upload_url and of every upload_mirrors target; [] when upload_url is empty."""
    if not upload_url:
        return []
    folder = folder or server_folder()
    return [page_url(url, folder) for url in [upload_url] + [m[0] for m in upload_mirrors]]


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
        """URL path of <base><part>/<part>...; parts may hold '/'; a last part that is ''
        or ends in '/' gives a folder URL."""
        segs = [quote(seg) for p in parts for seg in p.split('/') if seg]
        folder = bool(parts) and (parts[-1] == '' or parts[-1].endswith('/'))
        return self.base + '/'.join(segs) + ('/' if folder else '')

    def request(self, method, path, src=None, headers=None):
        """One request (src: a local file for PUT); (status, body). Connection errors
        and 5xx answers are retried upload_retries times, upload_retry_wait s apart."""
        headers = {'Authorization': f'Bearer {self.token}', 'User-Agent': 'inventory',
                   **(headers or {})}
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

    def put(self, folder, rel, src):
        path = self.path(folder, rel)
        status, body = self.request('PUT', path, src)
        if status not in (200, 201, 204):
            raise UploadError(f'PUT {path}: HTTP {status} {self._why(status, body)}')

    def listing(self, folder, sub=''):
        """(files, folders) under <base><folder>/<sub>, as paths relative to <folder>/
        (nginx autoindex_format json, every level)."""
        path = self.path(folder, sub, '')
        status, body = self.request('GET', path)
        if status != 200:
            raise UploadError(f'GET {path}: HTTP {status} {self._why(status, body)}')
        try:
            items = json.loads(body)
            files = [sub + it['name'] for it in items if it.get('type') == 'file']
            dirs = [sub + it['name'] + '/' for it in items if it.get('type') == 'directory']
        except (ValueError, TypeError, KeyError):
            raise UploadError(f'GET {path}: not an nginx JSON listing (autoindex_format json)')
        return files, dirs

    def delete(self, folder, rel):
        """A file, or a folder (rel ends in '/') with everything in it."""
        path = self.path(folder, rel)
        status, body = self.request('DELETE', path, headers={'Depth': 'infinity'} if rel.endswith('/') else None)
        if status not in (200, 204, 404):
            raise UploadError(f'DELETE {path}: HTTP {status} {self._why(status, body)}')

    @staticmethod
    def _why(status, body):
        hint = {401: '(upload_token not accepted)', 403: '(forbidden: nginx dav_methods / folder permissions)',
                404: '(no such location: nginx /inventory-upload/)',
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
        """_publish_one(folder, files[, owned]) to every target, each tried even when one before it failed; upload_url's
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

    def _publish_one(self, folder, files, owned=None):
        """files {'folder/file': Path}, LAST after the rest, then delete what the run did not
        write; (bytes sent, deleted paths). owned (a partial run, -g): only the files
        owned('folder/file') claims are deleted, no folder; every other file stays."""
        order = sorted(files, key=lambda rel: (rel == LAST, rel))
        sent = 0
        for rel in order:
            start = time.time()
            size = files[rel].stat().st_size
            self.put(folder, rel, files[rel])
            sent += size
            logger.info('[upload] %s %s/%s %s (%.1fs)', self.host, folder, rel, size_text(size), time.time() - start)
        keep_dirs = {rel.rsplit('/', 1)[0] + '/' for rel in files if '/' in rel}
        keep_dirs |= {d[:i + 1] for d in list(keep_dirs) for i, c in enumerate(d) if c == '/'}
        gone, todo = [], ['']
        while todo:
            sub = todo.pop()
            names, dirs = self.listing(folder, sub)
            gone += [n for n in names if n not in files and (owned is None or owned(n))]
            for d in dirs:
                if owned is not None or d in keep_dirs:
                    todo.append(d)
                else:
                    gone.append(d)              # a folder this run has nothing in, all of it
        for rel in sorted(gone):
            self.delete(folder, rel)
            logger.info('[upload] deleted %s %s/%s (not written by this run)', self.host, folder, rel)
        return sent, sorted(gone)
