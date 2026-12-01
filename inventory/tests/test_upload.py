"""Offline tests for upload.py and the upload flags: python -m unittest discover -s tests."""
import contextlib
import http.server
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import unquote

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import args as args_module                        # noqa: E402
import upload                                     # noqa: E402
from args import Arguments                        # noqa: E402
from funcs import State                           # noqa: E402

PREFIX = '/inventory-upload/'


class FakeDav:
    """Local stand-in for the nginx /inventory-upload/ location: bearer token,
    PUT (create_full_put_path), DELETE (files, folders with Depth: infinity),
    GET <folder>/ as an autoindex JSON listing."""

    def __init__(self, root, token='secret', fail_put=None):
        dav = self
        self.root, self.token, self.fail_put, self.log = root, token, fail_put, []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _path(self):
                rel = unquote(self.path[len(PREFIX):])
                return os.path.join(dav.root, *[p for p in rel.split('/') if p])

            def _answer(self, code, body=b''):
                self.send_response(code)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _ok(self):
                dav.log.append((self.command, self.path))
                if self.headers.get('Authorization') != f'Bearer {dav.token}':
                    self._answer(401)
                    return False
                return True

            def do_PUT(self):
                body = self.rfile.read(int(self.headers['Content-Length']))
                if not self._ok():
                    return
                if dav.fail_put and self.path.endswith(dav.fail_put):
                    return self._answer(500)
                path = self._path()
                existed = os.path.exists(path)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, 'wb') as f:
                    f.write(body)
                self._answer(204 if existed else 201)

            def do_DELETE(self):
                if not self._ok():
                    return
                path = self._path()
                if os.path.isdir(path) and self.path.endswith('/'):
                    if self.headers.get('Depth') != 'infinity':
                        return self._answer(400)
                    import shutil
                    shutil.rmtree(path)
                    return self._answer(204)
                if not os.path.isfile(path):
                    return self._answer(404)
                os.remove(path)
                self._answer(204)

            def do_GET(self):
                if not self._ok():
                    return
                path = self._path()
                if not os.path.isdir(path):
                    return self._answer(404)
                rows = [{'name': n, 'type': 'directory' if os.path.isdir(os.path.join(path, n)) else 'file'}
                        for n in sorted(os.listdir(path))]
                self._answer(200, json.dumps(rows).encode())

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.url = f'http://127.0.0.1:{self.server.server_address[1]}{PREFIX}'
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def write(root, rel, text='x'):
    p = Path(root, rel)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding='utf-8')
    return p


class TestUploader(unittest.TestCase):

    def setUp(self):
        self._retries, upload.upload_retries = upload.upload_retries, 0
        self.tmp = tempfile.TemporaryDirectory()
        self.out = os.path.join(self.tmp.name, 'output')
        self.site = os.path.join(self.tmp.name, 'site')
        for rel in ('objects/hosts.json', 'objects/run.json', 'feeds/chkp-fw_all.txt',
                    'mail/inventory.pdf', 'mail/inventory_2.zip', upload.LAST):
            write(self.out, rel, rel)
        write(self.out, 'objects/.hosts.json.tmp')            # atomic_write leftovers are not uploaded

    def tearDown(self):
        upload.upload_retries = self._retries
        self.tmp.cleanup()

    def test_tree(self):
        self.assertEqual(sorted(upload.tree(self.out)),
                         ['feeds/chkp-fw_all.txt', 'mail/inventory.pdf',
                          'mail/inventory_2.zip', 'mail/mail.json', 'objects/hosts.json',
                          'objects/run.json'])

    def test_publish_mirrors_the_run(self):
        # last run on the site: an old zip, a file and a whole folder this run does not have
        for rel in ('MDM1/mail/inventory_1.zip', 'MDM1/objects/gone.json',
                    'MDM1/informational/device_type.csv', 'MDM1/objects/hosts.json'):
            write(self.site, rel, 'old')
        write(self.site, 'MGMT02/objects/keep.json')
        dav = FakeDav(self.site)
        try:
            up = upload.Uploader(dav.url, 'secret', True, 10)
            files = upload.tree(self.out)
            sent, gone = up.publish('MDM1', files)
            self.assertEqual(gone, ['informational/', 'mail/inventory_1.zip', 'objects/gone.json'])
            self.assertEqual(sorted(upload.tree(os.path.join(self.site, 'MDM1'))), sorted(files))
            self.assertEqual(Path(self.site, 'MDM1/objects/hosts.json').read_text(), 'objects/hosts.json')
            self.assertTrue(Path(self.site, 'MGMT02/objects/keep.json').exists())   # other server untouched
            puts = [p for m, p in dav.log if m == 'PUT']
            self.assertTrue(puts[-1].endswith('/MDM1/mail/mail.json'))                  # mail.json is the last PUT
            self.assertEqual(sent, sum(p.stat().st_size for p in files.values()))
        finally:
            dav.close()

    def test_publish_of_a_g_run_deletes_only_stale_owned_files(self):
        for rel in ('MDM1/mail/inventory_1.zip', 'MDM1/objects/hosts.json',
                    'MDM1/objects/run.json', 'MDM1/informational/cluster_vip.json',
                    'MDM1/vpn/vpn_communities.json', 'MDM1/topology/gateway_inventory.json'):
            write(self.site, rel, 'full run')
        g = os.path.join(self.tmp.name, 'g')
        for rel in ('objects/inventory.json', 'mail/inventory_2.zip', upload.LAST):
            write(g, rel, rel)
        owned = lambda rel: rel.startswith('mail/') or rel.startswith('informational/') \
            or rel == 'objects/inventory.json'
        dav = FakeDav(self.site)
        try:
            up = upload.Uploader(dav.url, 'secret', True, 10)
            sent, gone = up.publish('MDM1', upload.tree(g), owned)
            self.assertEqual(gone, ['informational/cluster_vip.json', 'mail/inventory_1.zip'])
            self.assertEqual(sorted(upload.tree(os.path.join(self.site, 'MDM1'))),
                             ['mail/inventory_2.zip', 'mail/mail.json', 'objects/hosts.json',
                              'objects/inventory.json', 'objects/run.json',
                              'topology/gateway_inventory.json', 'vpn/vpn_communities.json'])
            self.assertEqual(Path(self.site, 'MDM1/objects/run.json').read_text(), 'full run')
            self.assertFalse([p for m, p in dav.log if m == 'DELETE' and p.endswith('/')])
            puts = [p for m, p in dav.log if m == 'PUT']
            self.assertTrue(puts[-1].endswith('/MDM1/mail/mail.json'))
        finally:
            dav.close()

    def test_failed_put_keeps_the_last_run(self):
        write(self.site, 'MDM1/mail/mail.json', 'last run')
        write(self.site, 'MDM1/objects/old.json', 'old')
        dav = FakeDav(self.site, fail_put='objects/run.json')
        try:
            up = upload.Uploader(dav.url, 'secret', True, 10)
            with self.assertRaisesRegex(upload.UploadError, 'HTTP 500'):
                up.publish('MDM1', upload.tree(self.out))
            self.assertEqual(Path(self.site, 'MDM1/mail/mail.json').read_text(), 'last run')
            self.assertTrue(Path(self.site, 'MDM1/objects/old.json').exists())         # nothing deleted
            self.assertFalse([m for m, _ in dav.log if m in ('GET', 'DELETE')])
        finally:
            dav.close()

    def test_bad_token(self):
        dav = FakeDav(self.site)
        try:
            up = upload.Uploader(dav.url, 'wrong', True, 10)
            with self.assertRaisesRegex(upload.UploadError, r'401 \(upload_token not accepted'):
                up.publish('MDM1', upload.tree(self.out))
        finally:
            dav.close()

    def test_unreachable(self):
        up = upload.Uploader('http://127.0.0.1:1/inventory-upload/', 'secret', True, 2)
        with self.assertRaises(upload.UploadError):
            up.put('MDM1', 'objects/run.json', Path(self.out, 'objects/run.json'))

    def test_bad_url(self):
        with self.assertRaises(upload.UploadError):
            upload.Uploader('reports.example.com/inventory-upload/', 't', True, 10)

    def test_mirrors_get_the_same_run(self):
        primary, mirror = os.path.join(self.tmp.name, 'primary'), os.path.join(self.tmp.name, 'mirror')
        write(mirror, 'MDM1/objects/gone.json', 'old')
        a, b = FakeDav(primary, token='primary'), FakeDav(mirror, token='mirror')
        try:
            up = upload.Uploader(a.url, 'primary', True, 10, mirrors=[(b.url, 'mirror')])
            self.assertEqual(up.where('MDM1'), f'{a.url}MDM1/ + {b.url}MDM1/')
            files = upload.tree(self.out)
            sent, gone = up.publish('MDM1', files)
            self.assertEqual(gone, [])                                  # upload_url's result
            for site in (primary, mirror):
                self.assertEqual(sorted(upload.tree(os.path.join(site, 'MDM1'))), sorted(files))
            self.assertFalse(Path(mirror, 'MDM1/objects/gone.json').exists())
        finally:
            a.close()
            b.close()

    def test_failed_mirror_still_tries_the_rest(self):
        primary, mirror = os.path.join(self.tmp.name, 'primary'), os.path.join(self.tmp.name, 'mirror')
        a, b = FakeDav(primary, token='primary'), FakeDav(mirror, token='mirror')
        try:
            up = upload.Uploader(a.url, 'wrong', True, 10, mirrors=[(b.url, 'mirror')])
            with self.assertRaisesRegex(upload.UploadError, r'^127\.0\.0\.1: .*401'):
                up.publish('MDM1', upload.tree(self.out))
            self.assertTrue(Path(mirror, 'MDM1/mail/mail.json').exists())    # the mirror still got it
        finally:
            a.close()
            b.close()

    def test_mirrors_from_config(self):
        with patch.object(upload, 'upload_url', 'https://reports.example.com/x/'), \
                patch.object(upload, 'upload_mirrors', [('https://mirror.example.net/x/', 't')]):
            self.assertEqual([u.host for u in upload.Uploader().targets()],
                             ['reports.example.com', 'mirror.example.net'])
            self.assertEqual(upload.Uploader('https://other/x/', 't').mirrors, [])   # explicit url: no mirrors

    def test_url_paths(self):
        up = upload.Uploader('https://reports.example.com/inventory-upload', 't', False, 10)
        self.assertEqual(up.path('MDM1', 'objects/a b.json'), '/inventory-upload/MDM1/objects/a%20b.json')
        self.assertEqual(up.path('MDM1', 'objects/', ''), '/inventory-upload/MDM1/objects/')
        self.assertEqual(up.path('MDM1', ''), '/inventory-upload/MDM1/')

    def test_page_urls_are_the_pages_of_every_target(self):
        # the Summary mail links these: the page that opens this server, not the upload location
        self.assertEqual(upload.page_url('https://reports.example.com/inventory-upload/', 'MDM1'),
                         'https://reports.example.com/inventory/#MDM1/')
        self.assertEqual(upload.page_url('https://h/inventory-upload', 'MDM1'),
                         'https://h/inventory/#MDM1/')
        self.assertEqual(upload.page_url('https://h/other/', 'MDM1'), 'https://h/other/MDM1/')
        with patch.object(upload, 'upload_url', 'https://reports.example.com/inventory-upload/'), \
                patch.object(upload, 'upload_mirrors',
                             [('https://mirror.example.net/inventory-upload/', 't')]), \
                patch.object(upload.socket, 'gethostname', return_value='MDM1 site'):
            self.assertEqual(upload.server_folder(), 'MDM1_site')
            self.assertEqual(upload.page_urls(),
                             ['https://reports.example.com/inventory/#MDM1_site/',
                              'https://mirror.example.net/inventory/#MDM1_site/'])
        with patch.object(upload, 'upload_url', ''):
            self.assertEqual(upload.page_urls('MDM1'), [])


class Harness(Arguments):
    def __init__(self):
        State.__init__(self)


class TestUploadFlags(unittest.TestCase):

    def parse(self, argv, url='https://reports.example.com/inventory-upload/', token='t'):
        with patch.object(args_module, 'setup_logger'), \
             patch.object(args_module, 'mail_to', ['ops@example.com']), \
             patch.object(args_module, 'mail_from', 'inv@example.com'), \
             patch.object(args_module, 'mail_server', 'smtp.example.com'), \
             patch.object(args_module, 'upload_url', url), \
             patch.object(args_module, 'upload_token', token), \
             patch.object(sys, 'argv', ['inventory.py'] + argv), \
             patch('builtins.print'):
            h = Harness()
            h.args()
        return h

    def test_full_run_uploads(self):
        self.assertTrue(self.parse([]).upload)
        self.assertTrue(self.parse(['-ne']).upload)
        self.assertTrue(self.parse(['-s', '-m', '192.0.2.1']).upload)     # an SMS is the whole server
        self.assertTrue(self.parse(['-g']).upload)                        # its own files only (report.py)
        self.assertTrue(self.parse(['-g', '-s', '-m', '192.0.2.1']).upload)

    def test_partial_runs_do_not(self):
        for argv, why in ((['-nu'], 'off (-nu)'), (['-m', '192.0.2.1'], 'off (-m some domains)'),
                          (['-g', '-m', '192.0.2.1'], 'off (-m some domains)'), (['-r'], 'off (-r)'),
                          (['-g', '-nu'], 'off (-nu)')):
            h = self.parse(argv)
            self.assertFalse(h.upload, argv)
            self.assertEqual(h.upload_note, why)
        h = self.parse([], url='')
        self.assertFalse(h.upload)
        self.assertEqual(h.upload_note, 'off (upload_url is empty)')

    def test_url_without_token_refused(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.parse([], token='')
        self.assertFalse(self.parse(['-nu'], token='').upload)


if __name__ == '__main__':
    unittest.main()
