"""Offline tests: python -m unittest discover -s tests (from the project folder)."""
import contextlib
import csv
import datetime
import io
import json
import os
import re
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import certs                                           # noqa: E402
import report                                          # noqa: E402
from version import BUILD                              # noqa: E402

NOW = datetime.datetime(2026, 11, 10, 8, 0)

MDSSTAT = """
CPM: Check Point Security Management Server is running and ready

+------+--------------------+-----------------+-------------+-------------+-------------+-------------+-------------+
| Type | Name               | IP address      | FWM         | FWMHA       | FWD         | CPD         | CPCA        |
+------+--------------------+-----------------+-------------+-------------+-------------+-------------+-------------+
| MDS  |          -         | 10.0.0.10       | up 38484    | up 38492    | up 38481    | up 14888    | up 54140    |
+------+--------------------+-----------------+-------------+-------------+-------------+-------------+-------------+
| CMA  | H1                 | 10.0.0.11       | up 33903    | up 34014    | up 33872    | up 33807    | up 48558    |
| CMA  | R1                 | 10.0.0.12       | up 33995    | up 34030    | up 33905    | up 33484    | up 48767    |
| CMA  | X1                 | 10.0.0.13       | down        | down        | down        | down        | down        |
+------+--------------------+-----------------+-------------+-------------+-------------+-------------+-------------+
Total Domain Management Servers checked: 3     2 up   1 down
"""

LSCERT_R1 = """Operation succeeded. rc=0.
2 certs found.

Subject = CN=GW1 VPN Certificate,O=R1.mds1.abc123
Status = Valid   Kind = IKE   Serial = 59196   DP = 1
Not_Before: Thu Jul 23 10:01:56 2026   Not_After: Sat Jul 24 10:01:56 2027

Subject = CN=CXL VPN Certificate,O=R1.mds1.abc123
Status = Valid   Kind = IKE   Serial = 71526   DP = 1
Not_Before: Sun Jul 26 07:12:40 2026   Not_After: Sun Nov 22 07:12:40 2026
"""

LSCERT_H1 = """Operation succeeded. rc=0.
2 certs found.

Subject = CN=gw3200 VPN Certificate,O=H1.mds1.def456
Status = Valid   Kind = IKE   Serial = 58309   DP = 1
Not_Before: Sun Jul 26 14:20:51 2025   Not_After: Mon Nov  2 14:20:51 2026

Subject = CN=edge VPN Certificate,O=H1.mds1.def456
Status = Valid   Kind = IKE   Serial = 58400   DP = 1
Not_Before: Sun Jul 26 14:20:51 2025   Not_After: Fri Jan 15 14:20:51 2027
"""

DOMAINS = json.dumps({'objects': [{'name': 'HOME', 'servers': [{'name': 'H1'}]},
                                  {'name': 'RAS', 'servers': [{'name': 'R1'}, {'name': 'R2'}]},
                                  {'name': 'OLD', 'servers': [{'name': 'X1'}]}], 'total': 3})


def fake_sh(cmd, timeout=None):
    if cmd == 'mdsstat':
        return 0, MDSSTAT
    if cmd.startswith('mgmt_cli -r true show-domains'):
        return 0, DOMAINS
    if 'mdsenv R1 ' in cmd:
        return 0, LSCERT_R1
    if 'mdsenv H1 ' in cmd:
        return 0, LSCERT_H1
    return 1, 'unexpected'


def collect(*a, **kw):
    kw.setdefault('run', fake_sh)
    kw.setdefault('now', NOW)
    return certs.collect(*a, **kw)


class TestCerts(unittest.TestCase):

    def test_parse(self):
        self.assertEqual(certs.parse_mdsstat(MDSSTAT), [('H1', 'up'), ('R1', 'up'), ('X1', 'down')])
        c = certs.parse_lscert(LSCERT_R1)
        self.assertEqual([x['serial'] for x in c], ['59196', '71526'])
        self.assertEqual(c[0]['not_after'].isoformat(), '2027-07-24T10:01:56')
        self.assertEqual(certs.parse_lscert(LSCERT_H1)[0]['not_after'].isoformat(), '2026-11-02T14:20:51')
        self.assertEqual(certs.gateway_name('CN=GW1 VPN Certificate,O=R1.mds1.abc123'), 'GW1')
        self.assertEqual(certs.gateway_name('O=x,CN=cl-member-a'), 'cl-member-a')
        self.assertEqual([certs.status(d, 30, 90) for d in (-1, 0, 30, 31, 90, 91)],
                         ['expired', 'critical', 'critical', 'expiring', 'expiring', 'ok'])

    def test_collect_mds(self):
        rows, checked, failed = collect()
        self.assertEqual(checked, ['HOME (H1)', 'RAS (R1)'])
        self.assertEqual(failed, ['OLD (X1): CPCA down'])
        self.assertEqual([(r['gateway'], r['domain'], r['status'], r['days_left']) for r in rows],
                         [('gw3200', 'HOME', 'expired', -8), ('CXL', 'RAS', 'critical', 11),
                          ('edge', 'HOME', 'expiring', 66), ('GW1', 'RAS', 'ok', 256)])
        rows, checked, failed = collect(['ras'])
        self.assertEqual((checked, failed, len(rows)), (['RAS (R1)'], [], 2))     # -d RAS only
        self.assertEqual(collect(['H1'])[1], ['HOME (H1)'])                        # -d <cma name>
        self.assertEqual(collect(['NOPE'])[2], ['no Domain Management Server here for NOPE'])
        rows = collect(warn_days=10, alert_days=300)[0]                            # --warn / --days
        self.assertEqual([r['status'] for r in rows], ['expired', 'expiring', 'expiring', 'expiring'])

    def test_collect_without_show_domains(self):
        def no_api(cmd, timeout=None):
            if cmd.startswith('mgmt_cli'):
                return 1, json.dumps({'code': 'err_login_failed', 'message': 'Login failed'})
            return fake_sh(cmd)

        rows, checked, failed = collect(run=no_api)
        self.assertEqual(checked, ['H1', 'R1'])                     # CMA names, no domain
        self.assertEqual(rows[0]['domain'], '')

    def test_collect_failures(self):
        def broken(cmd, timeout=None):
            if cmd == 'mdsstat' or cmd.startswith('mgmt_cli'):
                return fake_sh(cmd)
            if 'mdsenv H1 ' in cmd:
                raise certs.CertError('cpca_client lscert -stat Valid -kind IKE: no answer in 60s')
            return 1, 'Operation failed. rc=-1.\nCould not connect to the CA'

        rows, checked, failed = collect(run=broken)
        self.assertEqual((rows, checked), ([], []))
        self.assertEqual(failed, ['OLD (X1): CPCA down',
                                  'HOME (H1): cpca_client lscert -stat Valid -kind IKE: no answer in 60s',
                                  'RAS (R1): cpca_client Could not connect to the CA'])
        self.assertEqual(collect(run=lambda c, t=None: (0, ''))[2], ['mdsstat: no Domain Management Server listed'])

    def test_single_server(self):
        seen = []

        def sms(cmd, timeout=None):
            seen.append(cmd)
            if cmd == 'mdsstat':
                return 127, 'bash: mdsstat: command not found'
            return 0, LSCERT_R1

        rows, checked, failed = collect(run=sms)
        self.assertEqual(seen, ['mdsstat', certs.LSCERT])
        self.assertEqual((len(rows), len(checked), failed), (2, 1, []))
        self.assertEqual(rows[0]['domain'], '')


def check_pdf(test, path, pages):
    """Header, trailer, every xref offset pointing at its object, page count, content inflates."""
    with open(path, 'rb') as f:
        data = f.read()
    test.assertTrue(data.startswith(b'%PDF-1.4'))
    test.assertTrue(data.rstrip().endswith(b'%%EOF'))
    xref = int(re.search(rb'startxref\n(\d+)\n', data).group(1))
    test.assertTrue(data[xref:].startswith(b'xref\n'))
    n = int(re.match(rb'xref\n0 (\d+)\n', data[xref:]).group(1))
    offsets = re.findall(rb'(\d{10}) 00000 n ', data[xref:])
    test.assertEqual(len(offsets), n - 1)
    for i, o in enumerate(offsets, 1):
        test.assertTrue(data[int(o):].startswith(b'%d 0 obj' % i), i)
    test.assertIn(b'/Count %d' % pages, data)
    for m in re.finditer(rb'stream\n(.*?)\nendstream', data, re.S):
        zlib.decompress(m.group(1))


class TestReport(unittest.TestCase):

    def test_files(self):
        rows, checked, failed = collect()
        with tempfile.TemporaryDirectory() as d:
            report.write_csv(os.path.join(d, report.CSV), rows)
            with open(os.path.join(d, report.CSV), encoding='utf-8') as f:
                got = list(csv.DictReader(f))
            self.assertEqual((got[0]['gateway'], got[0]['days_left'], got[0]['status']), ('gw3200', '-8', 'expired'))
            report.write_html(os.path.join(d, report.HTML), rows, checked, failed, 'mds1', '2026-11-10 08:00',
                              [report.CSV, report.PDF], 30, 90)
            with open(os.path.join(d, report.HTML), encoding='utf-8') as f:
                page = f.read()
            data = json.loads(page.split('const DATA = ', 1)[1].split(';\n', 1)[0])
            self.assertEqual((len(data['rows']), data['failed'], data['alert'], data['warn']),
                             (4, ['OLD (X1): CPCA down'], 90, 30))
            self.assertIn('mds1', page)
            self.assertIn(f'Build {BUILD}', page)
            self.assertNotIn('__BUILD__', page)
            report.write_pdf(os.path.join(d, report.PDF), rows, checked, failed, 'mds1', '2026-11-10 08:00', 30, 90)
            check_pdf(self, os.path.join(d, report.PDF), 1)

    def test_pdf_pages_and_odd_text(self):
        rows = [{'status': 'ok', 'gateway': f'gw{i}' + 'x' * 40, 'domain': 'D(1)', 'cma': 'C',
                 'not_after': '2027-01-01 00:00', 'days_left': 400 + i, 'not_before': '', 'serial': str(i),
                 'subject': 'CN=\\é…中'} for i in range(130)]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'x.pdf')
            report.write_pdf(path, rows, ['a'], ['b: CPCA down'], 'mds1', '2026-11-10 08:00', 30, 90)
            check_pdf(self, path, 3)
            report.write_pdf(path, [], [], [], 'mds1', '2026-11-10 08:00', 30, 90)
            check_pdf(self, path, 1)

    def test_script_in_page_is_closed_safely(self):
        rows = [dict(collect()[0][0], gateway='</script><b>x')]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'p.html')
            report.write_html(path, rows, [], [], 'S', 't', [], 30, 90)
            with open(path, encoding='utf-8') as f:
                page = f.read()
            self.assertEqual(page.count('</script>'), 2)   # the theme script and the page's


class FakeSMTP:
    sent = []

    def __init__(self, host, timeout=None):
        self.host = host

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def send_message(self, msg, from_addr=None, to_addrs=None):
        FakeSMTP.sent.append((msg, to_addrs))


class TestMail(unittest.TestCase):

    def test_mail(self):
        import mail
        rows, checked, failed = collect()
        old = mail.smtplib.SMTP, mail.mail_to, mail.mail_cc, mail.page_url
        FakeSMTP.sent = []
        try:
            mail.smtplib.SMTP = FakeSMTP
            mail.mail_to, mail.mail_cc, mail.page_url = ['a@x'], ['b@x'], 'https://reports.example.com/ike_expire/'
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, report.CSV)
                report.write_csv(p, rows)
                mail.Mail('IKE Expire', 'mds1', 30, 90).send(rows, checked, failed, [p])
            msg, to = FakeSMTP.sent[0]
            self.assertEqual(msg['Subject'], 'IKE Expire (3 expiring/expired)')
            self.assertEqual(to, ['a@x', 'b@x'])
            text = msg.get_body(('plain',)).get_content()
            self.assertIn('https://reports.example.com/ike_expire/#mds1', text)
            self.assertIn('NOT checked: OLD (X1): CPCA down', text)
            self.assertIn('EXPIRED (8 d ago)', text)
            self.assertIn('gw3200', msg.get_body(('html',)).get_content())
            self.assertTrue(text.rstrip().endswith(f'Build: {BUILD}'))
            self.assertIn(f'Build: {BUILD}', msg.get_body(('html',)).get_content())
            self.assertEqual([a.get_filename() for a in msg.iter_attachments()], ['ike_expire.csv'])
        finally:
            mail.smtplib.SMTP, mail.mail_to, mail.mail_cc, mail.page_url = old

    def test_page_link(self):
        import mail
        old = mail.page_url
        try:
            mail.page_url = ''
            self.assertEqual(mail.page_link('mds1'), '')
            mail.page_url = 'https://reports.example.com/ike_expire/'
            self.assertEqual(mail.page_link('mds1'), 'https://reports.example.com/ike_expire/#mds1')
            mail.page_url = 'https://reports.example.com/ike_expire/{server}/ike_expire.html'
            self.assertEqual(mail.page_link('mds1'), 'https://reports.example.com/ike_expire/mds1/ike_expire.html')
        finally:
            mail.page_url = old


class TestArgs(unittest.TestCase):

    def test_flags(self):
        import args
        old = args.upload_url, args.upload_token, args.mail_to, args.mail_server
        try:
            args.upload_url, args.upload_token = 'https://reports.example.com/ike_expire-upload/', 't'
            a = args.parse_args(['-ne'])
            self.assertTrue(a.upload)
            self.assertFalse(a.email)
            self.assertEqual((a.days, a.warn), (args.alert_days, args.warn_days))
            self.assertFalse(args.parse_args(['-ne', '-nu']).upload)
            out = io.StringIO()
            with self.assertRaises(SystemExit), contextlib.redirect_stdout(out):
                args.parse_args(['-V'])
            self.assertEqual(out.getvalue().strip(), f'ike_expire build {BUILD}')
            a = args.parse_args(['-ne', '-d', 'RAS'])           # partial: never uploaded
            self.assertFalse(a.upload)
            self.assertEqual(args.parse_args(['-ne', '--days', '120', '--warn', '45']).days, 120)
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                args.parse_args(['-ne', '--days', '20', '--warn', '45'])
            args.upload_token = ''
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                args.parse_args(['-ne'])
            args.mail_to, args.mail_server = [], ''
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                args.parse_args(['-nu'])
        finally:
            args.upload_url, args.upload_token, args.mail_to, args.mail_server = old


class FakeDav:
    """Local stand-in for nginx /ike_expire-upload/: bearer token, PUT, DELETE, GET <folder>/ as JSON."""

    def __init__(self, root, token='secret', fail_put=None):
        import http.server
        import threading
        from urllib.parse import unquote
        dav = self
        self.root, self.token, self.fail_put, self.log = root, token, fail_put, []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _path(self):
                return os.path.join(dav.root, *unquote(self.path[len('/ike_expire-upload/'):]).split('/'))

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
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, 'wb') as f:
                    f.write(body)
                self._answer(201)

            def do_DELETE(self):
                if not self._ok():
                    return
                path = self._path()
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
        self.url = f'http://127.0.0.1:{self.server.server_address[1]}/ike_expire-upload/'
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class TestUpload(unittest.TestCase):

    def setUp(self):
        import upload
        self.upload = upload
        self._retries, upload.upload_retries = upload.upload_retries, 0
        self.tmp = tempfile.TemporaryDirectory()
        self.out = os.path.join(self.tmp.name, 'out')
        self.site = os.path.join(self.tmp.name, 'site')
        os.makedirs(self.out)
        rows, checked, failed = collect()
        self.csv = os.path.join(self.out, report.CSV)
        report.write_csv(self.csv, rows)
        self.html = os.path.join(self.out, report.HTML)
        report.write_html(self.html, rows, checked, failed, 'mds1', 't', [report.CSV], 30, 90)
        self.summary = upload.write_summary(os.path.join(self.out, upload.SUMMARY), 'mds1', 100, rows, checked,
                                            failed, [self.csv, self.html], 30, 90)

    def tearDown(self):
        self.upload.upload_retries = self._retries
        self.tmp.cleanup()

    def test_summary(self):
        with open(self.summary, encoding='utf-8') as f:
            s = json.load(f)
        self.assertEqual((s['server'], s['warn_days'], s['alert_days']), ('mds1', 30, 90))
        self.assertEqual(s['build'], BUILD)
        self.assertEqual(s['counts'], {'expired': 1, 'critical': 1, 'expiring': 1, 'ok': 1})
        self.assertEqual([c['gateway'] for c in s['certs']], ['gw3200', 'CXL', 'edge', 'GW1'])
        self.assertEqual([f['name'] for f in s['files']], ['ike_expire.csv', 'ike_expire.html'])
        self.assertEqual((s['checked'], s['failed']), (['HOME (H1)', 'RAS (R1)'], ['OLD (X1): CPCA down']))

    def test_publish_mirrors_the_run(self):
        dav = FakeDav(self.site)
        try:
            old = os.path.join(self.site, 'mds1')
            os.makedirs(old)
            for n in ('ike_expire.pdf', 'ike_expire.csv'):
                with open(os.path.join(old, n), 'w') as f:
                    f.write('old')
            os.makedirs(os.path.join(self.site, 'MDM2'))
            open(os.path.join(self.site, 'MDM2', 'keep.csv'), 'w').close()
            up = self.upload.Uploader(dav.url, 'secret', True, 10)
            sent, gone = up.publish('mds1', [self.csv, self.html], self.summary)
            self.assertEqual(gone, ['ike_expire.pdf'])                       # pdf off this run
            self.assertEqual(sorted(os.listdir(old)), ['ike_expire.csv', 'ike_expire.html', 'summary.json'])
            self.assertTrue(os.path.exists(os.path.join(self.site, 'MDM2', 'keep.csv')))
            puts = [p for m, p in dav.log if m == 'PUT']
            self.assertTrue(puts[-1].endswith('/mds1/summary.json'))
        finally:
            dav.close()

    def test_bad_token_and_failed_put(self):
        dav = FakeDav(self.site, fail_put='ike_expire.html')
        try:
            with self.assertRaisesRegex(self.upload.UploadError, r'401 \(upload_token not accepted'):
                self.upload.Uploader(dav.url, 'wrong', True, 10).publish('mds1', [self.csv], self.summary)
            with self.assertRaisesRegex(self.upload.UploadError, 'HTTP 500'):
                self.upload.Uploader(dav.url, 'secret', True, 10).publish('mds1', [self.csv, self.html],
                                                                          self.summary)
            self.assertFalse(os.path.exists(os.path.join(self.site, 'mds1', 'summary.json')))
        finally:
            dav.close()

    def test_bad_url(self):
        with self.assertRaises(self.upload.UploadError):
            self.upload.Uploader('reports.example.com/ike_expire-upload/', 't', True, 10)


class TestRun(unittest.TestCase):
    """The whole run with the commands faked: files written, exit code 2 for a CA not checked."""

    def test_run(self):
        import args as args_mod
        import ike_expire
        old = ike_expire.collect
        try:
            ike_expire.collect = lambda d, w, a: collect(d, w, a)
            with tempfile.TemporaryDirectory() as d:
                a = args_mod.parse_args(['-ne', '-nu', '-o', d])
                self.assertEqual(ike_expire.run(a), 2)                      # OLD (X1) CPCA down
                self.assertEqual(sorted(os.listdir(d)), ['ike_expire.csv', 'ike_expire.html', 'ike_expire.pdf',
                                                         'summary.json'])
                ike_expire.collect = lambda dd, w, a: collect(['RAS'], w, a)
                self.assertEqual(ike_expire.run(a), 0)
        finally:
            ike_expire.collect = old

    def test_prepare_keeps_other_files(self):
        import ike_expire
        with tempfile.TemporaryDirectory() as d:
            names = ['ike_expire.csv', 'ike_expire.html', 'ike_expire.pdf', 'summary.json',
                     'other.json', 'notes.csv', 'report.html']
            for n in names:
                open(os.path.join(d, n), 'w').close()
            ike_expire.prepare(d)
            self.assertEqual(sorted(os.listdir(d)), ['notes.csv', 'other.json', 'report.html'])
            ike_expire.prepare(os.path.join(d, 'new'))
            self.assertTrue(os.path.isdir(os.path.join(d, 'new')))


if __name__ == '__main__':
    unittest.main()
