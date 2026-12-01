#!/usr/bin/python3
"""Render report.json (written by log_filter.py) as a PDF.

    ./pdf.py                                   # {fout}/report.json -> {fout}/log_filter.pdf
    ./pdf.py -i output/report.json -o /tmp/report.pdf -t 'Site A traffic'

Standard library only, since Gaia has no reportlab: Letter landscape,
Courier cells that wrap, header row repeated on every page. A summary (run
totals, the most common values of every field), then either the records,
most logs first, or, when grouped, one table per group_by type (Private,
Public, ...): each group_by value with a row per user (or the first other
non-port field) and every value of the remaining fields seen with it.
"""
import argparse
import ipaddress
import json
import textwrap
import zlib
from collections import Counter
from pathlib import Path

from config import fout, pdf_max_records, pdf_max_values, pdf_title, pdf_top
from funcs import blank_last, logger, value_key

# well-known ports worth naming (incl. Check Point services)
PORT_NAMES = {
    '22': 'ssh', '53': 'dns', '67': 'dhcp', '68': 'dhcp', '80': 'http',
    '123': 'ntp', '135': 'rpc', '137': 'netbios-ns', '138': 'netbios-dgm',
    '161': 'snmp', '257': 'cp-log', '389': 'ldap', '443': 'https',
    '445': 'smb', '514': 'syslog', '631': 'ipp', '636': 'ldaps',
    '1645': 'radius', '1812': 'radius', '1900': 'ssdp', '3389': 'rdp',
    '4500': 'ipsec-natt', '5228': 'google-fcm', '5353': 'mdns', '5355': 'llmnr',
    '7680': 'ms-do', '9100': 'jetdirect', '15600': 'cp-sync', '18191': 'cp-cpd',
    '18192': 'cp-amon', '18208': 'cp-rid', '18210': 'cp-ica-pull',
    '18211': 'cp-ica-push', '18234': 'cp-tunnel-test', '18264': 'cp-ica',
}
PORT_FIELDS = {'service', 's_port', 'xlatedport', 'xlatesport'}

CATEGORY_ORDER = ['Private', 'Public', 'Multicast', 'Broadcast / Reserved',
                  'Loopback', 'Other']

# page geometry (points): Letter landscape
PAGE_W, PAGE_H = 792, 612
MARGIN = 36
FONT_SIZE = 7
CHAR_W = FONT_SIZE * 0.6          # Courier advance width
LINE_H = 8.5
VPAD = 2.5                        # space above and below the text in a cell
PAD = 1                           # blank characters each side of a cell
MAX_COL = 60                      # natural column width cap, in characters
USABLE = int((PAGE_W - 2 * MARGIN) / CHAR_W)

NAVY = (0.102, 0.208, 0.314)
ZEBRA = (0.933, 0.949, 0.965)
GRID = (0.784, 0.816, 0.847)
GREY = (0.40, 0.40, 0.40)


def categorize(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None, 'Other'
    if ip.is_loopback:
        return ip, 'Loopback'
    if ip.is_multicast:
        return ip, 'Multicast'
    if ip.is_private:
        return ip, 'Private'
    if ip.is_reserved or value.endswith('.255'):
        return ip, 'Broadcast / Reserved'
    return ip, 'Public'


def label(field, value):
    name = PORT_NAMES.get(value) if field in PORT_FIELDS else None
    return f'{value} ({name})' if name else value


def clipped(items, cap):
    """Join a list for a table cell, truncating past `cap` items (0 = all)."""
    if cap and len(items) > cap:
        return ', '.join(items[:cap]) + f' ... (+{len(items) - cap:,} more)'
    return ', '.join(items)


def pdf_string(text):
    """Escape text for a PDF literal string in WinAnsi encoding."""
    data = text.encode('cp1252', 'replace')
    return b'(' + data.replace(b'\\', b'\\\\').replace(b'(', b'\\(').replace(b')', b'\\)') + b')'


def wrap(text, width):
    lines = []
    for para in str(text).split('\n'):
        lines.extend(textwrap.wrap(para, width, break_long_words=True,
                                   break_on_hyphens=False) or [''])
    return lines


def column_widths(headers, rows, limit=USABLE):
    """Characters per column: as wide as the content (capped), shrunk to fit."""
    limit -= 2 * PAD * len(headers)
    widths = []
    for c, h in enumerate(headers):
        longest = max([len(h)] + [len(line) for r in rows for line in str(r[c]).split('\n')])
        widths.append(min(MAX_COL, longest))
    while sum(widths) > limit and max(widths) > 6:
        widths[widths.index(max(widths))] -= 1
    # hand spare room to the widest columns so long lists wrap less
    spare = limit - sum(widths)
    wide = [i for i, w in enumerate(widths) if w == MAX_COL]
    for i in wide:
        widths[i] += spare // len(wide)
    return widths


class Pages:
    """Accumulates page content streams and lays tables out across pages."""

    def __init__(self):
        self.pages = []
        self.ops: list = []
        self.y = 0
        self.new_page()

    def new_page(self):
        self.ops = []
        self.pages.append(self.ops)
        self.y = PAGE_H - MARGIN

    def room(self):
        return self.y - MARGIN

    def text(self, x, y, string, font='F2', size: float = FONT_SIZE, color=(0, 0, 0)):
        self.ops.append(b'%.3f %.3f %.3f rg BT /%s %.1f Tf %.1f %.1f Td %s Tj ET'
                        % (color + (font.encode(), size, x, y, pdf_string(string))))

    def rect(self, x, y, w, h, color):
        self.ops.append(b'%.3f %.3f %.3f rg %.1f %.1f %.1f %.1f re f' % (color + (x, y, w, h)))

    def line(self, x1, y1, x2, y2):
        self.ops.append(b'%.3f %.3f %.3f RG 0.5 w %.1f %.1f m %.1f %.1f l S'
                        % (GRID + (x1, y1, x2, y2)))

    def heading(self, string, size: float = 11, after: float = 4, color=NAVY, keep: float = 0):
        """A line of Helvetica-Bold; `keep` points must fit below it too."""
        if self.room() < size + after + keep:
            self.new_page()
        self.y -= size
        self.text(MARGIN, self.y, string, 'F1', size, color)
        self.y -= after

    def paragraph(self, string, size=8.5, color=GREY):
        self.y -= size
        self.text(MARGIN, self.y, string, 'F4', size, color)
        self.y -= 6

    def _row(self, lines, widths, header=False, shade=False):
        """Draw one row whose cells are already-wrapped line lists."""
        height = max(len(c) for c in lines) * LINE_H + 2 * VPAD
        right = MARGIN + sum(w + 2 * PAD for w in widths) * CHAR_W
        bottom = self.y - height
        if header or shade:
            self.rect(MARGIN, bottom, right - MARGIN, height, NAVY if header else ZEBRA)
        x = MARGIN
        for cell, width in zip(lines, widths):
            ty = self.y - VPAD - FONT_SIZE
            for line in cell:
                self.text(x + PAD * CHAR_W, ty, line, 'F3' if header else 'F2',
                          color=(1, 1, 1) if header else (0, 0, 0))
                ty -= LINE_H
            x += (width + 2 * PAD) * CHAR_W
            self.line(x, self.y, x, bottom)
        self.line(MARGIN, self.y, MARGIN, bottom)
        self.line(MARGIN, bottom, right, bottom)
        if header:
            self.line(MARGIN, self.y, right, self.y)
        self.y = bottom

    def table(self, title, headers, rows, widths=None, count=True, shades=None, carry=None):
        """`shades`: zebra flag per row (default: every other row). `carry`:
        per row, the first-column text to repeat (with '(cont.)') when the row
        is the first on a new page and its own first cell is blank."""
        widths = widths or column_widths(headers, rows)
        head = [wrap(h, w) for h, w in zip(headers, widths)]
        head_h = max(len(c) for c in head) * LINE_H + 2 * VPAD
        if count:
            title = f'{title}  ({len(rows):,})'
        self.heading(title, keep=head_h + LINE_H + 2 * VPAD)
        self._row(head, widths, header=True)
        for n, row in enumerate(rows):
            cells = [wrap(v, w) for v, w in zip(row, widths)]
            shade = shades[n] if shades else n % 2 == 1
            top_of_page = False
            while True:
                if top_of_page and carry and carry[n] and not any(cells[0]):
                    cells[0] = wrap(f'{carry[n]}\n(cont.)', widths[0])
                fits = int((self.room() - 2 * VPAD) / LINE_H)
                need = max(len(c) for c in cells)
                if need <= fits:
                    self._row(cells, widths, shade=shade)
                    break
                page_fits = int((PAGE_H - 2 * MARGIN - head_h - 2 * VPAD) / LINE_H)
                if fits >= 1 and (need > page_fits or fits >= 20):
                    # too tall for any page (or plenty of room left): split it
                    self._row([c[:fits] for c in cells], widths, shade=shade)
                    cells = [c[fits:] for c in cells]
                self.new_page()
                self._row(head, widths, header=True)
                top_of_page = True
        self.y -= 10  # gap before the next table


def render(pages, footer, title):
    """Serialise page content streams into PDF bytes."""
    objects = []  # index + 1 is the object number

    def add(body):
        objects.append(body)
        return len(objects)

    catalog = add(None)
    pages_obj = add(None)
    info = add(b'<< /Title %s /Producer (log_filter) >>' % pdf_string(title))
    fonts = {}
    for name, base in (('F1', b'Helvetica-Bold'), ('F2', b'Courier'),
                       ('F3', b'Courier-Bold'), ('F4', b'Helvetica')):
        fonts[name] = add(b'<< /Type /Font /Subtype /Type1 /BaseFont /' + base
                          + b' /Encoding /WinAnsiEncoding >>')
    resources = (b'<< /Font << '
                 + b' '.join(b'/%s %d 0 R' % (n.encode(), o) for n, o in fonts.items())
                 + b' >> >>')
    page_ids = []
    total = len(pages)
    for number, ops in enumerate(pages, 1):
        foot = f'{footer}   page {number} of {total}'
        ops = ops + [b'%.3f %.3f %.3f rg BT /F2 7 Tf %.1f %.1f Td %s Tj ET'
                     % (GREY + (MARGIN, MARGIN / 2, pdf_string(foot)))]
        stream = zlib.compress(b'\n'.join(ops))
        content = add(b'<< /Length %d /Filter /FlateDecode >>\nstream\n' % len(stream)
                      + stream + b'\nendstream')
        page_ids.append(add(b'<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %d %d] '
                            b'/Resources %s /Contents %d 0 R >>'
                            % (pages_obj, PAGE_W, PAGE_H, resources, content)))
    objects[catalog - 1] = b'<< /Type /Catalog /Pages %d 0 R >>' % pages_obj
    objects[pages_obj - 1] = (b'<< /Type /Pages /Kids ['
                              + b' '.join(b'%d 0 R' % p for p in page_ids)
                              + b'] /Count %d >>' % len(page_ids))

    out = bytearray(b'%PDF-1.4\n%\xe2\xe3\xcf\xd3\n')
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b'%d 0 obj\n' % number + body + b'\nendobj\n'
    xref = len(out)
    out += b'xref\n0 %d\n0000000000 65535 f \n' % (len(objects) + 1)
    out += b''.join(b'%010d 00000 n \n' % o for o in offsets)
    out += (b'trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n'
            % (len(objects) + 1, catalog, info, xref))
    return bytes(out)


def build(report, max_values=pdf_max_values, top=pdf_top, max_records=pdf_max_records):
    """Lay out the report; return the Pages."""
    group_by = report.get('group_by')
    doc = Pages()

    doc.heading(report.get('title') or pdf_title, size=16, after=6, color=(0, 0, 0))
    totals = report.get('totals', {})
    size = (f"{len(report.get('groups', {})):,} {group_by} values" if group_by else
            f"{len(report.get('records', [])):,} distinct rows")
    doc.paragraph(f"Generated {report.get('generated', '')} • {size} • "
                  f"{totals.get('Logs matched', 0):,} matching logs from "
                  f"{totals.get('Files parsed', 0)} files")

    # ---- summary ----
    doc.table('Run', ('Item', 'Value'),
              [(k, f'{v:,}' if isinstance(v, int) else str(v)) for k, v in totals.items()])

    filters = report.get('filters', {})
    doc.table('Settings', ('Setting', 'Value'),
              [('fields', ', '.join(report['fields'])), ('group_by', group_by or 'none'),
               ('sort_by', ', '.join(report.get('sort_by') or []) or 'default')]
              + [(k, json.dumps(v)) for k, v in filters.items()])

    # -d runs: which log server was read for each domain, and what was not read
    if report.get('sources'):
        doc.table('Log servers read', ('Domain', 'Log server', 'Server', 'Gateways', 'Status',
                                       'Read', 'Matched', 'Minutes'),
                  [[str(c) if not isinstance(c, int) else f'{c:,}' for c in row]
                   for row in report['sources']])
    if report.get('notes'):
        doc.table('Notes', ('Note',), [(n,) for n in report['notes']])

    if group_by:
        grouped(doc, report, max_values, top)
    else:
        ungrouped(doc, report, top, max_records)

    # ---- inputs and failures ----
    files = report.get('files', {})
    if files:
        doc.table('Files', ('File', 'Read', 'Matched', 'Malformed'),
                  [(p, f"{s.get('read', 0):,}", f"{s.get('matched', 0):,}",
                    f"{s.get('malformed', 0):,}") for p, s in files.items()])
    if report.get('failures'):
        doc.table('Failures', ('Item', 'Reason'), sorted(report['failures'].items()))
    return doc


def sorted_by(sort_by):
    """'service, most logs' for a table title; '' for the default order."""
    return ', '.join('most logs' if s == 'logs' else s for s in sort_by or [])


def ungrouped(doc, report, top, max_records):
    """Top values of every field by logs, then the records in the order
    report.json lists them (sort_by, or most logs first)."""
    fields = report['fields']
    records = report.get('records', [])

    for i, field in enumerate(fields):
        seen = Counter()
        for r in records:
            if r[i]:
                seen[r[i]] += r[-1]
        if not seen:
            continue
        ranked = sorted(seen.items(), key=lambda kv: (-kv[1], kv[0]))
        title = f'Top {field} (by logs)'
        if len(ranked) > top:
            title += f', {top} of {len(ranked):,}'
        doc.table(title, (field, 'Logs'),
                  [(label(field, v), f'{n:,}') for v, n in ranked[:top]], count=False)

    if records:
        shown = records[:max_records] if max_records else records
        order = sorted_by(report.get('sort_by'))
        title = f'Records (sorted by {order})' if order else 'Records (most logs first)'
        if len(shown) < len(records):
            title += f', {len(shown):,} of {len(records):,}; every row is in records.csv'
        doc.new_page()
        doc.table(title, fields + ['Logs'],
                  [[label(f, v) or '-' for f, v in zip(fields, r[:-1])] + [f'{r[-1]:,}']
                   for r in shown], count=len(shown) == len(records))


def grouped(doc, report, max_values, top):
    """Top values of every other field, then one table per group_by type."""
    group_by = report['group_by']
    collect = [f for f in report['fields'] if f != group_by]
    groups = report['groups']

    categories = {k: categorize(k) for k in groups}
    if any(ip is not None for ip, _ in categories.values()):
        counts = Counter(cat for _, cat in categories.values())
        doc.table(f'{group_by} type', ('Type', group_by, 'Logs'),
                  [(c, f'{counts[c]:,}',
                    f"{sum(g['logs'] for k, g in groups.items() if categories[k][1] == c):,}")
                   for c in CATEGORY_ORDER if counts[c]])

    for field in collect:
        seen = Counter(v for g in groups.values() for v in g['values'].get(field, []))
        if not seen:
            continue
        ranked = sorted(seen.items(), key=lambda kv: (-kv[1], kv[0]))
        title = f'Top {field} (by number of {group_by} values)'
        if len(ranked) > top:
            title += f', {top} of {len(ranked):,}'
        doc.table(title, (field, group_by),
                  [(label(field, v), f'{n:,}') for v, n in ranked[:top]], count=False)

    # ---- one table per category, groups in report.json order (sort_by) ----
    # With the records, each group gets a row per value of the detail field
    # (user, ...) listing everything else seen with it; without them (an old
    # report.json, or only one other field) a single row per group.
    detail = detail_field(collect) if report.get('records') and len(collect) > 1 else None
    rest = [f for f in collect if f != detail]
    per_group = detail_rows(report, detail) if detail else {}
    headers = [group_by] + ([detail] if detail else []) + rest
    order = sorted_by(report.get('sort_by'))

    tables = {}  # category -> (rows, shades, carry)
    for key, g in groups.items():
        first = f"{key}\n{g['hostname']}" if g['hostname'] else key
        if detail:
            subs = per_group.get(key) or {'': {f: set() for f in rest}}
            lines = [[label(detail, d) or '-']
                     + [clipped([label(f, v) for v in sorted(vals[f], key=value_key)],
                                max_values) or '-' for f in rest]
                     for d, vals in sorted(subs.items(), key=lambda kv: blank_last(kv[0]))]
        else:
            lines = [[clipped([label(f, v) for v in g['values'].get(f, [])], max_values) or '-'
                      for f in rest]]
        rows, shades, carry = tables.setdefault(categories[key][1], ([], [], []))
        shade = len({c for c in carry}) % 2 == 1  # alternate per group, not per row
        for n, line in enumerate(lines):
            rows.append([first if n == 0 else ''] + line)
            shades.append(shade)
            carry.append(key)
    all_rows = [r for rows, _, _ in tables.values() for r in rows]
    if all_rows:
        widths = column_widths(headers, all_rows)
        what = f'{detail} with their {", ".join(rest)}' if detail else ', '.join(rest)
        for cat in CATEGORY_ORDER:
            if cat in tables:
                rows, shades, carry = tables[cat]
                doc.new_page()
                title = (f'{cat} {group_by}: {what}'
                         + (f' (sorted by {order})' if order else '')
                         + f'  ({len(set(carry)):,} {group_by})')
                doc.table(title, headers, rows, widths, count=False, shades=shades, carry=carry)


def detail_field(collect):
    """The field that gets a row of its own under each group: 'user' when
    collected, else the first collected field that is not a port or Time."""
    if 'user' in collect:
        return 'user'
    return next((f for f in collect if f not in PORT_FIELDS and f != 'Time'), collect[0])


def detail_rows(report, detail):
    """{group_by value: {detail value: {other field: set of values}}} from the records."""
    fields = report['fields']
    gi, di = fields.index(report['group_by']), fields.index(detail)
    others = [(i, f) for i, f in enumerate(fields) if i not in (gi, di)]
    out = {}
    for rec in report['records']:
        sets = out.setdefault(rec[gi], {}).setdefault(rec[di], {f: set() for _, f in others})
        for i, f in others:
            if rec[i]:
                sets[f].add(rec[i])
    return out


def write_pdf(report, path, max_values=pdf_max_values, top=pdf_top,
              max_records=pdf_max_records):
    """Build the PDF for a report dict; return the file written."""
    path = Path(path)
    doc = build(report, max_values, top, max_records)
    title = report.get('title') or pdf_title
    footer = f"{title}   {report.get('generated', '')}"
    if report.get('build'):
        footer += f"   build {report['build']}"
    path.write_bytes(render(doc.pages, footer, title))
    logger.info('[pdf] wrote %s (%s pages)', path, len(doc.pages))
    return path


def main():
    parser = argparse.ArgumentParser(description='Render report.json as a PDF')
    parser.add_argument('-i', '--input', default=f'{fout}/report.json',
                        help='report.json from log_filter.py (default: %(default)s)')
    parser.add_argument('-o', '--output', help='PDF to write (default: next to the input)')
    parser.add_argument('-t', '--title', help='report title (default: the one in report.json)')
    parser.add_argument('--max-values', type=int, default=pdf_max_values,
                        help='values listed per cell, 0 = all (default: %(default)s)')
    parser.add_argument('--top', type=int, default=pdf_top,
                        help='rows in each "Top" table (default: %(default)s)')
    parser.add_argument('--max-records', type=int, default=pdf_max_records,
                        help='rows in the records table when not grouped, 0 = all '
                             '(default: %(default)s)')
    a = parser.parse_args()

    with open(a.input, encoding='utf-8') as f:
        report = json.load(f)
    if a.title:
        report['title'] = a.title
    out = a.output or str(Path(a.input).with_name('log_filter.pdf'))
    print(write_pdf(report, out, a.max_values, a.top, a.max_records))


if __name__ == '__main__':
    main()
