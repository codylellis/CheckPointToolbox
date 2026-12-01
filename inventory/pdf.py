#!/usr/bin/python3
"""Turn the JSON reports in the output directory into one PDF of plain tables.

    ./pdf.py                      # {fout}/<folder>/*.json -> {fout}/mail/inventory.pdf
    ./pdf.py -i /some/output -o /tmp/report.pdf

Written with the standard library only (Gaia has no reportlab): Letter
landscape, Courier cells, one bordered table per JSON file, header row
repeated on every page. Report.writefiles calls write_pdf after every run.
"""
import argparse
import json
import zlib
from datetime import datetime
from pathlib import Path

from config import fout
from funcs import logger
from version import BUILD

# (file, title, column headers, key depth, leaf)
# The first `depth` dict levels become the leading columns. The leaf is then
# one cell, or, when `leaf` is ROWS, one row per list item, or, when `leaf` is
# a tuple of field names, one column per field of the leaf dict.
# the pdf, relative to the output directory; it goes out with the mail
PDF = Path('mail', 'inventory.pdf')

ROWS = 'rows'
SECTIONS = [
    ('informational/total_object_count.json', 'Totals', ('object', 'count'), 1, None),
    ('objects/inventory.json', 'Responsive gateways by domain', ('domain', 'gateway'), 1, ROWS),
    ('objects/inventory_mgmt.json', 'Responsive management servers by cprid context',
     ('domain', 'server'), 1, ROWS),
    ('topology/all_gateway_topology.json',
     'Every gateway by domain (before connectivity test)',
     ('domain', 'gateway', 'name', 'responsive'), 2, ('name', 'responsive')),
    ('topology/external_topology.json', 'External interface per gateway',
     ('gateway', 'gateway_ip', 'ip', 'interface', 'cluster', 'vip'), 1,
     ('gateway_ip', 'ip', 'interface', 'cluster', 'vip')),
    ('objects/failures.json', 'Failures', ('object', 'reason'), 1, None),
    ('informational/device_type.json', 'Gateway OS', ('gateway', 'os'), 1, None),
    ('informational/gateway_to_domain.json', 'Gateway domain', ('gateway', 'domain'), 1, None),
    ('objects/main_fw.json', 'Gaia / VSX gateways', ('gateway', 'name'), 1, None),
    ('objects/smb_fw.json', 'Gaia Embedded gateways', ('gateway', 'name'), 1, None),
    ('informational/cluster_vip.json', 'Cluster VIPs', ('domain', 'cluster', 'vip'), 2, None),
    ('objects/externally_managed.json', 'Externally managed gateways',
     ('domain', 'gateway', 'ipv4-address'), 2, ('ipv4-address',)),
    ('objects/interoperable_device.json', 'Interoperable devices',
     ('domain', 'device', 'ipv4-address'), 2, ('ipv4-address',)),
    ('topology/management.json', 'Management servers (MDM / MLM / CMA / CLM / SmartEvent ...)',
     ('domain', 'server', 'ipv4-address', 'type', 'mds', 'active'), 2,
     ('ipv4-address', 'type', 'mds', 'active')),
    ('objects/groups.json', 'Network groups (nested groups flattened)',
     ('domain', 'group', 'object', 'value'), 3, None),
    ('objects/groups_unsupported.json', 'Group members skipped', ('domain', 'member'), 1, ROWS),
    ('vpn/vpn_communities.json', 'VPN communities',
     ('domain', 'community', 'type', 'encryption_method', 'ike_p1_encryption',
      'ike_p2_encryption', 'tunnel_granularity', 'shared_secrets_configured'), 2,
     ('type', 'encryption_method', 'ike_p1_encryption', 'ike_p2_encryption',
      'tunnel_granularity', 'shared_secrets_configured')),
    ('vpn/vpn_gateways.json', 'VPN community gateways (VPN domain resolved)',
     ('domain', 'community', 'gateway', 'role', 'ip', 'vpn_domain', 'networks'), 3,
     ('role', 'ip', 'vpn_domain', 'networks')),
]

# page geometry (points): Letter landscape
PAGE_W, PAGE_H = 792, 612
MARGIN = 36
FONT_SIZE = 8
CHAR_W = FONT_SIZE * 0.6          # Courier advance width
ROW_H = 11
PAD = 1                           # blank characters each side of a cell
MAX_COL = 70                      # characters; longer cells are truncated
TITLE_SIZE = 12


def cell(value):
    """One cell's text for any JSON value."""
    if value is None:
        return ''
    if isinstance(value, bool):
        return 'True' if value else 'False'
    if isinstance(value, list) and len(value) == 2 and isinstance(value[0], str):
        first, second = value
        if isinstance(second, int) and not isinstance(second, bool):
            return f'{first}/{second}'          # network: [subnet, mask length]
        if isinstance(second, str):
            return f'{first} - {second}'        # address range: [first, last]
    if isinstance(value, (list, dict)):
        return json.dumps(value)
    return str(value)


def rows(value, depth, leaf=None, prefix=()):
    """Flatten a JSON value into table rows (tuples of strings)."""
    if depth > 0 and isinstance(value, dict):
        if not value:
            return [prefix + ('',)]
        out = []
        for key, item in value.items():
            out.extend(rows(item, depth - 1, leaf, prefix + (str(key),)))
        return out
    if leaf == ROWS and isinstance(value, list):
        return [prefix + (cell(v),) for v in value] or [prefix + ('',)]
    if isinstance(leaf, tuple):
        data = value if isinstance(value, dict) else {}
        return [prefix + tuple(cell(data.get(f)) for f in leaf)]
    return [prefix + (cell(value),)]


FW_MGMT_TITLE = 'Management servers (MDM / MLM / SmartEvent ...)'


def fw_mgmt_scope(directory):
    """True when the last run that wrote management.json was -g (scope fw-mgmt):
    mail/mail.json says so (a -g run leaves the full run's objects/run.json in
    place), else objects/run.json (an output from before)."""
    for name in (('mail', 'mail.json'), ('objects', 'run.json')):
        try:
            data = json.loads(Path(directory, *name).read_text(encoding='utf-8'))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and 'scope' in data:
            return data['scope'] == 'fw-mgmt'
    return False


def load_sections(directory, fwmgmt=None):
    """Yield (title, headers, rows) for every report file present; fwmgmt None
    reads the scope from the directory (fw_mgmt_scope)."""
    directory = Path(directory)
    fwmgmt = fw_mgmt_scope(directory) if fwmgmt is None else fwmgmt
    for name, title, headers, depth, leaf in SECTIONS:
        path = directory / name
        if not path.is_file():
            continue
        data = json.loads(path.read_text(encoding='utf-8'))
        if not data and name.startswith('vpn/'):
            continue        # no VPN communities: no empty table
        table = rows(data, depth, leaf)
        width = len(headers)
        table = [tuple(row[:width]) + ('',) * (width - len(row)) for row in table]
        if fwmgmt and name == 'topology/management.json':
            title = FW_MGMT_TITLE       # -g keeps only MDM / MLM / SmartEvent
        yield f'{title}  [{name}]', headers, table


def column_widths(headers, table, limit):
    """Characters per column: as wide as the content, capped, shrunk to fit."""
    widths = [min(MAX_COL, max([len(h)] + [len(r[c]) for r in table]))
              for c, h in enumerate(headers)]
    while sum(widths) > limit and max(widths) > 4:
        widths[widths.index(max(widths))] -= 1
    return widths


def clip(text, width):
    return text if len(text) <= width else text[:max(width - 3, 1)] + '...'


def pdf_string(text):
    """Escape text for a PDF literal string in WinAnsi encoding."""
    data = text.encode('cp1252', 'replace')
    return b'(' + data.replace(b'\\', b'\\\\').replace(b'(', b'\\(').replace(b')', b'\\)') + b')'


class Pages:
    """Accumulates page content streams and lays tables out across pages."""

    def __init__(self):
        self.pages = []
        self.ops = None
        self.y = 0
        self.new_page()

    def new_page(self):
        self.ops = []
        self.pages.append(self.ops)
        self.y = PAGE_H - MARGIN

    def text(self, x, y, string, font='F2', size=FONT_SIZE):
        self.ops.append(b'BT /%s %d Tf %.1f %.1f Td %s Tj ET'
                        % (font.encode(), size, x, y, pdf_string(string)))

    def line(self, x1, y1, x2, y2):
        self.ops.append(b'%.1f %.1f m %.1f %.1f l S' % (x1, y1, x2, y2))

    def _row(self, values, widths, bold=False):
        x = MARGIN
        bottom = self.y - ROW_H
        for value, width in zip(values, widths):
            self.text(x + PAD * CHAR_W, bottom + 3, clip(value, width), 'F3' if bold else 'F2')
            x += (width + 2 * PAD) * CHAR_W
            self.line(x, self.y, x, bottom)
        self.line(MARGIN, self.y, MARGIN, bottom)
        self.line(MARGIN, bottom, x, bottom)
        self.y = bottom

    def table(self, title, headers, table):
        usable = int((PAGE_W - 2 * MARGIN) / CHAR_W) - 2 * PAD * len(headers)
        widths = column_widths(headers, table, usable)
        right = MARGIN + sum(w + 2 * PAD for w in widths) * CHAR_W
        if self.y - (TITLE_SIZE + 6 + 2 * ROW_H) < MARGIN:
            self.new_page()
        self.y -= TITLE_SIZE
        self.text(MARGIN, self.y, f'{title}  ({len(table)} rows)', 'F1', TITLE_SIZE)
        self.y -= 6
        self.line(MARGIN, self.y, right, self.y)
        self._row(headers, widths, bold=True)
        for row in table:
            if self.y - ROW_H < MARGIN:
                self.new_page()
                self.line(MARGIN, self.y, right, self.y)
                self._row(headers, widths, bold=True)
            self._row(row, widths)
        self.y -= ROW_H  # gap before the next table


def render(pages, footer):
    """Serialise page content streams into PDF bytes."""
    objects = []  # index + 1 is the object number

    def add(body):
        objects.append(body)
        return len(objects)

    catalog = add(None)
    pages_obj = add(None)
    fonts = {}
    for name, base in (('F1', b'Helvetica-Bold'), ('F2', b'Courier'), ('F3', b'Courier-Bold')):
        fonts[name] = add(b'<< /Type /Font /Subtype /Type1 /BaseFont /' + base
                          + b' /Encoding /WinAnsiEncoding >>')
    resources = (b'<< /Font << '
                 + b' '.join(b'/%s %d 0 R' % (n.encode(), o) for n, o in fonts.items())
                 + b' >> >>')
    page_ids = []
    total = len(pages)
    for number, ops in enumerate(pages, 1):
        foot = f'{footer}   page {number} of {total}'
        ops = ops + [b'BT /F2 7 Tf %.1f %.1f Td %s Tj ET' % (MARGIN, MARGIN / 2, pdf_string(foot))]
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
    out += (b'trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n'
            % (len(objects) + 1, catalog, xref))
    return bytes(out)


def write_pdf(directory=fout, path=None, shown=None, fwmgmt=None):
    """Build the PDF from the reports in directory; return the file written.
    shown is the directory to name in messages when directory is only a staging
    area that is renamed to it afterwards; fwmgmt the run's -g (None: read it
    from the directory)."""
    path = Path(path or Path(directory) / PDF)
    where = Path(shown) if shown else Path(directory)
    doc = Pages()
    sections = 0
    for title, headers, table in load_sections(directory, fwmgmt):
        doc.table(title, headers, table)
        sections += 1
    if not sections:
        raise FileNotFoundError(f'no report files found in {where}')
    footer = f'inventory   build {BUILD}   {datetime.now():%Y-%m-%d %H:%M}'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(render(doc.pages, footer))
    try:
        named = where / path.relative_to(directory) if shown else path
    except ValueError:
        named = path
    logger.info('[pdf] wrote %s (%s tables, %s pages)', named, sections, len(doc.pages))
    return path


def main():
    parser = argparse.ArgumentParser(description='Convert the JSON reports into one PDF of tables')
    parser.add_argument('-i', '--input', default=fout, help=f'report directory (default: {fout})')
    parser.add_argument('-o', '--output',
                        help=f'PDF to write (default: <input>/{PDF.as_posix()})')
    a = parser.parse_args()
    print(write_pdf(a.input, a.output))


if __name__ == '__main__':
    main()
