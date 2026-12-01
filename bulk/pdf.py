"""One PDF of plain tables, written with the standard library only (Gaia has
no reportlab): Letter landscape, Courier cells, one bordered table per report
section, header row repeated on every page. Mail.reportfiles calls write_pdf with
Mail._tables and Mail._blocks after every run.
"""
import zlib
from pathlib import Path

from funcs import logger

# the pdf, relative to the output directory; it goes out with the Summary mail
PDF = Path('mail', 'bulk.pdf')

# page geometry (points): Letter landscape
PAGE_W, PAGE_H = 792, 612
MARGIN = 36
FONT_SIZE = 8
CHAR_W = FONT_SIZE * 0.6          # Courier advance width
ROW_H = 11
PAD = 1                           # blank characters each side of a cell
MAX_COL = 110                     # characters; longer cells are truncated
TITLE_SIZE = 12
# Output text: each gateway gets a page of its own, in the largest font from
# FONT_SIZE down to MIN_FONT (half-point steps) that fits it there; output too
# long even at MIN_FONT carries on to more pages. 3 points is small on paper
# but sharp when zoomed (the text is vector): about 150 lines of 400
# characters per page.
MIN_FONT = 3
LINE_GAP = 1.15                   # line height as a multiple of the font size


def fit(lines, height):
    """(font size, characters per line) for lines to fit in height points."""
    size = FONT_SIZE
    while True:
        width = int((PAGE_W - 2 * MARGIN) / (size * 0.6))
        rows = sum(max(1, -(-len(line) // width)) for line in lines)
        if rows * size * LINE_GAP <= height or size <= MIN_FONT:
            return size, width
        size -= 0.5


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
        self.ops.append(b'BT /%s %g Tf %.1f %.1f Td %s Tj ET'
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
        if not table:
            table = [('none',) + ('',) * (len(headers) - 1)]
        usable = int((PAGE_W - 2 * MARGIN) / CHAR_W) - 2 * PAD * len(headers)
        widths = column_widths(headers, table, usable)
        right = MARGIN + sum(w + 2 * PAD for w in widths) * CHAR_W
        if self.y - (TITLE_SIZE + 6 + 2 * ROW_H) < MARGIN:
            self.new_page()
        self.y -= TITLE_SIZE
        self.text(MARGIN, self.y, title, 'F1', TITLE_SIZE)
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

    def heading(self, title, size=TITLE_SIZE, room=2):
        """A bold title, on a new page unless room text lines fit under it."""
        if self.y - (size + 6 + room * ROW_H) < MARGIN:
            self.new_page()
        self.y -= size
        self.text(MARGIN, self.y, title, 'F1', size)
        self.y -= 6

    def block(self, title, lines):
        """Plain Courier text under a heading, no table, on a page of its own
        in the font that fits it there (see fit); lines wider than the page
        wrap onto the next line."""
        if self.y < PAGE_H - MARGIN:
            self.new_page()
        self.heading(title, TITLE_SIZE - 2)
        lines = [line.expandtabs(8) for line in lines]
        size, width = fit(lines, self.y - MARGIN)
        step = size * LINE_GAP
        for line in lines:
            for start in range(0, max(len(line), 1), width):
                if self.y - step < MARGIN:
                    self.new_page()
                self.y -= step
                self.text(MARGIN, self.y + size * 0.375, line[start:start + width], size=size)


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


def write_pdf(tables, path, footer, blocks=(), blocks_title='Output'):
    """Write tables, a list of (title, headers, rows of strings), to path,
    then blocks, a list of (title, text lines), as plain text, one page each
    (titled '<blocks_title>: <title>')."""
    path = Path(path)
    doc = Pages()
    for title, headers, table in tables:
        doc.table(f'{title}  ({len(table)} rows)', headers, table)
    for title, lines in blocks:
        doc.block(f'{blocks_title}: {title}', lines)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(render(doc.pages, footer))
    logger.info('[pdf] wrote %s (%s tables, %s text blocks, %s pages)', path, len(tables),
                len(blocks), len(doc.pages))
    return path
