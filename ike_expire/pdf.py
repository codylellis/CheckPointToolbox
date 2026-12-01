"""A small PDF writer (standard library only: Gaia's python3 has no PDF packages).

Text in the 14 standard PDF fonts (nothing embedded), filled rectangles and
lines, any number of pages, Flate-compressed content. Enough for a report
table: Courier is monospaced (every character 0.6 x the font size wide), so
columns line up by character count.

    doc = Pdf()                         # Letter landscape, points (1/72 in)
    doc.page()
    doc.text(36, 560, 'Title', 'HB', 14)
    doc.rect(36, 500, 100, 12, (0.9, 0.9, 0.9))
    doc.save('out.pdf')

Coordinates start at the bottom left corner of the page.
"""
import zlib

FONTS = {'H': 'Helvetica', 'HB': 'Helvetica-Bold', 'C': 'Courier', 'CB': 'Courier-Bold'}
LETTER_LANDSCAPE = (792, 612)


def pdf_text(s):
    """A str -> PDF string literal bytes (WinAnsi: latin-1 plus a few, others become '?')."""
    s = str(s).replace('…', '\x85').replace('–', '\x96').replace('—', '\x97')
    b = s.encode('latin-1', errors='replace')
    return b'(' + b.replace(b'\\', b'\\\\').replace(b'(', b'\\(').replace(b')', b'\\)') + b')'


def num(v):
    return (f'{v:.2f}'.rstrip('0').rstrip('.') or '0') if isinstance(v, float) else str(v)


class Pdf:

    def __init__(self, size=LETTER_LANDSCAPE, title=''):
        self.width, self.height = size
        self.title = title
        self.pages = []                 # content operators of each page (lists of str)
        self.at = -1                    # the page drawn on

    def page(self):
        """Start a new page and draw on it."""
        self.pages.append([])
        self.at = len(self.pages) - 1

    def goto(self, i):
        """Draw on page i (0-based) again, e.g. for 'Page i of n' footers."""
        self.at = i

    def _op(self, s):
        self.pages[self.at].append(s)

    def text(self, x, y, s, font='H', size=9, color=(0, 0, 0)):
        r, g, b = color
        self._op(f'BT {num(r)} {num(g)} {num(b)} rg /{font} {num(size)} Tf {num(x)} {num(y)} Td '
                 f'{pdf_text(s).decode("latin-1")} Tj ET')

    def rect(self, x, y, w, h, color):
        r, g, b = color
        self._op(f'{num(r)} {num(g)} {num(b)} rg {num(x)} {num(y)} {num(w)} {num(h)} re f')

    def line(self, x1, y1, x2, y2, color=(0.7, 0.7, 0.7), width=0.5):
        r, g, b = color
        self._op(f'{num(r)} {num(g)} {num(b)} RG {num(width)} w {num(x1)} {num(y1)} m {num(x2)} {num(y2)} l S')

    def build(self):
        """The whole file as bytes."""
        objs = []                       # object n is objs[n - 1]

        def add(body):
            objs.append(body)
            return len(objs)

        catalog = add(None)
        pages = add(None)
        fonts = {k: add(f'<< /Type /Font /Subtype /Type1 /BaseFont /{v} /Encoding /WinAnsiEncoding >>'.encode())
                 for k, v in FONTS.items()}
        font_res = ' '.join(f'/{k} {n} 0 R' for k, n in fonts.items())
        kids = []
        for ops in self.pages or [[]]:
            data = zlib.compress('\n'.join(ops).encode('latin-1'))
            content = add(b'<< /Length %d /Filter /FlateDecode >>\nstream\n' % len(data) + data + b'\nendstream')
            kids.append(add(f'<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 {self.width} {self.height}] '
                            f'/Resources << /Font << {font_res} >> >> /Contents {content} 0 R >>'.encode()))
        objs[catalog - 1] = f'<< /Type /Catalog /Pages {pages} 0 R >>'.encode()
        objs[pages - 1] = (f'<< /Type /Pages /Kids [{" ".join(f"{k} 0 R" for k in kids)}] '
                           f'/Count {len(kids)} >>').encode()
        info = add(b'<< /Title ' + pdf_text(self.title) + b' /Producer (ike_expire) >>')

        out = bytearray(b'%PDF-1.4\n%\xe2\xe3\xcf\xd3\n')
        offsets = []
        for n, body in enumerate(objs, 1):
            offsets.append(len(out))
            out += b'%d 0 obj\n' % n + body + b'\nendobj\n'
        xref = len(out)
        out += b'xref\n0 %d\n0000000000 65535 f \n' % (len(objs) + 1)
        out += b''.join(b'%010d 00000 n \n' % o for o in offsets)
        out += b'trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n' % (
            len(objs) + 1, catalog, info, xref)
        return bytes(out)

    def save(self, path):
        with open(path, 'wb') as f:
            f.write(self.build())
