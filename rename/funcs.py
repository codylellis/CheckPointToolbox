"""Small helpers: time, polling, file names, names and DNs."""
import ipaddress
import re
import time

from config import reserved_names


class Clock:
    """time.time / time.sleep behind one object, so the tests can run a poll loop without waiting."""

    def now(self):
        return time.time()

    def sleep(self, seconds):
        time.sleep(seconds)


def poll(check, total, interval, clock=None):
    """Call check() until it returns something true (returned) or `total` seconds are over (the last
    value, falsy). check is called at least once."""
    clock = clock or Clock()
    end = clock.now() + total
    while True:
        value = check()
        if value or clock.now() >= end:
            return value
        clock.sleep(interval)


def duration(seconds):
    seconds = int(seconds)
    m, s = divmod(seconds, 60)
    h, m = divmod(m, 60)
    return f'{h}h {m}m {s}s' if h else f'{m}m {s}s' if m else f'{s}s'


def safe(name):
    """A name as a file name part."""
    return re.sub(r'[^A-Za-z0-9._-]+', '_', str(name)).strip('_') or '_'


def valid_ipv4(text):
    try:
        return isinstance(ipaddress.ip_address(text), ipaddress.IPv4Address)
    except ValueError:
        return False


HOSTNAME_RE = re.compile(r'^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$')
OBJECT_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$')


def hostname_error(name):
    """Why name is no Gaia hostname ('' when it is one): letters, digits and hyphens, 1-63 characters,
    no hyphen at either end, not all digits."""
    if not HOSTNAME_RE.fullmatch(name or ''):
        return (f'"{name}" is not a valid Gaia hostname (letters, digits and hyphens, 1-63 characters, '
                f'starting and ending with a letter or digit)')
    if name.isdigit():
        return f'"{name}" is not a valid Gaia hostname (all digits)'
    return ''


def object_name_error(name):
    """Why name cannot be a gateway object name and SIC CN ('' when it can): letters, digits, '_', '-'
    and '.', starting with a letter or digit, up to 100 characters, not a reserved word."""
    if not OBJECT_RE.fullmatch(name or ''):
        return (f'"{name}" is not a valid object name (letters, digits, "_", "-" and ".", starting with a '
                f'letter or digit, up to 100 characters; no spaces, commas or "=" in a SIC name)')
    if name.lower() in reserved_names:
        return f'"{name}" is a reserved name'
    return ''


def dn_cn(dn):
    """The CN of a SIC DN ('CN=GW1,O=mgmt.example.com.5kq2xa' -> 'GW1'; '' when there is none)."""
    m = re.search(r'(?:^|,)\s*cn=([^,]*)', dn or '', re.I)
    return m.group(1).strip() if m else ''


def dn_with_cn(dn, name):
    """dn with its CN replaced by name (the O= part is kept)."""
    if re.match(r'\s*cn=[^,]*', dn or '', re.I):
        return re.sub(r'^\s*cn=[^,]*', f'CN={name}', dn, count=1, flags=re.I)
    return f'CN={name},{dn}' if dn else f'CN={name}'


def version_tuple(text):
    """'R82.10' -> (82, 10); None when it is not a version."""
    m = re.search(r'R(\d+)(?:\.(\d+))?', text or '')
    return (int(m.group(1)), int(m.group(2) or 0)) if m else None
