import re
import shlex
import socket
from datetime import datetime
from subprocess import TimeoutExpired

from config import external_probe
from funcs import CommandError, Funcs, logger, new_session, nice_time
from management import SYSTEM_DATA

# topology/gateway_inventory: one row per gateway, unreachable ones included (status says why)
# os-name is the appliance's own hostname
INVENTORY_COLUMNS = ['gw-ip', 'name', 'os-name', 'domain-name', 'domain-ip',
                     'appliance-sn', 'appliance-model', 'os-version', 'jumbo-version',
                     'build-number', 'status']

# topology/threat_IPS_AV_AB_report: one row per gateway read
THREAT_COLUMNS = ['Name', 'IP', 'Version', 'Access_Policy', 'Access_Policy_Installed',
                  'Threat_Policy', 'Threat_Policy_Installed', 'IPS_Enabled', 'IPS_Profile',
                  'IPS_Version', 'IPS_Last_Update', 'Anti-Virus_Anti-Bot_Enabled']

# the gateway's route to this address names its external interface (and the
# address it leaves from): external_topology. external_probe in config.py.
EXTERNAL_PROBE = external_probe

# Run on the gateway with cprid_util rexec: 'cpstat os', its hostname, the
# Jumbo take (Gaia), the route to EXTERNAL_PROBE, the installed access policy
# ('fw stat'), the IPS and Threat Prevention blade state and threat policy
# ('ips stat', 'fw stat -b AMW'), on Gaia Embedded (SMB, which has /pfrm2.0
# and no Jumbo) the firmware version and, on SMB or when 'cpstat os' has no
# Appliance SN, 'show diag' for the serial number (some SMB report it nowhere
# else). Each part after cpstat starts with an '@@<part>' line. cprid_util
# passes '$' through unexpanded, so cpstat runs again rather than into a
# variable, and the closing 'true' keeps clish's 'Invalid command' on Gaia
# from failing the read.
REMOTE = ('cpstat os 2>&1; '
          'echo @@hostname; hostname 2>/dev/null; '
          'echo @@jumbo; cpinfo -y fw1 2>/dev/null | grep JUMBO_HF_MAIN; '
          f'echo @@route; ip route get {shlex.quote(EXTERNAL_PROBE)} 2>&1; '
          'echo @@fwstat; fw stat 2>&1; '
          'echo @@ips; ips stat 2>&1; '
          'echo @@amw; fw stat -b AMW 2>&1; '
          'if [ -d /pfrm2.0 ]; then echo @@smb; clish -c "show software-version" 2>&1; fi; '
          'if [ -d /pfrm2.0 ] || ! cpstat os 2>/dev/null | grep -Eq "^Appliance SN:[[:space:]]*[^[:space:]-]"; '
          'then echo @@diag; clish -c "show diag" 2>&1; fi; true')


def yes_no(value):
    """'Yes' / 'No' for a blade state ('Enabled', 'Disabled', 'Off' ...), '' when unknown."""
    value = (value or '').strip().lower()
    if value.startswith(('enabled', 'on')):
        return 'Yes'
    if value.startswith(('disabled', 'off')):
        return 'No'
    return ''


def install_time(text, formats):
    """An install time as 'Oct 20, 2026 10:47 AM'; the text as it is when no format fits."""
    text = ' '.join(text.split())
    for fmt in formats:
        try:
            return nice_time(datetime.strptime(text, fmt))
        except ValueError:
            pass
    return text


def parse_policies(parts):
    """Access policy ('fw stat') and threat policy ('fw stat -b AMW'): name and
    install time, '' when none is installed."""
    found = dict.fromkeys(('Access_Policy', 'Access_Policy_Installed', 'Threat_Policy',
                           'Threat_Policy_Installed'), '')
    # 'localhost ras-main         20Oct2026 10:47:15 :  [>eth0] [<eth0] ...'
    access = re.search(r'^\S+\s+(\S+)\s+(\d{1,2}[A-Za-z]{3}\d{4}\s+\d{1,2}:\d{2}:\d{2})',
                       '\n'.join(parts.get('fwstat', ())), re.MULTILINE)
    if access:
        found['Access_Policy'] = access.group(1)
        found['Access_Policy_Installed'] = install_time(access.group(2), ('%d%b%Y %H:%M:%S',))
    # 'Policy:            ras-main  Wed Oct 21 16:08:09 2026 (traditional=1)'
    threat = re.search(r'^\s*Policy:\s*(\S+)\s+(.*?)\s*(?:\(|$)',
                       '\n'.join(parts.get('amw', ())), re.MULTILINE)
    if threat:
        found['Threat_Policy'] = threat.group(1)
        found['Threat_Policy_Installed'] = install_time(
            threat.group(2), ('%a %b %d %H:%M:%S %Y',))
    return found


def parse_threat(parts):
    """IPS / Anti-Virus / Anti-Bot fields and the installed policies from the
    'fwstat', 'ips' and 'amw' parts of the REMOTE output."""
    ips = [line.strip() for line in parts.get('ips', ())]
    amw = '\n'.join(parts.get('amw', ()))
    found = {'IPS_Enabled': '', 'IPS_Profile': '', 'IPS_Version': ''}
    for i, line in enumerate(ips):
        key, sep, value = line.partition(':')
        key = key.strip().lower()
        if line.lower().startswith('ips blade is disabled'):
            found['IPS_Enabled'] = 'No'
        elif sep and key == 'ips status':
            found['IPS_Enabled'] = yes_no(value)
        elif sep and key == 'ips update version':
            found['IPS_Version'] = value.strip()
        elif sep and key == 'active profiles':
            # the profile names follow, one per line, until the next 'key: value'
            names = [value.strip()] if value.strip() else []
            for name in ips[i + 1:]:
                if not name or ':' in name:
                    break
                names.append(name)
            found['IPS_Profile'] = ' / '.join(names)
    if not found['IPS_Enabled']:
        # no 'ips stat' (e.g. SMB): the IPS line of 'fw stat -b AMW'
        ips_line = re.search(r'^\s*IPS:\s*(\S+)', amw, re.MULTILINE)
        found['IPS_Enabled'] = yes_no(ips_line.group(1)) if ips_line else ''
    av = re.search(r'^\s*Anti[ -]?Virus:\s*(\S+)', amw, re.MULTILINE | re.IGNORECASE)
    ab = re.search(r'^\s*Anti[ -]?Bot:\s*(\S+)', amw, re.MULTILINE | re.IGNORECASE)
    av = yes_no(av.group(1)) if av else ''
    ab = yes_no(ab.group(1)) if ab else ''
    if 'blades are disabled' in amw.lower():
        av = ab = 'No'
    if av == ab:
        found['Anti-Virus_Anti-Bot_Enabled'] = av
    elif 'Yes' in (av, ab):
        found['Anti-Virus_Anti-Bot_Enabled'] = 'Anti-Virus only' if av == 'Yes' else 'Anti-Bot only'
    else:
        found['Anti-Virus_Anti-Bot_Enabled'] = ''
    found.update(parse_policies(parts))
    return found


def gwinventory_order(row):
    """Domain, then gateway name, then IP."""
    return row['domain-name'].lower(), row['domain-ip'], row['name'].lower(), row['gw-ip']


def threat_order(row):
    """Gateway name, then IP."""
    return row.get('Name', '').lower(), row.get('IP', '')


def parse_gateway(text):
    """The inventory fields in one gateway's REMOTE output. A field the
    gateway did not report is ''; no 'cpstat os' fields at all raises."""
    parts, current = {'cpstat': []}, 'cpstat'
    for line in text.splitlines():
        if line.startswith('@@'):
            current = line[2:].strip()
            parts[current] = []
        else:
            parts.setdefault(current, []).append(line)
    stat = {}
    for line in parts['cpstat']:
        key, sep, value = line.partition(':')
        if sep and key.strip():
            stat[key.strip()] = value.strip().strip('-').strip()
    if not any(k.startswith('SVN Foundation') or k.startswith('OS ') for k in stat):
        detail = ' '.join(text.split())[:200] or 'no output'
        raise ValueError(f'no cpstat os output: {detail}')

    found = {
        'os-name': next((line.strip() for line in parts.get('hostname', ()) if line.strip()),
                        ''),
        'appliance-sn': stat.get('Appliance SN', ''),
        'appliance-model': stat.get('Appliance Name', ''),
        'os-version': stat.get('SVN Foundation Version String', ''),
        'build-number': stat.get('SVN Foundation Build Number', ''),
        'jumbo-version': '',
    }
    jumbo = re.search(r'JUMBO_HF_MAIN\s+Take:\s*(\d+)', '\n'.join(parts.get('jumbo', ())))
    if jumbo:
        found['jumbo-version'] = jumbo.group(1)
    # '8.8.8.8 via 203.0.113.1 dev eth1 src 203.0.113.70'
    route = '\n'.join(parts.get('route', ()))
    dev, src = re.search(r'\bdev\s+(\S+)', route), re.search(r'\bsrc\s+(\S+)', route)
    found['external-interface'] = dev.group(1) if dev else ''
    found['external-ip'] = src.group(1) if src else ''
    found['threat'] = parse_threat(parts)
    if 'smb' in parts:
        # SMB firmware (e.g. R81.10.15) stands in for the Jumbo take
        smb = '\n'.join(parts['smb'])
        firmware = re.search(r'\bR\d+(?:\.\d+)+\b', smb)
        if firmware:
            found['jumbo-version'] = firmware.group(0)
    # 'Serial number: BA24B05589' in 'show diag' is the appliance's own record:
    # it wins over cpstat's Appliance SN, which some SMB leave empty
    serial = re.search(r'^\s*Serial number\s*:\s*([^\s:]+)', '\n'.join(parts.get('diag', ())),
                       re.IGNORECASE | re.MULTILINE)
    if serial:
        found['appliance-sn'] = serial.group(1)
    return found


class GwInventory(Funcs):
    """topology/gateway_inventory: every gateway with its domain, hostname,
    appliance model and serial, OS version, Jumbo take and build, read from the
    gateway itself over CPRID. Gateways that failed the connectivity test
    are listed with their reason and no hardware fields."""

    def gwinventory(self):
        domains = self._domain_names()
        first = {}   # gateway ip -> first domain it was found in
        for domain, gws in self.allgws.items():
            for ip in gws:
                first.setdefault(ip, domain)
        reachable = {ip for gws in self.inventory.values() for ip in gws}
        work = []
        for ip, domain in first.items():
            obj = self.gwobjects.get(ip, {})
            row = dict.fromkeys(INVENTORY_COLUMNS, '')
            row.update({'gw-ip': ip, 'name': obj.get('name', ''),
                        'domain-name': domains.get(domain, ''), 'domain-ip': domain})
            if ip in reachable:
                work.append((domain, row))
            else:
                row['status'] = self.failures.get(ip, 'not reachable')
                self._add_row(row)
        logger.info('[gwinventory] reading %s gateways (%s unreachable)',
                    len(work), len(first) - len(work))
        self.smp(self._gateway_row, work)
        # IPS_Last_Update: when the domain's management last updated IPS
        updated = {}
        for domain in {row['domain-ip'] for row in self.threat_rows}:
            updated[domain] = self._ips_last_update(domain)
        for row in self.threat_rows:
            # a gateway with IPS off takes no IPS update
            domain = row.pop('domain-ip')
            row['IPS_Last_Update'] = '' if row['IPS_Enabled'] == 'No' else updated.get(domain, '')
        logger.info('[gwinventory] %s gateways, %s read', len(self.gwinventory_rows),
                    sum(1 for r in self.gwinventory_rows if r['status'] == 'ok'))

    def _domain_names(self):
        """{domain (CMA) ip: domain name}, from management.json. An SMS is
        its own domain, named after its host name."""
        if self.sms:
            return {d: socket.gethostname() for d in self.domainlist}
        names = {}
        for domain, servers in self.management.items():
            if domain == SYSTEM_DATA:
                continue
            for server in servers.values():
                if server.get('type') == 'CMA' and server.get('ipv4-address'):
                    names[server['ipv4-address']] = domain
        return names

    def _ips_last_update(self, domain):
        """'show ips-status' last-updated of one domain as 'Oct 22, 2026 8:31 AM'
        (local time, like the policy install times), '' when unread."""
        try:
            reply = self._mgmt_cli(domain, 'show', 'ips-status')
            updated = reply.get('last-updated') or {}
            if isinstance(updated.get('posix'), (int, float)):
                return nice_time(datetime.fromtimestamp(updated['posix'] / 1000))
            return updated.get('iso-8601') or ''
        except Exception as e:
            logger.warning('[gwinventory] %s : show ips-status : %s', domain, e)
            self.failures[f'ips-status:{domain}'] = f'[gwinventory] : show ips-status : {e}'
            return ''

    def _add_row(self, row):
        with self.gwinventory_lock:
            self.gwinventory_rows.append(row)

    def _gateway_row(self, domain, row):
        """Read one gateway over CPRID and add its row; a failure is the
        row's status and a failures entry, never the end of the stage."""
        ip = row['gw-ip']
        sid = new_session()
        logger.info('[gwinventory] session=%s %s : %s', sid, domain, ip)
        prefix = '' if self.sms else f'mdsenv {shlex.quote(str(domain))}\n'
        try:
            out = self.runcmd(f'{prefix}cprid_util -server {shlex.quote(ip)} -verbose rexec '
                              f'-rcmd /bin/bash -c {shlex.quote(REMOTE)}')
            found = parse_gateway(out)
            for key in ('os-name', 'appliance-sn', 'appliance-model', 'os-version',
                        'jumbo-version', 'build-number'):
                row[key] = found[key]
            row['status'] = 'ok'
            logger.info('[gwinventory] %s : %s', ip, row)
            threat = dict(found['threat'], Name=row['name'], IP=ip,
                          Version=found['os-version'])
            threat['domain-ip'] = domain   # replaced by IPS_Last_Update once all are read
            with self.gwinventory_lock:
                self.threat_rows.append(threat)
            # single gateways, cluster members and SMB; a VSX member's VS0
            # route says nothing about its virtual systems. A cluster member's
            # traffic can leave hidden behind the cluster's VIP on that interface.
            if found['external-interface'] and self.devtype.get(ip) != 'Gaia VSX':
                member = self.clustermembers.get(ip, {})
                with self.gwinventory_lock:
                    self.external[ip] = {
                        'name': row['name'], 'ip': found['external-ip'],
                        'interface': found['external-interface'],
                        'cluster': member.get('cluster', ''),
                        'vip': member.get('vips', {}).get(found['external-interface'], '')}
        except TimeoutExpired:
            row['status'] = 'timeout'
        except CommandError as e:
            # cprid_util reports the sk174346 NULL BUF condition on stdout
            row['status'] = 'CPRID Error : (NULL BUF)' if 'NULL' in e.stdout else str(e)
        except Exception as e:
            logger.exception('[gwinventory] %s', ip)
            row['status'] = f'Error : {e}'
        if row['status'] != 'ok':
            logger.warning('[gwinventory] %s : %s', ip, row['status'])
            self.failures[f'gwinventory:{ip}'] = f'[gwinventory] : {row["status"]}'
        self._add_row(row)
