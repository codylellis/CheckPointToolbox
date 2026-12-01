import csv
import json
import re
from datetime import datetime
from pathlib import Path
from time import time

from config import devt, fout, fw_feed, invf, object_types, target_min_ratio
from funcs import atomic_write, logger, merge_dirs, swap_dirs
from gwinventory import INVENTORY_COLUMNS, THREAT_COLUMNS, gwinventory_order, threat_order
from mail import Mail
from management import reported_management
from mgmtinventory import MGMT_INVENTORY_COLUMNS, mgmtinventory_order
from objects import KEEP_FIELDS, object_file
from pdf import write_pdf
from upload import Uploader, server_folder, size_text, tree
from vpn import COMMUNITY_COLUMNS, GATEWAY_COLUMNS

# output/ is split by what it holds:
#   blackbox/       the blackbox exporter target lists (gateway IP -> name, file_sd)
#   topology/       every gateway's interfaces, the gateway inventory (model,
#                   serial, version, Jumbo), the management servers and their
#                   inventory (the same fields), and the two
#                   gateway feeds below as .json / .csv (all_firewall_topology,
#                   external_topology; management for chkp-mgmt)
#   feeds/          the network feeds as .txt: every firewall address
#                   (chkp-fw_all), each gateway's external interface
#                   (chkp-fw_external) and every management server (chkp-mgmt)
#   informational/  gateway -> domain / OS, cluster VIPs, the IPs of each gateway
#                   kind, the totals
#   vpn/            the VPN communities: vpn_communities, vpn_gateways and raw/ (the
#                   API's answer, secrets redacted)
#   objects/        everything else (input for downstream review tools)
#   mail/           the pdf (attached to the Summary mail), the archive of every
#                   folder above (uploaded with the rest, never mailed) and
#                   mail.json, the data of the Summary's body; -r resends from
#                   it alone (see mail.py)
# Every report file is written as .json and .csv (the feeds as .txt), and
# only when it has something in it.
BLACKBOX, TOPOLOGY, FEEDS = 'blackbox', 'topology', 'feeds'
INFORMATIONAL, OBJECTS, VPN = 'informational', 'objects', 'vpn'

# count label for each object type
OBJECT_LABELS = {'host': 'Hosts', 'network': 'Networks', 'service-tcp': 'TCP Services',
                 'service-udp': 'UDP Services'}
EXPORTER_COLUMNS = ['target', 'host_name', 'sic_name', 'domain', 'OS', 'IP']
TOPOLOGY_COLUMNS = ['domain', 'gateway', 'gateway_ip', 'responsive', 'interface', 'ip', 'mask']
INTERFACE_COLUMNS = ['device', 'interface', 'ip', 'mask']
MANAGEMENT_COLUMNS = ['domain', 'server', 'ipv4-address', 'type', 'mds', 'active']


# Check Point accepts up to 50,000 IP addresses per network feed object
FEED_MAX_IPS = 50000

# What a -g run writes (folder/name, no extension), and all of mail/. A -g run replaces
# these in output/ and on nginx, removes the ones it did not write this time (an empty
# report is not written, so the old one would be stale) and leaves every other file of
# the last full run in place: objects, groups, VPN, run.json (downstream tools keep
# working from them), the gateway / management inventory, external_topology ...
FW_MGMT_FILES = frozenset({
    'blackbox/blackbox_main_converted', 'blackbox/blackbox_smb_converted',
    'blackbox/blackbox_all_converted',
    'topology/all_gateway_topology', 'topology/all_firewall_topology', 'topology/management',
    'feeds/chkp-fw_all', 'feeds/chkp-mgmt',
    'informational/gateway_to_domain', 'informational/gateway_count',
    'informational/cluster_count', 'informational/smb_count', 'informational/vsx_count',
    'informational/total_object_count', 'informational/device_type',
    'informational/cluster_vip',
    'objects/inventory', 'objects/inventory_mgmt', 'objects/main_fw', 'objects/smb_fw',
    'objects/all_fw', 'objects/failures',
})

# counts a -g run has nothing for: no 0 that looks like an empty domain
FW_MGMT_NO_COUNTS = ('Externally Managed Gateways', 'Interoperable Devices', 'Network Groups',
                     'Gateways Inventoried (gateway_inventory)',
                     'Gateways With An External Interface',
                     'Management Servers Inventoried (management_inventory)')


def fw_mgmt_owned(rel):
    """True for an output file ('folder/file.ext') that a -g run replaces (FW_MGMT_FILES)."""
    return rel.startswith('mail/') or rel.rsplit('.', 1)[0] in FW_MGMT_FILES


def feed_text(fwfeed):
    """The network feed: '#<object name>' then '<ip> # <interface>' per line,
    objects sorted by name, objects without an address left out. The feed
    object reads column 1 of space-separated fields, so the label is ignored."""
    lines = []
    for name in sorted(fwfeed, key=lambda n: (n.lower(), n)):
        if fwfeed[name]:
            lines += [f'#{name}', *(f'{ip} # {where}' for ip, where in fwfeed[name].items())]
    return ''.join(f'{line}\n' for line in lines)


def external_text(external):
    """chkp-fw_external.txt: '# <gateway>' then '<ip> #<interface>', and for
    the cluster members' VIPs '# <cluster>' then '<vip> #<interface> VIP',
    each VIP once; blocks by name."""
    blocks = {gw['name']: [f"{gw['ip']} #{gw['interface']}"] for gw in external.values()}
    for gw in external.values():
        if gw.get('vip'):
            line = f"{gw['vip']} #{gw['interface']} VIP"
            vips = blocks.setdefault(gw['cluster'], [])
            if line not in vips:
                vips.append(line)
    lines = []
    for name in sorted(blocks, key=lambda n: (n.lower(), n)):
        lines += [f'# {name}', *blocks[name]]
    return ''.join(f'{line}\n' for line in lines)


def management_text(management):
    """chkp-mgmt.txt: '<ip> #<server>' per management server, in
    management.json order; an IP already listed or a server without one is
    left out."""
    lines, seen = [], set()
    for servers in management.values():
        for name, entry in servers.items():
            ip = entry.get('ipv4-address')
            if ip and ip not in seen:
                seen.add(ip)
                lines.append(f'{ip} #{name}')
    return ''.join(f'{line}\n' for line in lines)


def cell(value):
    """A csv cell: lists and dicts as JSON, None as ''."""
    if value is None:
        return ''
    if isinstance(value, (list, dict, tuple)):
        return json.dumps(value)
    return value


class Report(Mail):

    def _rout(self):
        """The directory the report writers use: the staging directory during a run
        (self.outdir), this module's fout otherwise."""
        return Path(self.outdir) if self.outdir else Path(fout)

    def _write(self, folder, name, data, columns, rows):
        """output/<folder>/<name>.json (data) and .csv (columns, rows); neither
        is written when data is empty."""
        if not data:
            logger.info('[report] %s/%s: nothing to write', folder, name)
            return
        directory = self._rout() / folder
        directory.mkdir(parents=True, exist_ok=True)
        atomic_write(directory / f'{name}.json', json.dumps(data, indent=4))
        with open(directory / f'{name}.csv', 'w', encoding='utf-8', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(columns)
            writer.writerows([cell(v) for v in row] for row in rows)
        logger.info('[report] wrote %s/%s/%s.{json,csv}', fout, folder, name)

    def _write_pairs(self, folder, name, data, columns):
        """A flat {key: value} as json, and a two-column csv."""
        self._write(folder, name, data, columns, list(data.items()))

    def _write_ips(self, folder, name, ips):
        """A list of gateway IPs."""
        self._write(folder, name, list(ips), ['ip'], [[ip] for ip in ips])

    def _write_failures(self):
        self._write_pairs(OBJECTS, 'failures', self.failures, ['object', 'reason'])

    def _gwinventoryfile(self):
        """topology/gateway_inventory, one row per gateway (see gwinventory.py)."""
        rows = sorted(self.gwinventory_rows, key=gwinventory_order)
        self._write(TOPOLOGY, 'gateway_inventory', rows, INVENTORY_COLUMNS,
                    [[r[c] for c in INVENTORY_COLUMNS] for r in rows])
        logger.info('[report] gateway_inventory: %s gateways, %s read',
                    len(rows), sum(1 for r in rows if r['status'] == 'ok'))

    def _mgmtinventoryfile(self):
        """topology/management_inventory, one row per management server, and
        objects/inventory_mgmt: cprid context -> [responsive server ip], the
        shape of inventory (see mgmtinventory.py)."""
        rows = sorted(self.mgmtinventory_rows, key=mgmtinventory_order)
        self._write(TOPOLOGY, 'management_inventory', rows, MGMT_INVENTORY_COLUMNS,
                    [[r[c] for c in MGMT_INVENTORY_COLUMNS] for r in rows])
        self._write(OBJECTS, 'inventory_mgmt', self.inventory_mgmt, ['domain', 'server'],
                    [[d, ip] for d, ips in self.inventory_mgmt.items() for ip in ips])
        logger.info('[report] management_inventory: %s servers, %s read',
                    len(rows), sum(1 for r in rows if r['status'] == 'ok'))

    def _threatfile(self):
        """topology/threat_IPS_AV_AB_report: IPS / Anti-Virus / Anti-Bot per gateway read."""
        rows = sorted(self.threat_rows, key=threat_order)
        self._write(TOPOLOGY, 'threat_IPS_AV_AB_report', rows, THREAT_COLUMNS,
                    [[r.get(c, '') for c in THREAT_COLUMNS] for r in rows])

    def _groupfiles(self):
        """Every domain's flattened groups (domain -> group -> {object: value})
        and one domain,group,object,value row per member."""
        rows = []
        for domain, result in sorted(self.groupresult.items()):
            for group, members in sorted(result.items()):
                if not members:
                    rows.append([domain, group, '', ''])
                for name, value in sorted(members.items()):
                    rows.append([domain, group, name, json.dumps(value)])
        data = {domain: {group: dict(sorted(members.items()))
                         for group, members in sorted(groups.items())}
                for domain, groups in sorted(self.groupresult.items())}
        self._write(OBJECTS, 'groups', data if rows else {},
                    ['domain', 'group', 'object', 'value'], rows)
        unsupported = {d: members for d, members in self.groups_unsupported.items() if members}
        self._write(OBJECTS, 'groups_unsupported', unsupported, ['domain', 'member'],
                    [[d, m] for d, members in sorted(unsupported.items()) for m in members])
        logger.info('[report] groups: %s domains, %s groups', len(self.groupresult),
                    sum(len(g) for g in self.groupresult.values()))

    def _vpnfiles(self):
        """vpn/vpn_communities (one row per community) and vpn/vpn_gateways (one
        row per community, gateway and resolved VPN domain entry), and vpn/raw/:
        the API's answer of each domain and type, secrets already redacted."""
        raw = self._rout() / VPN / 'raw'
        for domain, kinds in sorted(self.vpn_raw.items()):
            for kind, answer in sorted(kinds.items()):
                raw.mkdir(parents=True, exist_ok=True)
                safe = re.sub(r'[^A-Za-z0-9._-]+', '_', domain)
                atomic_write(raw / f'vpn_{kind}_{safe}.json', json.dumps(answer, indent=4))
        communities = {d: dict(sorted(c.items())) for d, c in sorted(self.vpn_communities.items())}
        self._write(VPN, 'vpn_communities', communities, COMMUNITY_COLUMNS,
                    [[entry[c] for c in COMMUNITY_COLUMNS]
                     for found in communities.values() for entry in found.values()])
        gateways = {d: {c: dict(g) for c, g in sorted(found.items())}
                    for d, found in sorted(self.vpn_gateways.items())}
        rows = []
        for domain, found in gateways.items():
            for community, members in found.items():
                kind = communities.get(domain, {}).get(community, {}).get('type', '')
                for gateway, gw in members.items():
                    # a gateway without a VPN domain object still gets one row
                    for entry in gw['resolved'] or [{}]:
                        rows.append([domain, community, kind, gw['role'], gateway, gw['type'],
                                     gw['ip'], gw['externally_managed'], gw['vpn_domain_type'],
                                     gw['vpn_domain'], entry.get('name', ''),
                                     entry.get('type', ''), entry.get('value', ''),
                                     entry.get('excluded', ''), gw['note']])
        self._write(VPN, 'vpn_gateways', gateways, GATEWAY_COLUMNS, rows)
        logger.info('[report] vpn: %s domains, %s communities, %s gateway rows',
                    len(communities), sum(len(c) for c in communities.values()), len(rows))

    def _objectfiles(self):
        """One file per object type (hosts, networks, services_tcp,
        services_udp; see objects.py), each record as listed. The csv has a
        column per setting of that type; the .json keeps every record whole."""
        objects = sorted(self.objects, key=lambda c: (c['domain'], c['name'].lower()))
        for kind in object_types:
            mine = [c for c in objects if c['type'] == kind]
            settings = [f for f in KEEP_FIELDS.get(kind, ()) if f != 'color']
            columns = ['domain', 'name', 'address'] + settings + ['color', 'comments', 'tags',
                                                                  'uid']
            self._write(OBJECTS, object_file(kind), mine, columns, [
                [c['domain'], c['name'], c['address']]
                + [(c.get('object') or {}).get(f) for f in settings + ['color']]
                + [c.get('comments', ''), ' '.join(c.get('tags') or []), c['uid']]
                for c in mine])

    def _runfile(self):
        """run: what this run covered, for downstream tools (its domain list and
        whether the target is an SMS). A -g run writes none: the objects files
        stay the last full run's, and so does the run file that describes them."""
        if self.fwmgmt:
            logger.info('[report] %s/run: not written by -g (the last full run\'s stays)', OBJECTS)
            return
        run = {
            'build': self.build,
            'started': datetime.fromtimestamp(self.started).isoformat(timespec='seconds'),
            'finished': datetime.now().isoformat(timespec='seconds'),
            'target': self.targetdomain, 'mode': 'SMS' if self.sms else 'MDM',
            'scope': 'all', 'domains': self.domainlist, 'object_types': object_types,
            'object_files': {kind: object_file(kind) for kind in object_types}}
        self._write_pairs(OBJECTS, 'run', run, ['field', 'value'])

    def _topologyfile(self):
        """all_gateway_topology: every gateway found (responsive or not) by
        domain, with its interfaces."""
        interfaces = {}
        for name, interface, ip, mask in self.topology:
            interfaces.setdefault(name, []).append(
                {'interface': interface, 'ip': ip, 'mask': mask})
        responsive = {ip for gws in self.inventory.values() for ip in gws}
        data, rows = {}, []
        for domain, gws in self.allgws.items():
            for ip in gws:
                name = self.gwobjects.get(ip, {}).get('name', '')
                entry = {'name': name, 'responsive': ip in responsive,
                         'interfaces': interfaces.get(name, [])}
                data.setdefault(domain, {})[ip] = entry
                for i in entry['interfaces'] or [{}]:
                    rows.append([domain, name, ip, entry['responsive'], i.get('interface', ''),
                                 i.get('ip', ''), i.get('mask', '')])
        self._write(TOPOLOGY, 'all_gateway_topology', data, TOPOLOGY_COLUMNS, rows)

    def _hostnames(self):
        """gateway ip -> its own hostname (gateway_inventory os-name). A -g run reads
        no gateway: the last full run's topology/gateway_inventory.json in output/
        (a -g run keeps it) names them, so the blackbox host_name labels stay put."""
        rows = self.gwinventory_rows
        if self.fwmgmt and not rows:
            try:
                rows = json.loads((Path(fout) / TOPOLOGY / 'gateway_inventory.json')
                                  .read_text(encoding='utf-8'))
            except (OSError, ValueError):
                rows = []
        if not isinstance(rows, list):
            rows = []
        return {r['gw-ip']: r['os-name'] for r in rows
                if isinstance(r, dict) and r.get('gw-ip') and r.get('os-name')}

    def _exporter(self, name, targets, osname=None):
        """A Prometheus file_sd target list for the blackbox exporter. host_name
        is the gateway's own hostname (osname, from _hostnames; the object
        name when the gateway was never read), sic_name the object name from
        the management API."""
        osname = self._hostnames() if osname is None else osname
        final = [{
            'targets': [ip],
            'labels': {'host_name': osname.get(ip, host),
                       'sic_name': host,
                       'domain': self.gw2domain.get(ip, ''),
                       'OS': self.devtype.get(ip, ''),
                       'IP': ip},
        } for ip, host in targets.items()]
        self._write(BLACKBOX, name, final, EXPORTER_COLUMNS,
                    [[t['targets'][0]] + [t['labels'][k] for k in EXPORTER_COLUMNS[1:]]
                     for t in final])

    @staticmethod
    def _previous_targets():
        """Responsive gateways in the exporter file the last run left behind."""
        try:
            with open(invf, encoding='utf-8') as f:
                return sum(len(gws) for gws in json.load(f).values())
        except (OSError, ValueError, AttributeError, TypeError):
            return 0

    def _refresh_targets(self):
        """Replace the exporter symlink targets unless this run lost most of
        the gateways the last one reached (see target_min_ratio in config.py).
        A skipped refresh is a failure, so it reaches the report and the mail."""
        responsive = sum(len(gws) for gws in self.inventory.values())
        previous = self._previous_targets()
        if not responsive or responsive < previous * target_min_ratio:
            reason = (f'{responsive} responsive gateways against {previous} last run; '
                      f'{invf}, {devt} and {fw_feed} left unchanged')
            logger.error('[report] %s', reason)
            self.failures['targets'] = f'[report] : {reason}'
            return
        atomic_write(invf, json.dumps(self.inventory, indent=4))
        atomic_write(devt, json.dumps(self.devtype, indent=4))
        atomic_write(fw_feed, feed_text(self.fwfeed))
        logger.info('[report] %s, %s and %s updated (%s gateways, %s last run)',
                    invf, devt, fw_feed, responsive, previous)

    def _feedfile(self):
        """feeds/chkp-fw_all.txt, the network feed (see fw_feed in
        config.py), plus the same addresses as topology/ .json / .csv."""
        total = sum(len(ips) for ips in self.fwfeed.values())
        text = feed_text(self.fwfeed)
        if text:
            directory = self._rout() / FEEDS
            directory.mkdir(parents=True, exist_ok=True)
            atomic_write(directory / 'chkp-fw_all.txt', text)
        feed = {name: ips for name, ips in sorted(self.fwfeed.items()) if ips}
        self._write(TOPOLOGY, 'all_firewall_topology', feed, ['firewall', 'ip', 'interface'],
                    [[name, ip, where] for name, ips in feed.items() for ip, where in ips.items()])
        logger.info('[report] network feed: %s objects, %s addresses', len(feed), total)
        if total > FEED_MAX_IPS:
            reason = (f'network feed has {total} addresses; a Network Feed object '
                      f'takes {FEED_MAX_IPS}')
            logger.error('[report] %s', reason)
            self.failures['report:feed_size'] = f'[report] : {reason}'
            self._write_failures()

    def _externalfile(self):
        """feeds/chkp-fw_external.txt (and topology/ .json / .csv): each gateway's external interface
        (the route to gwinventory.EXTERNAL_PROBE), the address on it and, for a
        cluster member, the cluster's VIP on that interface."""
        if not self.external:
            logger.info('[report] %s/chkp-fw_external: nothing to write', FEEDS)
            return
        directory = self._rout() / FEEDS
        directory.mkdir(parents=True, exist_ok=True)
        atomic_write(directory / 'chkp-fw_external.txt', external_text(self.external))
        ordered = sorted(self.external.items(), key=lambda kv: (kv[1]['name'].lower(), kv[0]))
        data = {gw['name']: {'gateway_ip': ip, 'ip': gw['ip'], 'interface': gw['interface'],
                             'cluster': gw.get('cluster', ''), 'vip': gw.get('vip', '')}
                for ip, gw in ordered}
        self._write(TOPOLOGY, 'external_topology', data,
                    ['gateway', 'gateway_ip', 'ip', 'interface', 'cluster', 'vip'],
                    [[gw['name'], ip, gw['ip'], gw['interface'], gw.get('cluster', ''),
                      gw.get('vip', '')] for ip, gw in ordered])

    def _managementfile(self):
        """topology/management (.json / .csv) and feeds/chkp-mgmt.txt; under -g
        only MDM / MLM / SmartEvent (see management.reported_management)."""
        management = reported_management(self.management, self.fwmgmt, self.sms)
        self._write(TOPOLOGY, 'management', management, MANAGEMENT_COLUMNS,
                    [[d, s] + [e.get(k, '') for k in MANAGEMENT_COLUMNS[2:]]
                     for d, servers in management.items() for s, e in servers.items()])
        text = management_text(management)
        if not text:
            logger.info('[report] %s/chkp-mgmt: nothing to write', FEEDS)
            return
        directory = self._rout() / FEEDS
        directory.mkdir(parents=True, exist_ok=True)
        atomic_write(directory / 'chkp-mgmt.txt', text)

    def _write_reports(self):
        """Every report file but the pdf and the mail files."""
        # gateway -> domain, computed before anything that reads it. An IP
        # found in several domains keeps the first one (listing order).
        self.gw2domain = {}
        for domain, gws in self.allgws.items():
            for gw in gws:
                first = self.gw2domain.setdefault(gw, domain)
                if first != domain:
                    logger.warning('[report] %s is in domains %s and %s; labelled %s',
                                   gw, first, domain, first)

        # decided first so a skipped refresh is in failures
        self._refresh_targets()

        self.counts = counts = {
            'Blackbox Main Gateways': len(self.blackboxmain),
            'Blackbox SMB Gateways': len(self.blackboxsmb),
            'Gateways': len(self.gwscount),
            'Cluster Members': len(self.clcount),
            'VSX Gateways': len(self.vscount),
            'SMB Gateways': len(self.smbcount),
            'All Gateways': len(self.gw2domain),
            'Gateways Inventoried (gateway_inventory)': sum(
                1 for r in self.gwinventory_rows if r['status'] == 'ok'),
            'Gateways With An External Interface': len(self.external),
            'Externally Managed Gateways': sum(len(e) for e in self.extmanaged.values()),
            'Interoperable Devices': sum(len(d) for d in self.interop.values()),
            'Management Servers': sum(len(s) for s in reported_management(
                self.management, self.fwmgmt, self.sms).values()),
            'Management Servers Inventoried (management_inventory)': sum(
                1 for r in self.mgmtinventory_rows if r['status'] == 'ok'),
            'Network Groups': sum(len(g) for g in self.groupresult.values()),
        }
        if self.fwmgmt:
            for label in FW_MGMT_NO_COUNTS:
                del counts[label]
        else:
            counts['Objects'] = len(self.objects)
            for kind in object_types:
                counts[OBJECT_LABELS.get(kind, kind)] = sum(1 for c in self.objects
                                                            if c['type'] == kind)
            if not self.novpn:
                counts['VPN Communities'] = sum(len(c) for c in self.vpn_communities.values())
        for label, n in counts.items():
            logger.info('[report] %s : %s', n, label)

        # objects: gateway IP -> name, Gaia / VSX, Gaia Embedded and both
        allfw = {**self.blackboxmain, **self.blackboxsmb}
        self._write_pairs(OBJECTS, 'main_fw', self.blackboxmain, ['gateway', 'name'])
        self._write_pairs(OBJECTS, 'smb_fw', self.blackboxsmb, ['gateway', 'name'])
        self._write_pairs(OBJECTS, 'all_fw', allfw, ['gateway', 'name'])

        # blackbox: exporter target lists
        osname = self._hostnames()
        self._exporter('blackbox_main_converted', self.blackboxmain, osname)
        self._exporter('blackbox_smb_converted', self.blackboxsmb, osname)
        self._exporter('blackbox_all_converted', allfw, osname)

        # topology: interfaces, external interface, network feed (the gateway
        # inventory is written below with its failure handling)
        self._topologyfile()
        self._externalfile()
        try:
            self._feedfile()
        except Exception as e:
            logger.exception('[report] network feed')
            self.failures['report:feed'] = f'[report] : network feed : {e}'

        # informational: gateway -> domain, IPs by kind, the totals
        self._write_pairs(INFORMATIONAL, 'gateway_to_domain', self.gw2domain,
                          ['gateway', 'domain'])
        for name, ips in (('gateway_count', self.gwscount), ('cluster_count', self.clcount),
                          ('smb_count', self.smbcount), ('vsx_count', self.vscount)):
            self._write_ips(INFORMATIONAL, name, ips)
        self._write_pairs(INFORMATIONAL, 'total_object_count', counts, ['object', 'count'])

        # objects: the rest
        self._write(OBJECTS, 'inventory', self.inventory, ['domain', 'gateway'],
                    [[d, ip] for d, gws in self.inventory.items() for ip in gws])
        self._write_pairs(INFORMATIONAL, 'device_type', self.devtype, ['gateway', 'os'])
        self._write(INFORMATIONAL, 'cluster_vip', self.clustervips, ['domain', 'cluster', 'vip'],
                    [[d, c, vip] for d, vips in self.clustervips.items()
                     for c, vip in vips.items()])
        for name, data, label in (('externally_managed', self.extmanaged, 'gateway'),
                                  ('interoperable_device', self.interop, 'device')):
            self._write(OBJECTS, name, data, ['domain', label, 'ipv4-address'],
                        [[d, n, e.get('ipv4-address', '')] for d, entries in data.items()
                         for n, e in entries.items()])
        self._write(OBJECTS, 'interop_topology',
                    [dict(zip(INTERFACE_COLUMNS, row)) for row in self.interop_topology],
                    INTERFACE_COLUMNS, self.interop_topology)
        self._managementfile()

        # every management server's appliance, version and Jumbo
        try:
            self._mgmtinventoryfile()
        except Exception as e:
            logger.exception('[report] management inventory')
            self.failures['report:mgmtinventory'] = f'[report] : management inventory : {e}'

        # every gateway's domain, appliance, version and Jumbo; IPS / AV / AB
        try:
            self._gwinventoryfile()
            self._threatfile()
        except Exception as e:
            logger.exception('[report] gateway inventory')
            self.failures['report:gwinventory'] = f'[report] : gateway inventory : {e}'

        # network groups, every domain in one json + csv
        self._groupfiles()

        # the VPN communities, raw and flattened
        try:
            self._vpnfiles()
        except Exception as e:
            logger.exception('[report] vpn')
            self.failures['report:vpn'] = f'[report] : vpn : {e}'

        # every local host / network / service, and what the run covered
        try:
            self._objectfiles()
            self._runfile()
        except Exception as e:
            logger.exception('[report] objects')
            self.failures['report:objects'] = f'[report] : objects : {e}'

        # written after every step that can add a failure
        self._write_failures()

    def writefiles(self):
        """The write phase, into the staging directory (self.outdir) when the run has
        one: the report files, the pdf, the mail files. Only when all of that has
        been written is staging swapped into output/, before the upload and the mail,
        so they and a later -r read the final path. A write phase that raises leaves
        output/ as the previous run left it."""
        try:
            with self.section('write_files'):
                self._write_reports()
            archive = self._write_pdf_and_mail()
            with self.section('write_swap'):
                archive = self._swap_output(archive)
        except Exception:
            logger.error('[report] the write phase failed: the previous outputs in %s were '
                         'kept (the unfinished files are removed at the next run)', fout)
            raise

        # before the mail: an SMTP failure must not keep the files off nginx, and the
        # Summary says where the files are (the nginx pages, or output/ when the upload
        # was off or failed)
        if self.upload:
            with self.section('write_upload'):
                self.uploadfiles()
        else:
            self.skip('write_upload', self.upload_note or 'off')
            self.uploadfiles()   # only logs why
        if self.email:
            with self.section('write_mailsend'):
                self.ugotmail(archive)
        else:
            self.skip('write_mailsend', '-ne')

    def _write_pdf_and_mail(self):
        """The pdf, then output/mail/ (zip and mail.json); return the archive."""
        # every json report as tables in one pdf (mail/, attached to the Summary)
        try:
            with self.section('write_pdf'):
                write_pdf(self._rout(), shown=fout, fwmgmt=self.fwmgmt)
        except Exception as e:
            logger.exception('[report] pdf')
            self.failures['pdf'] = f'[report] : PDF : {e}'
            self._write_failures()

        # reverse lookup: unreachable gateway -> domain
        unreachable = {gw: self.gw2domain[gw]
                       for gw in self.failures if gw in self.gw2domain}
        logger.info('[report] Failed to connect to gateway: %s', unreachable)

        # output/mail/: the archive and the mail body's data, last so both
        # hold every file and failure
        with self.section('write_mail'):
            return self.mailfiles()

    def _swap_output(self, archive):
        """Staging becomes output/ (funcs.swap_dirs), and the writers, the upload and
        the mail read output/ from here on; return the archive's path there. A -g run
        only replaces its own files (funcs.merge_dirs, FW_MGMT_FILES): output/ keeps the
        rest of the last full run. No staging directory (tests, standalone use): the
        files are already in output/."""
        if not self.outdir:
            self.skip('write_swap', 'no staging directory')
            return archive
        relative = Path(archive).relative_to(self.outdir)
        if self.fwmgmt:
            self.written = merge_dirs(self.outdir, fout, fw_mgmt_owned)
            logger.info('[report] -g: %s file(s) replaced in %s; the other files of the last '
                        'full run are kept', len(self.written), fout)
        else:
            swap_dirs(self.outdir, fout)
            logger.info('[report] %s written and swapped into place; the previous outputs are '
                        'replaced', fout)
        self.outdir = None
        return Path(fout) / relative

    def uploadfiles(self):
        """Every file under output/ to <upload_url><host name>/ (upload.py), when
        the run covers every domain and upload_url is set; a -g run sends only the
        files it wrote and deletes only stale FW_MGMT_FILES there. A failure is recorded."""
        if not self.upload:
            logger.info('[upload] %s', self.upload_note)
            return
        folder = server_folder()
        try:
            up = Uploader()
            files, owned = tree(fout), None
            if self.fwmgmt:
                # no staging directory (standalone use): the -g files output/ holds
                written = set(self.written) or {rel for rel in files if fw_mgmt_owned(rel)}
                files = {rel: path for rel, path in files.items() if rel in written}
                owned = fw_mgmt_owned
            logger.info('[upload] %s file(s) to %s%s', len(files), up.where(folder),
                        ' (-g: the other files there are kept)' if self.fwmgmt else '')
            start = time()
            sent, gone = up.publish(folder, files, owned)
        except Exception as e:
            logger.error('[upload] NOT done: %s: %s', type(e).__name__, e)
            self.failures['upload'] = f'[upload] : Error : {e}'
            return
        logger.info('[upload] done: %s file(s), %s to %s in %.1fs%s', len(files), size_text(sent),
                    up.where(folder), time() - start,
                    f', deleted {len(gone)} old: {" ".join(gone)}' if gone else '')
