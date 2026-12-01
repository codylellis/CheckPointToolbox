import re
import shlex
from ipaddress import ip_address

from config import exclude_domains, querydb_password, querydb_user
from funcs import Funcs, logger, new_session


# 'show simple-cluster' returns 50 interfaces (cluster and per member) unless
# told otherwise; a cluster with more VLANs would lose the rest
CLUSTER_INTERFACES = 10000


def feed_ip(value):
    """value as a normalised IP address for the network feed, or None when it is
    empty, not an address, or unspecified (0.0.0.0, ::)."""
    try:
        ip = ip_address(str(value or '').strip())
    except ValueError:
        return None
    return None if ip.is_unspecified else str(ip)


def interface_ips(interfaces):
    """{ip: interface name} for every IPv4 / IPv6 address on a list of interfaces
    ('show simple-gateway' and cluster members give a list, 'show simple-cluster'
    a page with objects). An address on two interfaces keeps the first name."""
    if isinstance(interfaces, dict):
        interfaces = interfaces.get('objects', [])
    found = {}
    for i in interfaces or ():
        for key in ('ipv4-address', 'ipv6-address'):
            ip = feed_ip(i.get(key))
            if ip:
                found.setdefault(ip, i.get('name') or 'interface')
    return found


class Checkpoint(Funcs):

    # get list of domains and their IP addresses
    def domains(self):
        if self.targetdomain == 'all':
            cmd = "mdsstat | grep -i cma | awk '{print $6}'"
            found = self.runcmd(cmd).split()
            self.domainlist = [d for d in found if d not in exclude_domains]
            logger.info('[domains] %s -> %s (excluded %s)',
                        self.targetdomain, self.domainlist, exclude_domains)
        else:
            self.domainlist = [d.strip() for d in self.targetdomain.split(',')]

    def _record(self, ip, name, osname, bucket, interfaces=()):
        """Track one gateway: OS, object name (gateway_inventory),
        exporter target list, per-kind count, topology.

        An IP is recorded once per run, even when it appears as two objects
        (a gateway and a cluster member) or in two domains, so the counts in
        count.txt are not inflated. The caller still lists it per domain.
        """
        with self.record_lock:
            if ip in self.devtype:
                logger.warning('[checkpoint] %s (%s) already recorded as %s; counted once',
                               ip, name, self.devtype[ip])
                return
            self.devtype[ip] = osname
            self.gwobjects[ip] = {'name': name}
        if osname in ('Gaia', 'Gaia VSX'):
            self.blackboxmain[ip] = name
            bucket.append(ip)
        elif osname == 'Gaia Embedded':
            self.blackboxsmb[ip] = name
            self.smbcount.append(ip)
        else:
            logger.info('[checkpoint] Review : %s : %s', osname, name)
        for i in interfaces:
            self.topology.append([name, i.get('name', ''), i.get('ipv4-address', ''),
                                  i.get('ipv4-network-mask', '')])

    def _feed(self, name, main=(), interfaces=(), label='main'):
        """Add a firewall object's addresses to the network feed as {ip: label}:
        the main addresses first, labelled with the interface that carries them
        (label when none does), then every interface address with its interface
        name. Valid IPv4 / IPv6 only, never 0.0.0.0, each IP once per name."""
        on_interface = interface_ips(interfaces)
        entries = [(ip, on_interface.get(ip, label)) for ip in map(feed_ip, main) if ip]
        entries += on_interface.items()
        with self.record_lock:
            known = self.fwfeed.setdefault(name, {})
            for ip, where in entries:
                known.setdefault(ip, where)

    def _vsx_members(self, domain):
        """Return {mgmt ip: object name} for the domain's VSX cluster members.

        The Management API does not expose them, so read the domain database
        directly. Lines are filtered here rather than with grep so a failing
        mdsenv / queryDB_util raises instead of looking like "no members".
        Each mgmt_ip is paired with the Object Name block it sits in; an
        object without one is logged and skipped, never shifted onto the next.
        """
        qd = shlex.quote(str(domain))
        user, password = shlex.quote(querydb_user), shlex.quote(querydb_password)
        cmd = (f'(echo {qd}; echo {user}; echo {password}; '
               f'echo "-t network_objects -s class=\'vsx_cluster_member\' -a -pf"; echo -q) '
               f'| queryDB_util')
        if not self.sms:
            cmd = f'mdsenv {qd} || exit 1\n{cmd}'
        out = self.runcmd(cmd, secrets=(querydb_password,))
        members, name = {}, None
        for line in out.splitlines():
            found = re.search(r'Object Name: (.*)', line)
            if found:
                if name is not None:
                    logger.warning('[vsx] %s : %s has no mgmt_ip; skipped', domain, name)
                name = found.group(1).strip()
                continue
            found = re.search(r'mgmt_ip: (.*)', line)
            if found:
                if name is None:
                    logger.warning('[vsx] %s : mgmt_ip %s outside an object; skipped',
                                   domain, found.group(1).strip())
                    continue
                members[found.group(1).strip()] = name
                name = None
        if name is not None:
            logger.warning('[vsx] %s : %s has no mgmt_ip; skipped', domain, name)
        return members

    def _skip(self, domain, name, reason):
        """Leave one object out of the inventory without losing the domain."""
        logger.warning('[gateways] %s : %s skipped : %s', domain, name, reason)
        self.failures[f'gateway:{domain}:{name}'] = f'[gateways] : skipped : {reason}'

    # get list of gateways by domain
    def gateways(self, domain):
        sid = new_session()
        logger.info('[gateways] session=%s domain=%s', sid, domain)
        try:
            gwlist = []
            ext = {}
            vips = {}

            # gateways
            logger.info('[gateways] show simple-gateways : %s', domain)
            for gw in self._list_objects(domain, 'simple-gateways', sensitive_output=True):
                logger.info('[gateways] show simple-gateway %s : %s', gw['name'], domain)
                gwjson = self._mgmt_cli(domain, 'show', 'simple-gateway', 'name', gw['name'],
                                        sensitive_output=True)
                if gwjson.get('externally-managed', False):
                    # tracked separately; never probed or added to the exporters
                    logger.info('[gateways] externally managed : %s : %s', gwjson['name'], domain)
                    ext[gwjson['name']] = {'ipv4-address': gwjson.get('ipv4-address', '')}
                    continue
                ip = gwjson.get('ipv4-address')
                if not ip:
                    self._skip(domain, gwjson['name'], 'no IPv4 address')
                    continue
                gwlist.append(ip)
                self._record(ip, gwjson['name'], gwjson.get('os-name', ''),
                             self.gwscount, gwjson.get('interfaces', ()))
                self._feed(gwjson['name'], (ip, gwjson.get('ipv6-address')),
                           gwjson.get('interfaces'))

            # clusters
            logger.info('[gateways] show simple-clusters : %s', domain)
            for cl in self._list_objects(domain, 'simple-clusters', sensitive_output=True):
                logger.info('[gateways] show simple-cluster %s : %s', cl['name'], domain)
                clmjson = self._mgmt_cli(domain, 'show', 'simple-cluster', 'name', cl['name'],
                                         'limit-interfaces', CLUSTER_INTERFACES,
                                         sensitive_output=True)
                pages = clmjson.get('interfaces')
                if isinstance(pages, dict) and pages.get('total', 0) > len(pages.get('objects', [])):
                    self.failures[f'cluster:{domain}:{cl["name"]}'] = (
                        f'[gateways] : {cl["name"]} has {pages["total"]} interfaces, '
                        f'only {len(pages.get("objects", []))} read')
                # interface -> its IPv4 VIP: a member's traffic out of that
                # interface can leave hidden behind it (chkp-fw_external)
                ifvips = {}
                for vip, interface in interface_ips(pages).items():
                    if ip_address(vip).version == 4:
                        ifvips.setdefault(interface, vip)
                for clm in clmjson.get('cluster-members', []):
                    ip = clm.get('ip-address') or clm.get('ipv4-address')
                    if not ip:
                        self._skip(domain, clm.get('name', cl['name']), 'no IP address')
                        continue
                    gwlist.append(ip)
                    self._record(ip, clm['name'], clmjson.get('os-name', ''),
                                 self.clcount, clm.get('interfaces', ()))
                    self._feed(clm['name'], (ip,), clm.get('interfaces'))
                    with self.record_lock:
                        self.clustermembers.setdefault(ip, {
                            'cluster': clmjson.get('name', cl['name']), 'vips': ifvips})
                # the VIP is not a device: never probed, counted or given to
                # the exporters, only kept for clustervips.json and the network feed.
                # A cluster without one (cloud clusters) reports 0.0.0.0: skipped.
                vip = clmjson.get('ipv4-address')
                if vip and not ip_address(vip).is_unspecified:
                    vips[clmjson.get('name', cl['name'])] = vip
                self._feed(clmjson.get('name', cl['name']), (vip, clmjson.get('ipv6-address')),
                           pages, label='VIP')

            # vsx
            # a queryDB_util failure costs the VSX members, not the domain
            logger.info('[gateways] queryDB_util vsx : %s', domain)
            try:
                vsx = self._vsx_members(domain)
            except Exception as e:
                logger.exception('[vsx] %s', domain)
                self.failures[f'vsx:{domain}'] = f'[vsx] : Error : {e}'
                vsx = {}
            for ip, name in vsx.items():
                gwlist.append(ip)
                self._record(ip, name, 'Gaia VSX', self.vscount)
                self._feed(name, (ip,), label='mgmt')

            if gwlist:
                # keep discovery order, drop duplicate IPs
                gwlist = list(dict.fromkeys(gwlist))
                logger.info('[gateways] %s : %s', domain, gwlist)
                self.inventory[domain] = gwlist
            if ext and not self.fwmgmt:
                logger.info('[gateways] %s : externally managed %s', domain, ext)
                self.extmanaged[domain] = ext
            if vips:
                logger.info('[gateways] %s : cluster VIPs %s', domain, vips)
                self.clustervips[domain] = vips

        except Exception as e:
            logger.exception('[gateways] %s', domain)
            self.failures[f'domain:{domain}'] = f'[gateways] : Error : {e}'

        # independent of the gateway result so an unsupported API version
        # (interoperable-device needs API 1.9 / R81.20) cannot drop the inventory;
        # not read at all with -g
        if not self.fwmgmt:
            self.interoperable(domain)

    # get list of interoperable devices (third-party VPN peers) by domain
    def interoperable(self, domain):
        try:
            logger.info('[interop] show interoperable-devices : %s', domain)
            devices = {}
            for dev in self._list_objects(domain, 'interoperable-devices',
                                           sensitive_output=True):
                logger.info('[interop] show interoperable-device %s : %s', dev['name'], domain)
                djson = self._mgmt_cli(domain, 'show', 'interoperable-device', 'name', dev['name'],
                                         sensitive_output=True)
                devices[djson['name']] = {'ipv4-address': djson.get('ipv4-address', '')}
                for i in djson.get('interfaces', ()):
                    self.interop_topology.append([
                        djson['name'], i.get('name', ''), i.get('ipv4-address', ''),
                        i.get('ipv4-network-mask', '')])
            if devices:
                logger.info('[interop] %s : %s', domain, devices)
                self.interop[domain] = devices
        except Exception as e:
            logger.exception('[interop] %s', domain)
            self.failures[f'interop:{domain}'] = f'[interop] : Error : {e}'
