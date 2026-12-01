from config import exclude_domains
from funcs import Funcs, logger, new_session

# management.json keys for the MDM level and the Global domain
SYSTEM_DATA = 'System Data'
GLOBAL = 'Global'

# 'show mdss' server-type -> type
MDS_TYPES = {'multi-domain server': 'MDM', 'multi-domain log server': 'MLM'}
# 'show domains' server type -> type
DOMAIN_SERVER_TYPES = {'management server': 'CMA', 'log server': 'CLM'}

# -g reports only these management types: the MDM / MLM and SmartEvent. With -s
# the SMS is the management server, so its 'Management' / 'Secondary Management'
# stay. CMA, CLM, Log Server and Check Point Host are left out.
FW_MGMT_TYPES = ('MDM', 'MLM', 'SmartEvent')
FW_MGMT_SMS_TYPES = FW_MGMT_TYPES + ('Management', 'Secondary Management')


def reported_management(management, fwmgmt, sms):
    """The management.json view of the management servers: all of them, or under
    -g only FW_MGMT_TYPES (plus the SMS's own types with -s). self.management keeps
    every entry (the CMAs are how a domain's context is found); this is the one
    place outputs and the CPRID read narrow it. A domain left with no server drops."""
    if not fwmgmt:
        return management
    keep = FW_MGMT_SMS_TYPES if sms else FW_MGMT_TYPES
    shown = {domain: {name: entry for name, entry in servers.items()
                      if entry.get('type') in keep}
             for domain, servers in management.items()}
    return {domain: servers for domain, servers in shown.items() if servers}


def host_type(blades):
    """What a checkpoint-host is, from its management-blades."""
    blades = blades if isinstance(blades, dict) else {}
    if blades.get('smart-event-server') or blades.get('smart-event-correlation'):
        return 'SmartEvent'
    if blades.get('network-policy-management'):
        return 'Secondary Management' if blades.get('secondary') else 'Management'
    if blades.get('logging-and-status'):
        return 'Log Server'
    return 'Check Point Host'


class Management(Funcs):
    """The management infrastructure, for management.json:
    {domain: {server name: {'ipv4-address': ip, 'type': ..., ...}}}

    MDM: every MDS under 'System Data' (type MDM / MLM), every domain's
    servers (CMA / CLM, with the MDS that hosts them and whether it is the
    active one), then every other Check Point host (SmartEvent, log servers,
    secondary management) under the domain that owns it, 'Global' included.
    SMS: the Check Point hosts only (the SMS itself is 'Management').

    The whole MDM is listed whatever -m names. A domain with a server in
    exclude_domains keeps its servers but is never logged in to.
    """

    def mgmtservers(self):
        new_session()
        found, known = {}, set()   # known: IPs already listed as an MDS / domain server
        if self.sms:
            contexts = list(self.domainlist)
        else:
            self._mds_servers(found, known)
            contexts = [GLOBAL] + self._domain_servers(found, known)

        # one checkpoint-hosts listing per domain; merged below in domain
        # order so the file does not depend on thread timing
        hosts = {}

        def read(context):
            try:
                hosts[context] = self._list_objects(context, 'checkpoint-hosts',
                                                    'details-level', 'full',
                                                    sensitive_output=True)
            except Exception as e:
                logger.exception('[management] checkpoint-hosts %s', context)
                self.failures[f'management:{context}'] = f'[management] : Error : {e}'
        self.mp(read, contexts)

        for context in contexts:
            for host in hosts.get(context, ()):
                ip = host.get('ipv4-address') or ''
                if ip and ip in known:
                    continue   # the domain server's own object
                # a Global host is listed again in every domain: keep it once
                domain = (host.get('domain') or {}).get('name') or context
                entries = found.setdefault(domain, {})
                if host['name'] not in entries:
                    entries[host['name']] = {'ipv4-address': ip,
                                             'type': host_type(host.get('management-blades'))}

        # MDS level, Global, then the domains by name; servers by name
        order = {SYSTEM_DATA: 0, GLOBAL: 1}
        self.management = {
            domain: dict(sorted(found[domain].items(), key=lambda kv: kv[0].lower()))
            for domain in sorted(found, key=lambda d: (order.get(d, 2), d.lower()))}
        logger.info('[management] %s servers in %s domains : %s',
                    sum(len(s) for s in self.management.values()), len(self.management),
                    self.management)

    def _mds_servers(self, found, known):
        """Every MDS (MDM / MLM) under 'System Data'."""
        try:
            payload = self._mgmt_cli(SYSTEM_DATA, 'show', 'mdss', 'limit', 500,
                                     'details-level', 'full', sensitive_output=True)
            servers = payload.get('objects')
            if not isinstance(servers, list):
                raise ValueError('show mdss returned no object list')
        except Exception as e:
            logger.exception('[management] show mdss')
            self.failures['management:mdss'] = f'[management] : Error : {e}'
            return
        for mds in servers:
            ip = mds.get('ipv4-address') or ''
            stype = mds.get('server-type', '')
            found.setdefault(SYSTEM_DATA, {})[mds['name']] = {
                'ipv4-address': ip, 'type': MDS_TYPES.get(stype, stype)}
            known.add(ip)

    def _domain_servers(self, found, known):
        """Every domain's servers (CMA / CLM). Returns the domain names to
        list Check Point hosts in: every domain but the excluded ones."""
        try:
            domains = self._list_objects(SYSTEM_DATA, 'domains', 'details-level', 'full',
                                          sensitive_output=True)
        except Exception as e:
            logger.exception('[management] show domains')
            self.failures['management:domains'] = f'[management] : Error : {e}'
            return []
        names = []
        for domain in domains:
            entries = found.setdefault(domain['name'], {})
            ips = set()
            for server in domain.get('servers', ()):
                ip = server.get('ipv4-address') or ''
                stype = server.get('type', '')
                entries[server.get('name') or ip] = {
                    'ipv4-address': ip, 'type': DOMAIN_SERVER_TYPES.get(stype, stype),
                    'mds': server.get('multi-domain-server', ''),
                    'active': server.get('active')}
                ips.add(ip)
            known |= ips
            if ips & set(exclude_domains):
                logger.info('[management] %s excluded (exclude_domains); hosts not listed',
                            domain['name'])
            else:
                names.append(domain['name'])
        return names
