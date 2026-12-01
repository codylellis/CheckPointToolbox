import shlex
from subprocess import TimeoutExpired

from funcs import CommandError, Funcs, logger, new_session
from gwinventory import parse_gateway
from management import GLOBAL, SYSTEM_DATA, reported_management

# topology/management_inventory: one row per management server, unreachable ones
# included (status says why). domain-ip is the context cprid_util runs in: the
# MDS's own IP for the MDS level (every MDM / MLM and the Global hosts), the
# domain's CMA on this MDS for a host defined in a domain, the SMS on an SMS.
MGMT_INVENTORY_COLUMNS = ['mgmt-ip', 'name', 'os-name', 'type', 'domain-name', 'domain-ip',
                          'appliance-sn', 'appliance-model', 'os-version', 'jumbo-version',
                          'build-number', 'status']

# CMA / CLM are domain servers inside an MDS / MLM: the MDS itself is read
VIRTUAL_TYPES = ('CMA', 'CLM')

# Run on the server with cprid_util rexec: the inventory part of
# gwinventory.REMOTE ('cpstat os', hostname, Jumbo take, 'show diag' for the
# serial when cpstat has none). parse_gateway reads it.
MGMT_REMOTE = ('cpstat os 2>&1; '
               'echo @@hostname; hostname 2>/dev/null; '
               'echo @@jumbo; cpinfo -y fw1 2>/dev/null | grep JUMBO_HF_MAIN; '
               'if ! cpstat os 2>/dev/null | grep -Eq "^Appliance SN:[[:space:]]*[^[:space:]-]"; '
               'then echo @@diag; clish -c "show diag" 2>&1; fi; true')


def mgmtinventory_order(row):
    """MDS level, Global, then the domains by name; servers by name, then IP."""
    rank = {SYSTEM_DATA: 0, GLOBAL: 1}.get(row['domain-name'], 2)
    return rank, row['domain-name'].lower(), row['name'].lower(), row['mgmt-ip']


class MgmtInventory(Funcs):
    """topology/management_inventory and objects/inventory_mgmt: every
    management server in management.json (MDM, MLM, SmartEvent, log server,
    secondary management ...; not the CMA / CLM, which live on an MDS) read
    over CPRID like the gateways. With -g only the MDM / MLM / SmartEvent (and with
    -s the SMS's Management / Secondary Management) are tested, and none is read.

    cprid_util only reaches a server from the context whose ICA signed its
    SIC: the MDS level for the MDS / MLM and the Global hosts, the domain
    for a host defined in it (tested in the lab: the wrong one is NULL BUF).
    inventory_mgmt maps that context to the servers that answered on the
    CPRID port, the shape of inventory.json.

    mgmtconnectivity() is that port test (inventory_mgmt), mgmtinventory()
    the read; -g runs only the test.
    """

    def mgmtconnectivity(self):
        """Test the CPRID port of every server to read: allmgmt, inventory_mgmt and
        mgmt_work, what mgmtinventory() reads."""
        self.mgmt_work = work = self._mgmt_targets()
        for context, row in work:
            self.allmgmt.setdefault(context, []).append(row['mgmt-ip'])
        self.smp(self.testconn, [(context, row['mgmt-ip']) for context, row in work])
        for context, row in work:
            if row['mgmt-ip'] not in self.failures:
                self.inventory_mgmt.setdefault(context, []).append(row['mgmt-ip'])
        logger.info('[mgmtinventory] %s servers, %s answer on the CPRID port', len(work),
                    sum(len(ips) for ips in self.inventory_mgmt.values()))

    def mgmtinventory(self):
        """Read every server mgmtconnectivity() found (run first when it has not been)."""
        if self.mgmt_work is None:
            self.mgmtconnectivity()
        rows, reachable = [], []
        for context, row in self.mgmt_work:
            if row['mgmt-ip'] in self.failures:
                row['status'] = self.failures[row['mgmt-ip']]
                rows.append(row)
            else:
                reachable.append((context, row))
        self.mgmtinventory_rows.extend(rows)
        logger.info('[mgmtinventory] reading %s servers (%s unreachable)',
                    len(reachable), len(rows))
        self.smp(self._mgmt_row, reachable)
        logger.info('[mgmtinventory] %s servers, %s read', len(self.mgmtinventory_rows),
                    sum(1 for r in self.mgmtinventory_rows if r['status'] == 'ok'))

    def _mds_ip(self):
        """This MDS's own IP, the key of the MDS level in inventory_mgmt."""
        return self.runcmd('$MDSVERUTIL MDSIp').strip()

    def _mgmt_targets(self):
        """[(cprid context, row)] for every management server with an IP, each
        IP once. A domain host whose domain has no CMA in this run (-m, or
        none on this MDS) is left out."""
        if self.sms:
            mds = self.domainlist[0] if self.domainlist else ''
        else:
            try:
                mds = self._mds_ip()
            except Exception as e:
                logger.exception('[mgmtinventory] MDSIp')
                self.failures['mgmtinventory:mds'] = f'[mgmtinventory] : MDS IP : {e}'
                mds = ''
        work, seen = [], set()
        # -g narrows what is read; the CMAs stay in self.management for the context
        for domain, servers in reported_management(self.management, self.fwmgmt,
                                                   self.sms).items():
            context = mds if self.sms or domain in (SYSTEM_DATA, GLOBAL) else next(
                (s['ipv4-address'] for s in self.management[domain].values()
                 if s.get('type') == 'CMA' and s.get('ipv4-address') in self.domainlist), '')
            for name, server in servers.items():
                ip = server.get('ipv4-address') or ''
                if not ip or ip in seen or server.get('type') in VIRTUAL_TYPES:
                    continue
                if not context:
                    logger.info('[mgmtinventory] %s %s : no context for %s, not read',
                                name, ip, domain)
                    continue
                seen.add(ip)
                row = dict.fromkeys(MGMT_INVENTORY_COLUMNS, '')
                row.update({'mgmt-ip': ip, 'name': name, 'type': server.get('type', ''),
                            'domain-name': domain, 'domain-ip': context})
                work.append((context, row))
        return work

    def _mgmt_row(self, context, row):
        """Read one server over CPRID and add its row; a failure is the row's
        status and a failures entry."""
        ip = row['mgmt-ip']
        sid = new_session()
        logger.info('[mgmtinventory] session=%s %s : %s', sid, context, ip)
        # the MDS level is where runcmd's shell starts; a domain needs mdsenv
        mds_level = self.sms or row['domain-name'] in (SYSTEM_DATA, GLOBAL)
        prefix = '' if mds_level else f'mdsenv {shlex.quote(str(context))}\n'
        try:
            out = self.runcmd(f'{prefix}cprid_util -server {shlex.quote(ip)} -verbose rexec '
                              f'-rcmd /bin/bash -c {shlex.quote(MGMT_REMOTE)}')
            found = parse_gateway(out)
            for key in ('os-name', 'appliance-sn', 'appliance-model', 'os-version',
                        'jumbo-version', 'build-number'):
                row[key] = found[key]
            row['status'] = 'ok'
            logger.info('[mgmtinventory] %s : %s', ip, row)
        except TimeoutExpired:
            row['status'] = 'timeout'
        except CommandError as e:
            row['status'] = 'CPRID Error : (NULL BUF)' if 'NULL' in e.stdout else str(e)
        except Exception as e:
            logger.exception('[mgmtinventory] %s', ip)
            row['status'] = f'Error : {e}'
        if row['status'] != 'ok':
            logger.warning('[mgmtinventory] %s : %s', ip, row['status'])
            self.failures[f'mgmtinventory:{ip}'] = f'[mgmtinventory] : {row["status"]}'
        with self.gwinventory_lock:
            self.mgmtinventory_rows.append(row)
