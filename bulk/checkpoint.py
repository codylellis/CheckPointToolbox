import json
import shlex

from config import exclude_domains
from funcs import Funcs, logger, new_session
from report import Report


class Checkpoint(Funcs, Report):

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

    def mds_ip(self):
        """This MDS's own IP: an inventory key for the MDS level, where
        cprid_util reaches the MDS / MLM / Global SmartEvent ('' when unread)."""
        try:
            return self.runcmd('$MDSVERUTIL MDSIp').strip()
        except Exception as e:
            logger.warning('[domains] MDSIp : %s', e)
            return ''

    def _mgmt_cli(self, domain, *words):
        """Run a read-only mgmt_cli call and return the decoded JSON."""
        cmd = (f'mgmt_cli -r true -d {shlex.quote(str(domain))} '
               + ' '.join(shlex.quote(str(w)) for w in words)
               + ' --format json')
        payload = json.loads(self.runcmd(cmd))
        if isinstance(payload, dict) and payload.get('code'):
            raise RuntimeError(
                f"Management API error {payload['code']}: {payload.get('message', '')}")
        return payload

    def _list_objects(self, domain, object_type):
        """Return every object from a paginated 'show <object_type>' call."""
        objects, offset, limit = [], 0, 500
        while True:
            payload = self._mgmt_cli(domain, 'show', object_type,
                                     'limit', limit, 'offset', offset)
            page = payload.get('objects')
            if not isinstance(page, list):
                raise ValueError(f'show {object_type} returned no object list')
            objects.extend(page)
            total = payload.get('total', len(objects))
            if not page or len(objects) >= total:
                return objects
            offset += len(page)

    def _record(self, ip, osname, bucket):
        """Track a gateway IP by OS type and by object kind (gateway/cluster/vsx)."""
        self.devtype[ip] = osname
        bucket[ip] = osname
        if 'Embedded' in osname:
            self.smbcount[ip] = osname

    # get list of gateways by domain
    def gateways(self, domain):
        sid = new_session()
        logger.info('[gateways] session=%s domain=%s', sid, domain)
        try:
            gwlist = []

            # gateways
            logger.info('[gateways] show simple-gateways : %s', domain)
            for gw in self._list_objects(domain, 'simple-gateways'):
                logger.info('[gateways] show simple-gateway %s : %s', gw['name'], domain)
                gwjson = self._mgmt_cli(domain, 'show', 'simple-gateway', 'name', gw['name'])
                if not gwjson.get('externally-managed', False):
                    gwlist.append(gwjson['ipv4-address'])
                    self._record(gwjson['ipv4-address'], gwjson['os-name'], self.gwscount)

            # clusters
            logger.info('[gateways] show simple-clusters : %s', domain)
            for cl in self._list_objects(domain, 'simple-clusters'):
                logger.info('[gateways] show simple-cluster %s : %s', cl['name'], domain)
                clmjson = self._mgmt_cli(domain, 'show', 'simple-cluster', 'name', cl['name'])
                for clm in clmjson['cluster-members']:
                    gwlist.append(clm['ip-address'])
                    self._record(clm['ip-address'], clmjson['os-name'], self.clcount)

            # vsx (not exposed by the Management API; read straight from the db)
            logger.info('[gateways] queryDB_util vsx : %s', domain)
            qd = shlex.quote(str(domain))
            cmd = (f'(echo {qd}; echo admin; echo admin; '
                   f'echo "-t network_objects -s class=\'vsx_cluster_member\' -a -pf"; echo -q) '
                   f"| queryDB_util | grep -Po '(?<=mgmt_ip: )(.*)'")
            if not self.sms:
                cmd = f'mdsenv {qd}\n{cmd}'
            # grep exits 1 when the domain has no VSX members; that is an
            # empty result, not a failure.
            for vs in self.runcmd(cmd, check=False).split():
                gwlist.append(vs)
                self.devtype[vs] = 'Gaia VSX'
                self.vscount.append(vs)

            if gwlist:
                # keep discovery order, drop duplicate cluster/VSX IPs
                gwlist = list(dict.fromkeys(gwlist))
                logger.info('[gateways] %s : %s', domain, gwlist)
                self.inventory[domain] = gwlist

        except Exception as e:
            logger.exception('[gateways] %s', domain)
            self.failures[f'domain:{domain}'] = f'[gateways] : Error : {e}'
