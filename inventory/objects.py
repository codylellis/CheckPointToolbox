"""Every local host, network and TCP / UDP service object, one output/objects
file per type (hosts, networks, services_tcp, services_udp).

Each domain gets one read-only API session, and every object type in
object_types is listed with 'show <type>s details-level full'. Only the
domain's own objects are kept (not Global, not predefined). Each record has
what a review tool needs to check the object (where-used) and to recreate it
without reading it again:

  domain type name uid address comments object tags

'object' holds the type's KEEP_FIELDS settings. Nothing is changed.
"""
import re

from config import object_types, session_timeout
from funcs import Funcs, logger, new_session

# 'show <plural>' for each object type
LISTS = {'host': 'hosts', 'network': 'networks',
         'service-tcp': 'services-tcp', 'service-udp': 'services-udp'}


def object_file(kind):
    """The output/objects file (no extension) one object type is written to:
    hosts, networks, services_tcp, services_udp."""
    return LISTS.get(kind, kind).replace('-', '_')
# fields that recreate an object, per type (comments and tags are kept for
# every type); enough to rebuild the 'add' command for each object
KEEP_FIELDS = {
    'host': ('ipv4-address', 'ipv6-address', 'color'),
    'network': ('subnet4', 'mask-length4', 'subnet6', 'mask-length6', 'color'),
    'service-tcp': ('port', 'source-port', 'protocol', 'match-for-any',
                    'match-by-protocol-signature', 'override-default-settings',
                    'session-timeout', 'use-default-session-timeout',
                    'sync-connections-on-cluster', 'use-delayed-sync', 'delayed-sync-value',
                    'keep-connections-open-after-policy-installation', 'aggressive-aging',
                    'color'),
    'service-udp': ('port', 'source-port', 'protocol', 'accept-replies', 'match-for-any',
                    'match-by-protocol-signature', 'override-default-settings',
                    'session-timeout', 'use-default-session-timeout',
                    'sync-connections-on-cluster',
                    'keep-connections-open-after-policy-installation', 'aggressive-aging',
                    'color'),
}


def address(obj):
    """'subnet/mask-length' for a network, the IP for a host (IPv4 first),
    the port for a service."""
    if str(obj.get('type', '')).startswith('service-'):
        return str(obj.get('port') or '')
    if obj.get('type') == 'network':
        for subnet, length in (('subnet4', 'mask-length4'), ('subnet6', 'mask-length6')):
            if obj.get(subnet) and obj.get(length) is not None:
                return f'{obj[subnet]}/{obj[length]}'
        return ''
    return obj.get('ipv4-address') or obj.get('ipv6-address') or ''


def is_local(obj):
    """Owned by this domain: not a Global object, not predefined (data domain).

    The domain type decides, not 'read-only': in a read-only session every
    object comes back read-only.
    """
    return (obj.get('domain') or {}).get('domain-type', 'domain') == 'domain'


class Objects(Funcs):

    def _login(self, domain):
        """Open a read-only API session on domain; return (sid, port) for _mgmt_cli."""
        # a read-only login takes no session-name / comments / description
        payload = self._mgmt_json('login', '-r', 'true', '-d', domain, 'read-only', 'true',
                                  'session-timeout', session_timeout, sensitive_output=True)
        sid = payload.get('sid') if isinstance(payload, dict) else None
        if not isinstance(sid, str) or not sid:
            raise ValueError(f'login to {domain} returned no session ID')
        # mgmt_cli needs the API port when it is not given -r true
        port = re.search(r':(\d+)/', payload.get('url', ''))
        return sid, port.group(1) if port else '443'

    def _logout(self, domain, session):
        try:
            self._mgmt_cli(domain, 'logout', session=session)
        except Exception:
            logger.exception('[objects] %s : could not close the session; it expires after %ss',
                             domain, session_timeout)

    # every local host / network / service in one domain
    def domain_objects(self, domain):
        sid = new_session()
        logger.info('[objects] session=%s domain=%s', sid, domain)
        try:
            session = self._login(domain)
        except Exception as e:
            logger.exception('[objects] %s', domain)
            self.failures[f'objects:{domain}'] = f'[objects] : Error : {e}'
            return
        try:
            mine, left_alone = [], 0
            for kind in object_types:
                listed = self._list_objects(domain, LISTS[kind], 'details-level', 'full',
                                            session=session)
                for obj in sorted(listed, key=lambda o: o['name'].lower()):
                    if not is_local(obj):
                        left_alone += 1
                        continue
                    mine.append({
                        'domain': domain,
                        'type': kind,
                        'name': obj['name'],
                        'uid': obj['uid'],
                        'address': address(obj),
                        'comments': obj.get('comments', ''),
                        'object': {k: obj.get(k) for k in KEEP_FIELDS[kind]
                                   if obj.get(k) not in (None, '')},
                        'tags': [t.get('name') for t in obj.get('tags') or [] if t.get('name')],
                    })
            with self.objects_lock:
                self.objects.extend(mine)
            logger.info('[objects] %s : %s objects, %s global / predefined left out',
                        domain, len(mine), left_alone)
        except Exception as e:
            logger.exception('[objects] %s', domain)
            self.failures[f'objects:{domain}'] = f'[objects] : Error : {e}'
        finally:
            self._logout(domain, session)
