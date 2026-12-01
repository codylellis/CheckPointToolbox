"""Every VPN community (meshed and star), as the API lists it and flattened.

Runs 'show vpn-communities-meshed|star ... details-level full' in every
domain. Only read API calls are made. Per domain and community type:

  raw         the listing as the API returned it (pages merged), secrets
              redacted, written to output/vpn/raw/ (report._vpnfiles)
  translated  per community its gateways, encryption settings and peers, and per
              gateway its VPN domain resolved to networks / hosts / ranges
              (groups expanded through the network group export, groups.py),
              written to output/vpn/ as vpn_communities and vpn_gateways

No shared secret is ever kept: the raw listing is redacted before it is stored,
the translated output only says whether one is configured. Every call that can
return a gateway, community or interoperable device (their objects carry
preSharedSecret) is read with sensitive_output, so the secrets never reach the
debug log either.

A domain without communities writes nothing. A failed listing, gateway or VPN
domain lookup is recorded in failures (vpn:<domain>[:<community>[:<gateway>]])
and never stops the domain or the run.
"""
import re

from config import vpn_community_types
from funcs import Funcs, logger, new_session
from groups import GP

# community type -> the API command that lists it, and the gateway fields
KINDS = {
    'meshed': {'command': 'vpn-communities-meshed', 'roles': (('gateways', 'member'),)},
    'star': {'command': 'vpn-communities-star',
             'roles': (('center-gateways', 'center'), ('satellite-gateways', 'satellite'))},
}
PAGE = 500
REDACTED = '[redacted]'
# a key whose value is a secret: 'shared-secret', 'preSharedSecret', 'password', 'psk' ...
# matched on the key without '-', '_' and spaces, in lower case, so camelCase, kebab-case
# and snake_case all hit
SECRET_KEY = re.compile(r'secret|password|passphrase|psk|preshared')
# a list of per-peer dicts that holds secrets: its entries are redacted, not the whole list
SECRET_LISTS = ('sharedsecrets',)
# the API gives some references (a gateway's vpn-domain) as a bare uid
UID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.I)
# the types a VPN domain given by name alone is tried as, in this order
VPN_DOMAIN_TYPES = ('network', 'host', 'address-range', 'group', 'group-with-exclusion')

# gateway object type -> its 'show <command>'; anything else is read with show-object
GATEWAY_SHOW = {
    'simple-gateway': 'simple-gateway',
    'simple-cluster': 'simple-cluster',
    'interoperable-device': 'interoperable-device',
    'CpmiGatewayCluster': 'simple-cluster',
    'CpmiClusterMember': 'cluster-member',
}
# gateway types that are third party / not managed by this domain's CMA
EXTERNAL_TYPES = ('interoperable-device', 'CpmiExternalGw')

# the VPN domain choices of a gateway (vpn-settings.vpn-domain-type) that mean "its
# topology decides": the live API says 'addresses_behind_gw', older text was the long form
TOPOLOGY_DOMAIN = 'addresses behind gateway based on topology information'
TOPOLOGY_DOMAINS = (TOPOLOGY_DOMAIN, 'addresses_behind_gw')

COMMUNITY_COLUMNS = [
    'domain', 'community', 'type', 'owner_domain', 'gateways', 'center_gateways',
    'satellite_gateways', 'mesh_center_gateways', 'vpn_routing', 'external_peers',
    'encryption_method', 'encryption_suite', 'routing_mode', 'disable_nat',
    'ike_p1_encryption', 'ike_p1_integrity', 'ike_p1_dh_group', 'ike_p1_rekey_time',
    'ike_p1_rekey_time_unit', 'ike_p1_use_multiple_key_exchanges',
    'ike_p1_multiple_key_exchanges',
    'ike_p2_encryption', 'ike_p2_integrity', 'ike_p2_pfs', 'ike_p2_dh_group',
    'ike_p2_rekey_time', 'ike_p2_rekey_time_unit', 'ike_p2_use_multiple_key_exchanges',
    'ike_p2_multiple_key_exchanges', 'granular_encryptions',
    'use_shared_secret', 'shared_secrets_configured',
    'shared_secret_peers', 'tunnel_granularity', 'permanent_tunnels',
    'override_vpn_domains', 'excluded_services', 'comments', 'uid']
GATEWAY_COLUMNS = [
    'domain', 'community', 'type', 'role', 'gateway', 'gateway_type', 'gateway_ip',
    'externally_managed', 'vpn_domain_type', 'vpn_domain', 'entry', 'entry_type', 'value',
    'excluded', 'note']
# rekey time units the API leaves out when the default applies (P1 minutes, P2 seconds)
DEFAULT_REKEY_UNIT = {'p1': 'minutes', 'p2': 'seconds'}
VPN_MAIL_COLUMNS = ('Domain', 'Community', 'Type', 'Gateways', 'Mesh Centers',
                    'Encryption Method',
                    'IKE Phase 1', 'IKE Phase 2', 'Shared Secrets')


def vpn_mail_rows(communities):
    """The Summary mail's rows from vpn_communities (domain -> community -> settings)."""
    rows = []
    for domain, found in sorted(communities.items()):
        for name, c in sorted(found.items()):
            rows.append([
                domain, name, c.get('type', ''), len(c.get('gateways') or ()),
                mesh_text(c.get('mesh_center_gateways')),
                c.get('encryption_method') or '',
                f"{flag_names(c.get('ike_p1_encryption'))} / {flag_names(c.get('ike_p1_integrity'))}"
                f" / {flag_names(c.get('ike_p1_dh_group'))}",
                f"{flag_names(c.get('ike_p2_encryption'))} / {flag_names(c.get('ike_p2_integrity'))}",
                c.get('shared_secrets_configured', 0)])
    return rows


def mesh_text(flag):
    """A star community's mesh-center-gateways switch for the mail: yes / no,
    nothing for a meshed community (it has none)."""
    return '' if flag is None else ('yes' if flag else 'no')


def normal_key(key):
    """A key without '-', '_' and spaces, in lower case."""
    return re.sub(r'[-_\s]', '', str(key)).lower()


def secret_key(key):
    """Whether a key names a secret ('shared-secret', 'preSharedSecret', 'psk' ...)."""
    return bool(SECRET_KEY.search(normal_key(key)))


def redact_secrets(value):
    """value with whatever sits under a secret-named key replaced by '[redacted]'
    (recursively), and the number of secrets hidden. The value may be a string,
    a number, a list or a dict. Empty / null values stay (a configured secret
    stays detectable), and so does a boolean such as use-shared-secret: it is
    a switch. The shared-secrets list is walked, not replaced, so the peer it
    names stays."""
    if isinstance(value, dict):
        out, count = {}, 0
        for key, item in value.items():
            walked = isinstance(item, list) and normal_key(key) in SECRET_LISTS
            if (secret_key(key) and not walked and item not in ('', None, [], {})
                    and not isinstance(item, bool)):
                out[key], count = REDACTED, count + 1
            else:
                out[key], hidden = redact_secrets(item)
                count += hidden
        return out, count
    if isinstance(value, list):
        items = [redact_secrets(v) for v in value]
        return [v for v, _ in items], sum(n for _, n in items)
    return value, 0


def ref_name(ref):
    """The name in an object reference (a name, or an object with one)."""
    if isinstance(ref, dict):
        return str(ref.get('name') or ref.get('uid') or '')
    return str(ref or '')


def as_ref(ref):
    """A reference as a dict: an object stays, a uid string becomes {'uid'},
    any other string {'name'}."""
    if isinstance(ref, dict):
        return ref
    return {'uid': ref} if UID.match(str(ref)) else {'name': str(ref)}


def ref_names(refs):
    """The names in a list of references."""
    return [ref_name(r) for r in refs or ()]


def permanent_tunnels(value):
    """The permanent tunnel setting ('on all tunnels in the community', 'off' ...)."""
    if isinstance(value, dict):
        return str(value.get('set-permanent-tunnels') or '')
    return flag_names(value)


def flag_names(value):
    """A setting that is a string, or a dict of switches, as text: the
    switches that are on, comma separated."""
    if isinstance(value, dict):
        on = [k for k, v in value.items() if v is True]
        return ', '.join(on) if on else ', '.join(f'{k}={v}' for k, v in value.items())
    return '' if value is None else str(value)


def rekey_unit(phase, key, which):
    """The unit of a phase's rekey time: what the API says (<key>-unit), else the
    default (P1 minutes, P2 seconds). Empty when there is no rekey time."""
    if phase.get(key) is None:
        return ''
    return phase.get(f'{key}-unit') or DEFAULT_REKEY_UNIT[which]


def multiple_keys(community, phase):
    """(use-multiple-key-exchanges, name of the multiple-key-exchanges object) of an
    IKE phase; the community's own setting when the phase has none."""
    use = phase.get('use-multiple-key-exchanges', community.get('use-multiple-key-exchanges'))
    named = phase.get('multiple-key-exchanges', community.get('multiple-key-exchanges'))
    return use, ref_name(named)


def phase_text(phase, which):
    """One IKE phase of a granular encryption: 'P1 encryption / integrity / group, rekey n unit'."""
    if not isinstance(phase, dict) or not phase:
        return ''
    group = phase.get('diffie-hellman-group') or phase.get('ike-p2-pfs-dh-grp') or ''
    key = f'ike-{which}-rekey-time'
    text = (f"{which.upper()} {phase.get('encryption-algorithm') or ''} / "
            f"{phase.get('data-integrity') or ''} / {group}")
    if phase.get(key) is not None:
        text += f", rekey {phase[key]} {rekey_unit(phase, key, which)}"
    return text


def granular_texts(granular):
    """The per-gateway IKE overrides (granular-encryptions), one readable string each:
    'external gateway / internal gateway: method, suite; P1 ...; P2 ...'."""
    texts = []
    for g in granular or ():
        if not isinstance(g, dict):
            texts.append(str(g))
            continue
        parts = [', '.join(x for x in (g.get('encryption-method'), g.get('encryption-suite')) if x),
                 phase_text(g.get('ike-phase-1'), 'p1'), phase_text(g.get('ike-phase-2'), 'p2')]
        texts.append(f"{ref_name(g.get('external-gateway'))} / "
                     f"{ref_name(g.get('internal-gateway'))}: "
                     + '; '.join(p for p in parts if p))
    return texts


def leaf_entry(name, value, excluded=False):
    """One resolved VPN domain entry from a group export leaf: an IP string
    (host), (subnet, mask length) (network) or (first, last) (range)."""
    if isinstance(value, (list, tuple)) and len(value) == 2:
        first, second = value
        if isinstance(second, int) and not isinstance(second, bool):
            return {'name': name, 'type': 'network', 'value': f'{first}/{second}',
                    'excluded': excluded}
        return {'name': name, 'type': 'range', 'value': f'{first}-{second}',
                'excluded': excluded}
    return {'name': name, 'type': 'host', 'value': str(value), 'excluded': excluded}


def group_entries(members):
    """The entries of a flattened group: {leaf: value}, or for a
    group-with-exclusion {'Include': {leaf: range}, 'Except': {group: {leaf: value}}}
    (the exclusions are marked, not subtracted)."""
    entries = []
    if set(members) == {'Include', 'Except'} and isinstance(members['Include'], dict):
        for name, value in members['Include'].items():
            entries.append(leaf_entry(name, value))
        for members_except in (members['Except'] or {}).values():
            for name, value in members_except.items():
                entries.append(leaf_entry(name, value, excluded=True))
        return entries
    return [leaf_entry(name, value) for name, value in members.items()]


def object_entry(obj):
    """The entry of a single network / host / address-range object, or None."""
    kind, name = obj.get('type'), obj.get('name', '')
    if kind == 'network':
        for subnet, length in (('subnet4', 'mask-length4'), ('subnet6', 'mask-length6')):
            if obj.get(subnet) and obj.get(length) is not None:
                return leaf_entry(name, (obj[subnet], obj[length]))
    elif kind == 'address-range':
        for first, last in (('ipv4-address-first', 'ipv4-address-last'),
                            ('ipv6-address-first', 'ipv6-address-last')):
            if obj.get(first) and obj.get(last):
                return leaf_entry(name, (obj[first], obj[last]))
    elif kind in ('host', 'checkpoint-host') or obj.get('ipv4-address') or obj.get('ipv6-address'):
        ip = obj.get('ipv4-address') or obj.get('ipv6-address')
        if ip:
            return leaf_entry(name, ip)
    return None


class Vpn(Funcs):

    def vpn_domains(self):
        """The domains to read: the run's domains, and Global when the whole MDM
        is the target (a partial -m run, and an SMS, have none)."""
        domains = list(self.domainlist)
        if not self.sms and self.targetdomain == 'all':
            domains.append('Global')
        return domains

    def _vpn_list(self, domain, command):
        """The raw 'show <command>' answer with every page merged: the first
        page's keys, all the objects, the last page's 'to' and the total, so one
        page reads exactly as the API said it. sensitive_output keeps the
        secrets out of the log."""
        objects, offset, total, answer = [], 0, 0, None
        while True:
            payload = self._mgmt_json('-r', 'true', '-d', domain, 'show', command,
                                      'limit', PAGE, 'offset', offset,
                                      'details-level', 'full', sensitive_output=True)
            page = payload.get('objects') if isinstance(payload, dict) else None
            if not isinstance(page, list):
                raise ValueError(f'show {command} returned no object list')
            objects.extend(page)
            total = payload.get('total', len(objects))
            if answer is None:
                answer = dict(payload)
            elif 'to' in payload:
                answer['to'] = payload['to']
            if not page or len(objects) >= total:
                break
            offset += len(page)
        answer['objects'] = objects
        answer['total'] = total
        return answer

    def vpn(self, domain):
        """Read and translate the VPN communities of one domain."""
        sid = new_session()
        logger.info('[vpn] session=%s domain=%s', sid, domain)
        cache = {}      # gateway / object lookups shared by this domain's communities
        for kind in vpn_community_types:
            spec = KINDS.get(kind)
            if spec is None:
                logger.warning('[vpn] unknown community type %r in vpn_community_types', kind)
                continue
            try:
                raw = self._vpn_list(domain, spec['command'])
                raw, hidden = redact_secrets(raw)
                if hidden:
                    logger.info('[vpn] %s : %s %s : %s shared secrets redacted',
                                domain, kind, 'listing', hidden)
                if not raw['objects']:
                    logger.info('[vpn] %s : no %s communities', domain, kind)
                    continue
                with self.vpn_lock:
                    self.vpn_raw.setdefault(domain, {})[kind] = raw
                for community in raw['objects']:
                    self._vpn_community(domain, kind, spec, community, cache)
                logger.info('[vpn] %s : %s %s communities', domain, len(raw['objects']), kind)
            except Exception as e:
                logger.exception('[vpn] %s %s', domain, kind)
                self.failures[f'vpn:{domain}:{kind}'] = f'[vpn] : Error : {e}'

    ### one community ###
    def _vpn_community(self, domain, kind, spec, community, cache):
        """Translate one community into vpn_communities and vpn_gateways; an
        error costs this community only."""
        name = community.get('name', '')
        try:
            gateways, roles = {}, {}
            for field, role in spec['roles']:
                roles[role] = ref_names(community.get(field))
                for ref in community.get(field) or ():
                    # a gateway can hold several roles (center and satellite): keep all
                    held = gateways.setdefault(ref_name(ref), ([], ref))[0]
                    if role not in held:
                        held.append(role)
            details = {}
            for gw_name, (held, ref) in gateways.items():
                details[gw_name] = self._vpn_gateway(domain, name, '+'.join(held), ref, cache)
            entry = self._vpn_summary(domain, kind, community, roles, details)
            with self.vpn_lock:
                self.vpn_communities.setdefault(domain, {})[name] = entry
                self.vpn_gateways.setdefault(domain, {})[name] = details
        except Exception as e:
            logger.exception('[vpn] %s : community %s', domain, name)
            self.failures[f'vpn:{domain}:{name}'] = f'[vpn] : Error : {e}'

    @staticmethod
    def _vpn_summary(domain, kind, community, roles, details):
        """The flattened settings of one community."""
        p1 = community.get('ike-phase-1') or {}
        p2 = community.get('ike-phase-2') or {}
        secrets = community.get('shared-secrets') or []
        # no secret is read here: the raw listing is already redacted. The live API lists
        # only the peers that have a secret and gives no value (just external-gateway), so
        # a listed peer counts unless its shared-secret key is there and empty
        with_secret = [ref_name(s.get('external-gateway')) for s in secrets
                       if isinstance(s, dict) and ref_name(s.get('external-gateway'))
                       and s.get('shared-secret', True) not in ('', None)]
        everyone = list(dict.fromkeys(g for names in roles.values() for g in names))
        # a star community's mesh-center-gateways is a switch (not a list of gateways)
        mesh = bool(community.get('mesh-center-gateways')) if kind == 'star' else None
        return {
            'domain': domain,
            'community': community.get('name', ''),
            'type': kind,
            'owner_domain': ref_name(community.get('domain')),
            'gateways': everyone,
            'center_gateways': roles.get('center', []),
            'satellite_gateways': roles.get('satellite', []),
            'mesh_center_gateways': mesh,
            'vpn_routing': community.get('vpn-routing') if kind == 'star' else None,
            'external_peers': [g for g in everyone if details[g]['externally_managed']],
            'encryption_method': community.get('encryption-method'),
            'encryption_suite': community.get('encryption-suite'),
            'routing_mode': community.get('routing-mode'),
            'disable_nat': community.get('disable-nat'),
            'ike_p1_encryption': p1.get('encryption-algorithm'),
            'ike_p1_integrity': p1.get('data-integrity'),
            'ike_p1_dh_group': p1.get('diffie-hellman-group'),
            'ike_p1_rekey_time': p1.get('ike-p1-rekey-time'),
            'ike_p1_rekey_time_unit': rekey_unit(p1, 'ike-p1-rekey-time', 'p1'),
            'ike_p1_use_multiple_key_exchanges': multiple_keys(community, p1)[0],
            'ike_p1_multiple_key_exchanges': multiple_keys(community, p1)[1],
            'ike_p2_encryption': p2.get('encryption-algorithm'),
            'ike_p2_integrity': p2.get('data-integrity'),
            'ike_p2_pfs': p2.get('ike-p2-use-pfs'),
            'ike_p2_dh_group': p2.get('ike-p2-pfs-dh-grp'),
            'ike_p2_rekey_time': p2.get('ike-p2-rekey-time'),
            'ike_p2_rekey_time_unit': rekey_unit(p2, 'ike-p2-rekey-time', 'p2'),
            'ike_p2_use_multiple_key_exchanges': multiple_keys(community, p2)[0],
            'ike_p2_multiple_key_exchanges': multiple_keys(community, p2)[1],
            'granular_encryptions': granular_texts(community.get('granular-encryptions')),
            'use_shared_secret': community.get('use-shared-secret'),
            'shared_secrets_configured': len(with_secret),
            'shared_secret_peers': with_secret,
            'tunnel_granularity': flag_names(community.get('tunnel-granularity')),
            'permanent_tunnels': permanent_tunnels(community.get('permanent-tunnels')),
            'override_vpn_domains': [
                f"{ref_name(o.get('gateway'))} -> {ref_name(o.get('vpn-domain'))}"
                for o in community.get('override-vpn-domains') or () if isinstance(o, dict)],
            'excluded_services': ref_names(community.get('excluded-services')),
            'comments': community.get('comments', ''),
            'uid': community.get('uid', ''),
        }

    ### one gateway ###
    def _vpn_cached(self, cache, key, fetch):
        """fetch() once per key in this domain; an error is raised every time."""
        if key not in cache:
            try:
                cache[key] = (fetch(), None)
            except Exception as e:
                cache[key] = (None, e)
        value, error = cache[key]
        if error is not None:
            raise error
        return value

    def _vpn_gateway_object(self, domain, ref, cache):
        """The full gateway object a community lists (it may only be a reference)."""
        if isinstance(ref, dict) and 'vpn-settings' in ref:
            return ref
        ref = ref if isinstance(ref, dict) else {'name': ref}
        uid, name, kind = ref.get('uid'), ref.get('name'), ref.get('type')
        key = ('uid', 'uid', uid) if uid else ('name', 'name', name)

        def fetch():
            by = ('uid', uid) if uid else ('name', name)
            command = GATEWAY_SHOW.get(kind)
            if command is None:
                # a type this code does not know: show-object finds it by uid
                found = self._mgmt_cli(domain, 'show', 'object', 'uid', uid,
                                       'details-level', 'full',
                                       sensitive_output=True) if uid else {}
                obj = found.get('object') or {}
                command = GATEWAY_SHOW.get(obj.get('type'))
                if command is None:
                    return obj or ref
            extra = ('limit-interfaces', 10000) if command == 'simple-cluster' else ()
            return self._mgmt_cli(domain, 'show', command, *by, 'details-level', 'full', *extra,
                                  sensitive_output=True)
        return self._vpn_cached(cache, key, fetch)

    def _vpn_gateway(self, domain, community, role, ref, cache):
        """One gateway's address and resolved VPN domain. A lookup that fails
        is recorded and leaves the gateway without entries."""
        name = ref_name(ref)
        out = {'role': role, 'type': '', 'ip': '', 'externally_managed': False,
               'vpn_domain_type': '', 'vpn_domain': '', 'networks': '', 'resolved': [],
               'note': ''}
        try:
            gw = self._vpn_gateway_object(domain, ref, cache)
        except Exception as e:
            logger.exception('[vpn] %s : %s : gateway %s', domain, community, name)
            self.failures[f'vpn:{domain}:{community}:{name}'] = f'[vpn] : Error : {e}'
            out['note'] = f'gateway not read: {e}'
            return out
        out['type'] = gw.get('type') or (ref.get('type', '') if isinstance(ref, dict) else '')
        out['ip'] = gw.get('ipv4-address') or gw.get('ip-address') or gw.get('ipv6-address') or ''
        out['externally_managed'] = bool(gw.get('externally-managed')) or \
            out['type'] in EXTERNAL_TYPES
        settings = gw.get('vpn-settings') or {}
        domain_ref = settings.get('vpn-domain')
        kind = settings.get('vpn-domain-type') or ''
        if domain_ref in (None, '') or not ref_name(domain_ref):
            # no VPN domain object: the gateway's topology decides (the default)
            out['vpn_domain_type'] = kind or ('topology' if settings else 'not defined')
            out['note'] = ('addresses behind the gateway based on its topology'
                           if not kind or kind in TOPOLOGY_DOMAINS
                           else 'no VPN domain object set')
            return out
        out['vpn_domain_type'] = kind or 'manual'
        out['vpn_domain'] = ref_name(domain_ref)
        try:
            # the gateway holds a bare uid: the object gives the name and the address
            obj = self._vpn_object(domain, domain_ref, cache)
            out['vpn_domain'] = obj.get('name') or out['vpn_domain']
            out['resolved'] = self._vpn_resolve(domain, obj, cache)
        except Exception as e:
            logger.exception('[vpn] %s : %s : VPN domain %s of %s', domain, community,
                             out['vpn_domain'], name)
            self.failures[f'vpn:{domain}:{community}:{name}'] = f'[vpn] : Error : {e}'
            out['note'] = f'VPN domain not resolved: {e}'
            return out
        out['networks'] = ', '.join(r['value'] for r in out['resolved'] if not r['excluded'])
        return out

    ### the VPN domain ###
    def _vpn_object(self, domain, ref, cache):
        """The VPN domain object with the fields its type needs (the gateway
        only carries a reference)."""
        ref = as_ref(ref)
        if ref.get('type') in ('group', 'group-with-exclusion') or object_entry(ref):
            return ref
        uid, name = ref.get('uid'), ref.get('name')
        if not uid and not name:
            raise ValueError(f'VPN domain {ref_name(ref)!r} has no uid or name')

        def fetch():
            if uid:
                return (self._mgmt_cli(domain, 'show', 'object', 'uid', uid,
                                       'details-level', 'full',
                                       sensitive_output=True).get('object') or {})
            # a name alone does not say what it is: try the types a VPN domain can be
            last = None
            for kind in VPN_DOMAIN_TYPES:
                try:
                    return self._mgmt_cli(domain, 'show', kind, 'name', name,
                                          'details-level', 'full', sensitive_output=True)
                except Exception as e:
                    last = e
            raise last
        return self._vpn_cached(cache, ('object', uid or name), fetch)

    def _vpn_resolve(self, domain, ref, cache):
        """The entries (name, type, value, excluded) of a VPN domain object:
        a network, host or range as itself, a group expanded to its members
        (nested groups included) by the network group export."""
        obj = self._vpn_object(domain, ref, cache)
        kind = obj.get('type')
        if kind not in ('group', 'group-with-exclusion'):
            entry = object_entry(obj)
            if entry is None:
                raise ValueError(f'VPN domain {obj.get("name")!r} ({kind}) has no address')
            return [entry]
        name = obj.get('name', '')
        # the group export of this run has it already; read it live otherwise
        # (-g, a failed group export, a group in Global)
        members = (self.groupresult.get(domain) or {}).get(name)
        if members is None:
            members = self._vpn_flatten(domain, name, kind, cache)
        return group_entries(members)

    def _vpn_flatten(self, domain, name, kind, cache):
        """The flattened members of one group, with the same walker (GP) and
        lookups as the group export."""
        def lookup(namespace, show):
            def fetch(reference, _domain, by_uid=False):
                key = (namespace, 'uid' if by_uid else 'name', reference)
                return self._vpn_cached(cache, key, lambda: show(
                    reference, domain, by_uid=by_uid, sensitive_output=True))
            return fetch
        unsupported = []
        found = GP(name, domain, lookup('group', self._show_group),
                   lookup('simple-cluster', self._show_cluster),
                   lookup('cluster-member', self._show_cluster_member),
                   unsupported=unsupported,
                   fetch_exclusion=lookup('exclusion', self._show_group_with_exclusion),
                   fetch_exclusion_definition=lookup(
                       'exclusion-definition', self._show_group_with_exclusion_definition),
                   root_kind=kind).start()
        for note in unsupported:
            logger.warning('[vpn] %s : %s', domain, note)
        return found
