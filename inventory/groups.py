"""Export the IP leaves of every network group in a domain, nested groups included.

Only read API calls are made. Unsupported member types are skipped and recorded, never fatal; a failed
lookup or malformed object aborts that domain's export without a partial result.
"""
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
from threading import Lock

from config import group_workers
from funcs import Funcs, logger, new_session

# Address fields per family, each family listing the alternatives in the order
# they are tried. An object that carries both families exports one leaf per
# family; see add_addresses in GP.start.
ADDRESS_FIELDS = {
    'IPv4': (('ipv4-address',),),
    'IPv6': (('ipv6-address',),),
}
# Cluster members report their main address in ip-address, not in the
# ipv4-address field hosts and gateway objects use.
CLUSTER_MEMBER_FIELDS = {
    'IPv4': (('ip-address',), ('ipv4-address',)),
    'IPv6': (('ipv6-address',),),
}
TYPE_FIELDS = {
    'address-range': {
        'IPv4': (('ipv4-address-first', 'ipv4-address-last'),),
        'IPv6': (('ipv6-address-first', 'ipv6-address-last'),),
    },
    'network': {
        'IPv4': (('subnet4', 'mask-length4'),),
        'IPv6': (('subnet6', 'mask-length6'),),
    },
}
# Page size of the groups-with-exclusion listings: at details-level full (with
# show-as-ranges) a page of 500 runs past cmd_timeout on large domains.
EXCLUSION_PAGE = 5


class GP:
    """Flatten one root group. fetch_group / fetch_cluster /
    fetch_cluster_member take (reference, domain, by_uid=False) and return the
    decoded API object."""

    def __init__(self, groupname, domain, fetch_group, fetch_cluster,
                 fetch_cluster_member=None, progress=(1, 1), unsupported=None,
                 fetch_exclusion=None, fetch_exclusion_definition=None,
                 root_kind='group'):
        self.groupname = groupname
        self.domain = domain
        self.fetch_group = fetch_group
        self.fetch_cluster = fetch_cluster
        self.fetch_cluster_member = fetch_cluster_member
        self.fetch_exclusion = fetch_exclusion
        self.fetch_exclusion_definition = fetch_exclusion_definition
        self.root_kind = root_kind
        self.progress = progress
        self.unsupported = unsupported if unsupported is not None else []
        self.tag = '[groups] [group %d/%d]' % progress
        self.total = []
        self.result = {}

    def start(self):
        """Walk groups once each; publish results only after a complete walk."""
        self.result = {}
        self.total = []
        # working state for one walk; published to result/total at the end
        self._pending = deque([(self.groupname, False, self.root_kind)])
        self._visited = set()
        self._result = {}
        self._identities = {}
        self._total = []
        while self._pending:
            reference, by_uid, object_kind = self._pending.popleft()
            key = (object_kind, 'uid' if by_uid else 'name', reference)
            if key in self._visited:
                continue
            if object_kind == 'group-with-exclusion':
                self._walk_exclusion(reference, by_uid, key)
            else:
                self._walk_group(reference, by_uid, key)
        self.total = self._total
        self.result = self._result
        return self.result

    ### walk helpers ###
    def _skip(self, note):
        logger.warning('%s %s', self.tag, note)
        self.unsupported.append(note)

    def _first_visit(self, key, object_kind, data):
        """Mark data (reached through key) visited under every alias; False
        when it was already walked under another name or UID."""
        aliases = {key}
        for field in ('uid', 'name'):
            if data.get(field):
                aliases.add((object_kind, field, data[field]))
        seen = bool(aliases & self._visited)
        self._visited.update(aliases)
        return not seen

    def _add_leaf(self, context, name, kind, uid, value):
        """Record one leaf. A second, different object with the same name is
        skipped and reported instead of failing the whole domain."""
        if name in self._result:
            previous_kind, previous_uid = self._identities[name]
            if (self._result[name] != value or previous_kind != kind or
                    (previous_uid and uid and previous_uid != uid)):
                self._skip(f'{context}: skipped {name!r} ({kind}), another object '
                           'with that name is already exported')
                return
        self._result[name] = value
        self._identities[name] = (kind, uid)

    def _add_addresses(self, context, name, kind, uid, source, field_options):
        """Publish one leaf per address family the object carries.

        A dual-stack object becomes '<name> [IPv4]' and '<name> [IPv6]';
        an object with one address keeps its plain name.
        """
        values = {}
        for family, alternatives in field_options.items():
            fields = next((option for option in alternatives
                           if all(source.get(field) not in (None, '')
                                  for field in option)), None)
            if fields is None:
                continue
            value = (source[fields[0]] if len(fields) == 1
                     else tuple(source[f] for f in fields))
            if value not in values.values():
                values[family] = value
        if not values:
            raise ValueError(f'{context}: member {name!r} lacks IP details')
        for family, value in values.items():
            self._add_leaf(context, name if len(values) == 1 else f'{name} [{family}]',
                           kind, uid, value)

    def _walk_exclusion(self, reference, by_uid, key):
        """Export a group-with-exclusion as {'Include': ranges, 'Except':
        {except group: its flattened members}}."""
        object_kind = 'group-with-exclusion'
        if self.fetch_exclusion is None:
            raise ValueError('No group-with-exclusion lookup is configured')
        data = self.fetch_exclusion(reference, self.domain, by_uid=by_uid)
        if not isinstance(data, dict) or not isinstance(data.get('ranges'), dict):
            raise ValueError(
                f'Group-with-exclusion {reference!r}: response has no valid ranges')
        if data.get('type', object_kind) != object_kind:
            raise ValueError(f'Expected a group-with-exclusion: {reference!r}')
        if not self._first_visit(key, object_kind, data):
            return
        exclusion_name = data.get('name', reference)
        structured = {
            'Include': self._exclusion_ranges(exclusion_name, data['ranges']),
            'Except': self._exclusion_except(exclusion_name, data),
        }
        if object_kind == self.root_kind and reference == self.groupname:
            self._result.update(structured)
        else:
            self._add_leaf(f'Group-with-exclusion {exclusion_name!r}', exclusion_name,
                           object_kind, data.get('uid'), structured)
        self._total.append(exclusion_name)

    def _exclusion_ranges(self, exclusion_name, ranges):
        """{range name: (start, end)} for the included IPv4 / IPv6 ranges."""
        objects_in = {}
        range_count = sum(len(ranges.get(family, []))
                          for family in ('ipv4', 'ipv6')
                          if isinstance(ranges.get(family, []), list))
        for family, family_label in (('ipv4', 'IPv4'), ('ipv6', 'IPv6')):
            family_ranges = ranges.get(family, [])
            if not isinstance(family_ranges, list):
                raise ValueError(
                    f'Group-with-exclusion {exclusion_name!r}: invalid {family} ranges')
            for index, item in enumerate(family_ranges, 1):
                if (not isinstance(item, dict) or
                        item.get('start') in (None, '') or
                        item.get('end') in (None, '')):
                    raise ValueError(
                        f'Group-with-exclusion {exclusion_name!r}: invalid {family} range')
                range_name = (exclusion_name if range_count == 1 else
                              f'{exclusion_name} [{family_label} {index}]')
                objects_in[range_name] = (item['start'], item['end'])
        others = ranges.get('others', [])
        if not isinstance(others, list):
            raise ValueError(
                f'Group-with-exclusion {exclusion_name!r}: invalid other objects')
        for item in others:
            item_name = item.get('name') if isinstance(item, dict) else None
            item_type = item.get('type') if isinstance(item, dict) else None
            self._skip(f'{exclusion_name}: skipped unsupported included member '
                       f'{item_name!r} of type {item_type!r}')
        return objects_in

    def _exclusion_except(self, exclusion_name, data):
        """{except group name: flattened members} for one group-with-exclusion."""
        definition = data.get('_definition')
        if definition is None:
            if self.fetch_exclusion_definition is None:
                raise ValueError(
                    f'Group-with-exclusion {exclusion_name!r}: '
                    'no include/except definition is available')
            definition = self.fetch_exclusion_definition(
                data.get('uid') or exclusion_name, self.domain,
                by_uid=bool(data.get('uid')))
        except_object = (definition.get('except')
                         if isinstance(definition, dict) else None)
        if (not isinstance(except_object, dict) or
                not isinstance(except_object.get('name'), str) or
                not except_object['name']):
            raise ValueError(
                f'Group-with-exclusion {exclusion_name!r}: invalid except object')
        except_name = except_object['name']
        except_type = except_object.get('type', 'group')
        if except_type != 'group':
            raise ValueError(
                f'Group-with-exclusion {exclusion_name!r}: '
                f'unsupported except object type {except_type!r}')
        members = GP(
            except_name, self.domain, self.fetch_group,
            self.fetch_cluster, self.fetch_cluster_member,
            progress=self.progress, unsupported=self.unsupported,
            fetch_exclusion=self.fetch_exclusion,
            fetch_exclusion_definition=self.fetch_exclusion_definition,
            root_kind='group').start()
        return {except_name: members}

    def _walk_group(self, reference, by_uid, key):
        """Queue nested groups and export every address-bearing member."""
        data = self.fetch_group(reference, self.domain, by_uid=by_uid)
        if not isinstance(data, dict) or not isinstance(data.get('members'), list):
            raise ValueError(f'Group {reference!r}: response has no valid members list: {data!r}')
        if data.get('type', 'group') != 'group':
            raise ValueError(f'Expected an ordinary group: {reference!r}')
        if not self._first_visit(key, 'group', data):
            return
        group_name = data.get('name', reference)
        self._total.append(group_name)
        logger.info('%s Reading group %s (%d members)', self.tag, group_name, len(data['members']))
        for member in data['members']:
            if not isinstance(member, dict):
                raise ValueError(f'Group {group_name!r}: member details missing')
            name, kind = member.get('name'), member.get('type')
            if not isinstance(name, str) or not name:
                raise ValueError(f'Group {group_name!r}: member name missing')
            if kind in ('group', 'group-with-exclusion'):
                uid = member.get('uid')
                self._pending.append((uid or name, bool(uid), kind))
                continue
            field_options = TYPE_FIELDS.get(kind)
            if kind in ('cluster-member', 'CpmiClusterMember'):
                field_options = CLUSTER_MEMBER_FIELDS
                member = self._cluster_member_details(name, member)
            # Hosts, simple gateways, and other address-bearing objects use
            # the same top-level fields in full group details. Treat them as
            # IP leaves without maintaining a type allowlist.
            elif (kind == 'host' or
                  'ipv4-address' in member or 'ipv6-address' in member):
                field_options = ADDRESS_FIELDS
            if field_options is None:
                self._skip(f'{group_name}: skipped unsupported member {name!r} of type {kind!r}')
                continue
            self._add_addresses(f'Group {group_name!r}', name, kind,
                                member.get('uid'), member, field_options)
            if kind == 'simple-cluster':
                self._expand_cluster(name, member)

    def _cluster_member_details(self, name, member):
        """A group can name a cluster member with no address at all:
        'show cluster-member' then supplies it."""
        if any(member.get(field) not in (None, '')
               for alternatives in CLUSTER_MEMBER_FIELDS.values()
               for (field,) in alternatives):
            return member
        if self.fetch_cluster_member is None:
            raise ValueError('No cluster-member lookup is configured')
        uid = member.get('uid')
        member = self.fetch_cluster_member(uid or name, self.domain, by_uid=bool(uid))
        if not isinstance(member, dict):
            raise ValueError(f'Cluster member {name!r}: response is not an object')
        return member

    def _expand_cluster(self, name, member):
        """Export every member of a simple-cluster alongside the cluster."""
        cluster = member
        if not isinstance(cluster.get('cluster-members'), list):
            uid = member.get('uid')
            cluster = self.fetch_cluster(uid or name, self.domain, by_uid=bool(uid))
        if (not isinstance(cluster, dict) or
                not isinstance(cluster.get('cluster-members'), list)):
            raise ValueError(
                f'Cluster {name!r}: response has no valid cluster-members list')
        for cluster_member in cluster['cluster-members']:
            if not isinstance(cluster_member, dict):
                raise ValueError(f'Cluster {name!r}: cluster member details missing')
            member_name = cluster_member.get('name')
            if not isinstance(member_name, str) or not member_name:
                raise ValueError(f'Cluster {name!r}: cluster member name missing')
            self._add_addresses(f'Cluster {name!r}', member_name, 'cluster-member',
                                cluster_member.get('uid'), cluster_member,
                                CLUSTER_MEMBER_FIELDS)


def _sensitive(on):
    """mgmt_cli keyword that keeps an answer out of the debug log (only when asked, so
    the plain lookups call _mgmt_cli exactly as before)."""
    return {'sensitive_output': True} if on else {}


class Groups(Funcs):

    def _show_group(self, reference, domain, by_uid=False, sensitive_output=False):
        return self._mgmt_cli(domain, 'show', 'group', 'uid' if by_uid else 'name',
                              reference, 'details-level', 'full', **_sensitive(sensitive_output))

    def _show_cluster(self, reference, domain, by_uid=False, sensitive_output=False):
        return self._mgmt_cli(domain, 'show', 'simple-cluster', 'uid' if by_uid else 'name',
                              reference, 'details-level', 'full', **_sensitive(sensitive_output))

    def _show_cluster_member(self, reference, domain, by_uid=False, sensitive_output=False):
        return self._mgmt_cli(domain, 'show', 'cluster-member', 'uid' if by_uid else 'name',
                              reference, 'details-level', 'full', **_sensitive(sensitive_output))

    def _show_group_with_exclusion(self, reference, domain, by_uid=False, sensitive_output=False):
        return self._mgmt_cli(
            domain, 'show', 'group-with-exclusion', 'uid' if by_uid else 'name',
            reference, 'details-level', 'full', 'show-as-ranges', 'true', **_sensitive(sensitive_output))

    def _show_group_with_exclusion_definition(self, reference, domain, by_uid=False, sensitive_output=False):
        return self._mgmt_cli(
            domain, 'show', 'group-with-exclusion', 'uid' if by_uid else 'name',
            reference, 'details-level', 'full', **_sensitive(sensitive_output))

    def _list_groups(self, domain):
        """Return {name: uid} for every ordinary group in the domain."""
        groups, uids = {}, set()
        for obj in self._list_objects(domain, 'groups'):
            if (not isinstance(obj, dict) or not isinstance(obj.get('name'), str)
                    or not obj['name'] or obj.get('type', 'group') != 'group'):
                raise ValueError('show groups returned an invalid group')
            name, uid = obj['name'], obj.get('uid')
            if uid is not None and (not isinstance(uid, str) or not uid):
                raise ValueError('show groups returned an invalid UID')
            if name in groups or (uid and uid in uids):
                raise ValueError('show groups repeated an object during pagination')
            groups[name] = uid
            if uid:
                uids.add(uid)
        return groups

    def _list_groups_with_exclusion(self, domain):
        """Return ranged objects joined to their omitted include/except definition."""

        def listed(show_as_ranges):
            extra = ('show-as-ranges', 'true') if show_as_ranges else ()
            return self._list_objects(domain, 'groups-with-exclusion',
                                      'details-level', 'full', *extra,
                                      limit=EXCLUSION_PAGE)

        definitions = {}
        for obj in listed(False):
            if not isinstance(obj, dict):
                raise ValueError('show groups-with-exclusion returned an invalid definition')
            key = obj.get('uid') or obj.get('name')
            if not key or key in definitions:
                raise ValueError(
                    'show groups-with-exclusion returned a repeated or invalid definition')
            definitions[key] = obj

        groups, uids = {}, set()
        for obj in listed(True):
            if (not isinstance(obj, dict) or not isinstance(obj.get('name'), str)
                    or not obj['name'] or obj.get('type') != 'group-with-exclusion'
                    or not isinstance(obj.get('ranges'), dict)):
                raise ValueError('show groups-with-exclusion returned an invalid object')
            name, uid = obj['name'], obj.get('uid')
            if uid is not None and (not isinstance(uid, str) or not uid):
                raise ValueError('show groups-with-exclusion returned an invalid UID')
            if name in groups or (uid and uid in uids):
                raise ValueError(
                    'show groups-with-exclusion repeated an object during pagination')
            definition = definitions.get(uid or name)
            if not isinstance(definition, dict):
                raise ValueError(
                    f'Group-with-exclusion {name!r}: definition was not returned')
            obj = dict(obj)
            obj['_definition'] = definition
            groups[name] = obj
            if uid:
                uids.add(uid)
        return groups

    def _flatten(self, domain, groups, unsupported, exclusion_groups=None):
        """Flatten ordinary and exclusion roots through one shared lookup cache."""
        exclusion_groups = exclusion_groups or {}
        cache = {}
        in_flight = {}
        cache_lock = Lock()

        for obj in exclusion_groups.values():
            for field in ('uid', 'name'):
                if obj.get(field):
                    cache[('group-with-exclusion', field, obj[field])] = obj
                    if isinstance(obj.get('_definition'), dict):
                        cache[('group-with-exclusion-definition', field,
                               obj[field])] = obj['_definition']

        def cached_object(namespace, reference, by_uid, fetch):
            key = (namespace, 'uid' if by_uid else 'name', reference)
            with cache_lock:
                if key in cache:
                    return cache[key]
                future = in_flight.get(key)
                owner = future is None
                if owner:
                    future = Future()
                    in_flight[key] = future
            if owner:
                try:
                    data = fetch(reference, domain, by_uid=by_uid, sensitive_output=True)
                except BaseException as error:
                    future.set_exception(error)
                    with cache_lock:
                        in_flight.pop(key, None)
                    raise
                with cache_lock:
                    aliases = {key}
                    if isinstance(data, dict):
                        for field in ('uid', 'name'):
                            if data.get(field):
                                aliases.add((namespace, field, data[field]))
                    for alias in aliases:
                        cache[alias] = data
                        in_flight.pop(alias, None)
                    future.set_result(data)
                return data
            return future.result()

        def cached_group(reference, _domain, by_uid=False):
            # Resolve root names to listed UIDs so the cache also serves nested references.
            if not by_uid and groups.get(reference):
                reference, by_uid = groups[reference], True
            return cached_object('group', reference, by_uid, self._show_group)

        def cached_cluster(reference, _domain, by_uid=False):
            return cached_object('simple-cluster', reference, by_uid, self._show_cluster)

        def cached_cluster_member(reference, _domain, by_uid=False):
            return cached_object('cluster-member', reference, by_uid,
                                 self._show_cluster_member)

        def cached_exclusion(reference, _domain, by_uid=False):
            return cached_object('group-with-exclusion', reference, by_uid,
                                 self._show_group_with_exclusion)

        def cached_exclusion_definition(reference, _domain, by_uid=False):
            return cached_object(
                'group-with-exclusion-definition', reference, by_uid,
                self._show_group_with_exclusion_definition)

        # A group used as an exclusion's "except" part is still a group in
        # its own right, so it is exported as a root like any other.
        jobs = ([(name, 'group') for name in groups] +
                [(name, 'group-with-exclusion') for name in exclusion_groups])
        count = len(jobs)

        def flatten(job):
            index, (name, kind) = job
            new_session()  # one id per root group; nested reads carry it
            logger.info('[groups] [group %d/%d] Processing %s : %s', index, count, name, domain)
            result = GP(name, domain, cached_group, cached_cluster,
                        cached_cluster_member,
                        progress=(index, count), unsupported=unsupported,
                        fetch_exclusion=cached_exclusion,
                        fetch_exclusion_definition=cached_exclusion_definition,
                        root_kind=kind).start()
            return name, result

        if not jobs:
            return {}
        # executor.map preserves listing order, keeping the result deterministic.
        with ThreadPoolExecutor(max_workers=min(group_workers, count)) as pool:
            return dict(pool.map(flatten, enumerate(jobs, 1)))

    # export every network group in one domain
    def groups(self, domain):
        sid = new_session()
        logger.info('[groups] session=%s domain=%s', sid, domain)
        try:
            listed = self._list_groups(domain)
            exclusions = self._list_groups_with_exclusion(domain)
            duplicate_names = set(listed) & set(exclusions)
            if duplicate_names:
                raise ValueError(
                    f'Group names conflict across group types: {sorted(duplicate_names)!r}')
            logger.info('[groups] %s : %s groups and %s groups-with-exclusion listed',
                        domain, len(listed), len(exclusions))
            unsupported = []
            result = self._flatten(domain, listed, unsupported, exclusions)
            self.groupresult[domain] = result
            self.groups_unsupported[domain] = unsupported
            logger.info('[groups] %s : %s groups, %s objects, %s unsupported members',
                        domain, len(result), sum(len(m) for m in result.values()),
                        len(unsupported))
        except Exception as e:
            logger.exception('[groups] %s', domain)
            self.failures[f'groups:{domain}'] = f'[groups] : Error : {e}'
