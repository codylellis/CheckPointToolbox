"""Step 0, resolve: which object owns each CSV row's IP address or Current Name.

One `show gateways-and-servers details-level full` per domain (on an MDS: every domain but the excluded
ones and Global) gives the type, address, version, blades, cluster members and the installed access /
threat policy of every gateway, cluster member and cluster. A row is matched against either its IPv4
management address (IP-based CSV) or its current object name (Name-based CSV): a simple-gateway, a
cluster member, or a cluster object (its VIP: only the cluster object is renamed, no SIC, no hostname).

Nothing is changed here. A domain whose active management server is on the other MDS cannot be reached
with -r true and is listed in Found.elsewhere (run rename.py on that MDS for it).
"""
import time
from collections import namedtuple

from api import ApiError, domains_on, this_mds
from config import exclude_domains, min_version
from funcs import version_tuple
from log import logger
from model import CLUSTER, GATEWAY, MEMBER, NOTFOUND, INVALID, SKIPPED

KINDS = {'simple-gateway': GATEWAY, 'cluster-member': MEMBER, 'CpmiGatewayCluster': CLUSTER}
# blades whose certificate or peers depend on the gateway's SIC DN
DN_BLADES = {'site-to-site-vpn': 'VPN', 'mobile-access': 'Mobile Access', 'identity-awareness': 'Identity Awareness'}

Found = namedtuple('Found', 'is_mds here elsewhere errors domains')


def policy_names(entry):
    """(installed access policy package, installed threat prevention policy) from a policy section."""
    pol = entry.get('policy') or {}
    access = pol.get('access-policy-name', '') if pol.get('access-policy-installed') else ''
    threat = pol.get('threat-policy-name', '') if pol.get('threat-policy-installed') else ''
    return access, threat


def unsupported_reason(entry, cluster):
    """Why this object is left alone ('' when it is supported). `cluster` is the member's cluster entry."""
    typ = entry.get('type', '')
    if typ not in KINDS:
        if 'vsx' in typ.lower():
            return f'VSX ({typ}) is not supported'
        return f'objects of type {typ} are not supported (only simple gateways, cluster members and clusters)'
    base = cluster or entry
    text = ' '.join(str(base.get(k, '')) for k in ('hardware', 'platform', 'operating-system', 'cluster-mode')).lower()
    if 'maestro' in text or 'scalable' in text:
        return 'Scalable Platform (Maestro) is not supported'
    if 'vsx' in text:
        return 'VSX is not supported'
    os_name = base.get('os-name') or base.get('operating-system') or ''
    if os_name and os_name != 'Gaia':
        return f'operating system {os_name} is not supported (Gaia only)'
    if base.get('externally-managed'):
        return 'externally managed gateway (no SIC with this server)'
    ver = version_tuple(base.get('version'))
    if ver is not None and ver < tuple(min_version):
        return f'version {base.get("version")} is older than R{min_version[0]}.{min_version[1]} (no reset-sic API)'
    return ''


def fill(row, domain, cma_ip, entry, cluster):
    """Copy what the object says onto the row."""
    base = cluster or entry
    if not row.ip:
        row.ip = entry.get('ipv4-address', '') or ''
    row.domain = domain or ''
    row.cma_ip = cma_ip
    row.kind = KINDS.get(entry.get('type'), entry.get('type', ''))
    row.uid = entry.get('uid', '')
    row.old_name = row.obj_name = entry.get('name', '')
    row.cluster = (cluster or entry)['name'] if row.kind in (MEMBER, CLUSTER) else ''
    row.version = base.get('version', '') or ''
    row.blades = sorted(k for k, v in (base.get('network-security-blades') or {}).items() if v)
    row.policy_package, row.threat_policy = policy_names(entry)
    reason = unsupported_reason(entry, cluster)
    if reason:
        row.status, row.message = SKIPPED, reason
    elif not row.ip:
        row.status, row.message = INVALID, f'object "{row.obj_name}" has no IPv4 management address'
    for blade, label in DN_BLADES.items():
        if blade in row.blades and row.kind != CLUSTER:
            row.note(f'{label} blade is on: the SIC DN changes and the IKE certificate is renewed with the new name '
                     f'(installed with the policy); peers that identify this gateway by its certificate DN '
                     f'(externally managed / third-party VPN peers) need the new DN'
                     if label == 'VPN' else
                     f'{label} blade is on: the gateway certificate (ICA DN) changes; check the {label} '
                     f'configuration after the policy install')


def domain_entries(dom, label):
    """Every gateway / server of a domain at details-level full. R82.10: once a cluster member's
    interface has an IPv6 address, show-gateways-and-servers details-level full fails for the whole listing ("['ffff:
    ffff:ffff:ffff::'] Is not a valid IPv6 netmask") while show-simple-cluster still works. Then the objects are read one
    by one (details-level standard for the list, full for each), and a member the API cannot show is taken from its
    cluster's show-simple-cluster (name, uid, address; policy of the cluster)."""
    try:
        return list(dom.paged('show-gateways-and-servers', {'details-level': 'full'}))
    except ApiError as e:
        ipv6_bug = 'ipv6 netmask' in str(e).lower()
        logger.warning('[resolve] %s: full listing failed (%s) -> falling back to per-object read', label, e)
    entries, missing = [], {}
    for i, s in enumerate(dom.paged('show-gateways-and-servers', {'details-level': 'standard'})):
        # Known R82.10 IPv6 bug breaks full listing on cluster-member objects: skip the doomed per-member full call
        # and resolve members directly from their cluster's show-simple-cluster below.
        if ipv6_bug and s.get('type') == 'cluster-member':
            missing[s.get('name')] = s
            continue
        try:
            got = (dom.call('show-gateways-and-servers', {'details-level': 'full', 'limit': 1, 'offset': i})
                   .get('objects') or [None])[0]
        except ApiError:
            if s.get('type') != 'cluster-member':
                raise
            got = None
        if got and got.get('uid') == s.get('uid'):
            entries.append(got)
        elif s.get('type') == 'cluster-member':
            missing[s.get('name')] = s
        else:
            raise ApiError(f'show-gateways-and-servers: the listing changed while it was read ({s.get("name")})')
    for c in [e for e in entries if e.get('type') == 'CpmiGatewayCluster']:
        wanted = [n for n in c.get('cluster-member-names', []) if n in missing]
        if not wanted:
            continue
        for m in dom.call('show-simple-cluster', {'name': c['name']}).get('cluster-members', []):
            if m.get('name') in wanted:
                entries.append({'uid': m.get('uid') or missing[m['name']].get('uid'), 'name': m['name'],
                                'type': 'cluster-member', 'ipv4-address': m.get('ip-address'), 'policy': c.get('policy')})
                missing.pop(m['name'])
    if missing:
        logger.warning('[resolve] %s: cluster member(s) not readable and in no cluster: %s', label, ', '.join(missing))
    return entries


def resolve(api, rows, only_domains=None):
    """Fill every not yet invalid row from the management database. Returns Found."""
    t_start = time.time()
    all_domains, active, cmas = domains_on(api)
    is_mds = all_domains != [None]
    here = this_mds(api) if is_mds else None
    wanted_ips = {r.ip for r in rows if not r.status and r.ip}
    wanted_names = {r.lookup_name.lower() for r in rows if not r.status and r.lookup_name}
    hits_ip = {ip: [] for ip in wanted_ips}        # ip -> [(domain, entry, cluster entry)]
    hits_name = {nm: [] for nm in wanted_names}    # name.lower() -> [(domain, entry, cluster entry)]
    elsewhere, errors, scanned = [], [], []
    domains = [d for d in all_domains if d is None or d.lower() != 'global']
    if only_domains:
        keep = {d.lower() for d in only_domains}
        domains = [d for d in domains if d and d.lower() in keep]
    srv = ('Multi-Domain Server' + (f' {here}' if here else '')) if is_mds else 'single-domain server'
    logger.info('[resolve] Server: %s | Domains to scan: %s',
                srv, ', '.join(d or '(server)' for d in domains) or 'none')
    for d in domains:
        label = d or '(server)'
        if d in exclude_domains:
            logger.info('[resolve] Domain %-12s : skipped (exclude_domains)', label)
            continue
        mds = active.get(d)
        if is_mds and here and mds and mds != here:
            logger.warning('[resolve] Domain %-12s : active on %s, not this server (%s) -> run rename.py on %s',
                           label, mds, here, mds)
            elsewhere.append(f'{label}@{mds}')
            continue
        t_dom = time.time()
        try:
            entries = domain_entries(api.for_domain(d), label)
        except ApiError as e:
            logger.error('[resolve] Domain %-12s : ERROR %s', label, e)
            errors.append(f'{label}: {e}')
            continue
        scanned.append(label)
        clusters = {}
        for e in entries:
            if e.get('type') == 'CpmiGatewayCluster':
                for m in e.get('cluster-member-names', []):
                    clusters[m] = e
        matched_here = 0
        for e in entries:
            cluster = clusters.get(e.get('name')) if e.get('type') == 'cluster-member' else None
            ip = e.get('ipv4-address')
            if ip in hits_ip:
                hits_ip[ip].append((d, e, cluster))
                matched_here += 1
            nm = (e.get('name') or '').lower()
            if nm in hits_name:
                hits_name[nm].append((d, e, cluster))
                matched_here += 1
        logger.info('[resolve] Domain %-12s : %d object(s) scanned, %d match(es) (%.2fs)',
                    label, len(entries), matched_here, time.time() - t_dom)
    for r in rows:
        if r.status:
            logger.warning('[resolve] line %d (%s): already %s - %s', r.line, r.target_label, r.status, r.message)
            continue
        if r.lookup_name:
            found = hits_name.get(r.lookup_name.lower(), [])
            what = f'name "{r.lookup_name}"'
        else:
            found = hits_ip.get(r.ip, [])
            what = f'address {r.ip}'
        if not found:
            r.status = NOTFOUND
            r.message = f'no gateway, cluster member or cluster with {what}'
            if elsewhere:
                r.message += f' on this server (domains active on the other MDS: {", ".join(elsewhere)})'
            if errors:
                r.message += f' (domains that could not be read: {"; ".join(errors)})'
            logger.warning('[resolve] line %d (%s): NOT FOUND - %s', r.line, r.target_label, r.message)
            continue
        if len(found) > 1:
            r.status = INVALID
            r.message = (f'{what} belongs to several objects: '
                         + ', '.join(f'{e["name"]} ({d or "server"})' for d, e, _ in found))
            logger.warning('[resolve] line %d (%s): AMBIGUOUS - %s', r.line, r.target_label, r.message)
            continue
        d, entry, cluster = found[0]
        cma = ''
        if is_mds:
            by_mds = cmas.get(d, {})
            cma = by_mds.get(here) or by_mds.get(active.get(d)) or ''
        fill(r, d, cma, entry, cluster)
        if is_mds and not cma and not r.status:
            r.status, r.message = INVALID, f'no management server (CMA) address for domain {d}'
        pol = r.policy_package or '-'
        if r.threat_policy:
            pol += f' + TP:{r.threat_policy}'
        extra = f' | cluster={r.cluster}' if r.kind == MEMBER else ''
        note = f' | {r.status.upper()}: {r.message}' if r.status else ''
        logger.info('[resolve] line %d | %-15s -> %-14s %-18s -> %-18s | domain=%s | ver=%s | policy=%s%s%s',
                    r.line, r.ip or '-', r.kind, r.obj_name, r.sic_name,
                    r.domain or '(server)', r.version or '-', pol, extra, note)
    logger.info('[resolve] Done in %.2fs', time.time() - t_start)
    return Found(is_mds, here, elsewhere, errors, scanned)
