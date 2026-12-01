"""The rename procedure, one small function per step so the order and the commands are easy to follow and
adjust. The steps of one gateway, in order (apply mode; preview stops after step 1):

  0  resolve.resolve          which object owns the IP (not here: all rows at once)
  1  preflight                names, SIC healthy, cprid reaches the gateway, current hostname / policy / HA state
  2  set_hostname             Gaia hostname through cprid, while SIC still works
  3  rename_object            object name in the management database (members: rename_member_api / _dbedit)
  4  gateway_sic_reset        script on the gateway: cp_conf sic init norestart, CPD stop / start (detached)
  5  mgmt_reset_sic           reset-sic on the management side, then the one-time password (mgmt_set_otp)
  6  wait_gateway + verify   SIC communicating, sic-name CN, hostname, same policy still loaded
  6b renew_ike_cert          gateway / cluster object: the ICA IKE certificate with CN=<new name> VPN Certificate
  7  install                 install-policy: once per gateway, once per cluster after all its rows; then the new
                             IKE certificate is checked on the gateway / cluster members (check_ike_cert)

Cluster members go one at a time, STANDBY first, each verified before the next; a failure stops that
cluster. NEVER used: cpstop, cpstart, cprestart, cpconfig, fwm sic_reset, reboot.
"""
import hashlib
import os
import re
import shlex
import ssl
import subprocess
import tempfile
import time
from secrets import token_hex

import shell
from api import ApiError, task_messages
from config import (cert_wait, cmd_timeout, cpd_wait, ike_cert_cn, ike_cert_renew, install_attempts, install_timeout,
                    member_rename_method, otp_attempts, otp_retry_wait, page, sic_name_fix, sic_otp, sic_poll, sic_wait,
                    task_poll)
from funcs import Clock, dn_cn, dn_with_cn, duration, poll, safe
from gateway import BAD_POLICIES, CpridError, Gateway, sic_script
from log import logger, mask, register_secret, sub_section
from model import CLUSTER, GATEWAY, MEMBER, FAILED, LIMIT, NOCHANGE, PARTIAL, RENAMED, SKIPPED, WOULD

SIC_OK = 'communicating'
STATE_ORDER = {'STANDBY': 0, 'ACTIVE': 2}       # members go in this order; any other state in between


class StepError(Exception):
    """A step failed; `step` names it (the message of the row starts with it)."""

    def __init__(self, step, message):
        super().__init__(f'{step}: {message}')
        self.step = step


class Ctx:
    """What the steps need: the API, the run's switches and the settings (config.py unless overridden, as the
    tests do), the clock and the one-time password source (config sic_otp, or a random one per reset)."""

    def __init__(self, api, apply=False, install=True, outdir='', is_mds=False, clock=None, new_otp=None, **settings):
        self.api, self.apply, self.install, self.outdir, self.is_mds = api, apply, install, outdir, is_mds
        self.clock = clock or Clock()
        self.new_otp = new_otp or (lambda: sic_otp or token_hex(8))
        self.ica_dns = {}           # (domain, CA) -> the internal CA's DN
        defaults = dict(cert_wait=cert_wait, cmd_timeout=cmd_timeout, cpd_wait=cpd_wait, ike_cert_cn=ike_cert_cn,
                        ike_cert_renew=ike_cert_renew, install_attempts=install_attempts, install_timeout=install_timeout,
                        member_rename_method=member_rename_method, otp_attempts=otp_attempts,
                        otp_retry_wait=otp_retry_wait, sic_name_fix=sic_name_fix, sic_poll=sic_poll,
                        sic_wait=sic_wait, task_poll=task_poll)
        unknown = set(settings) - set(defaults)
        if unknown:
            raise TypeError(f'unknown setting(s): {", ".join(sorted(unknown))}')
        defaults.update(settings)
        self.__dict__.update(defaults)

    def reader(self, row):
        """Read-only API calls in the row's domain."""
        return self.api.for_domain(row.domain or None)

    def gateway(self, row):
        return Gateway(row.ip, row.cma_ip if self.is_mds else '', self.cmd_timeout)


def guard(step, func, *args):
    """func(*args), with any failure reported as a StepError of `step`."""
    try:
        return func(*args)
    except StepError:
        raise
    except (ApiError, CpridError, shell.ShellError) as e:
        raise StepError(step, mask(e))
    except subprocess.TimeoutExpired as e:
        raise StepError(step, f'timeout after {e.timeout}s')
    except OSError as e:
        raise StepError(step, mask(f'{type(e).__name__}: {e}'))


def sic_info(dom, name):
    """(SIC status, SIC DN) of an object from test-sic-status. The reply key is 'sic-status' (the
    documentation shows 'sic-status:' with a colon), so any key that starts with it is taken."""
    reply = dom.call('test-sic-status', {'name': name})
    status = next((str(v) for k, v in reply.items() if k.startswith('sic-status')), '')
    return status.lower(), reply.get('sic-name', '')


def ha_rank(row):
    """Order of a cluster's members: STANDBY first, ACTIVE last."""
    return STATE_ORDER.get(row.ha_state, 1)


def plan_text(row):
    """What apply would do to this row, in a sentence."""
    parts = []
    if row.needs_hostname:
        parts.append(f'set hostname {row.old_hostname} -> {row.gaia_name}')
    if row.needs_name:
        parts.append(f'rename object {row.old_name} -> {row.sic_name}')
    if row.needs_sic:
        parts.append(f'reset SIC (CN={dn_cn(row.old_sic_dn)} -> CN={row.sic_name})')
    for c in row.ike_certs:
        old, new = dn_cn(c['dn']), dn_cn(c['new_dn'])
        change = f'CN={old} -> CN={new}' if old != new else f'{c["dn"]} -> {c["new_dn"]}'
        parts.append(f'renew IKE certificate {c["name"]} ({change}, reaches the gateway with the policy install)')
    if row.kind == MEMBER and parts and row.ha_state:
        parts.append(f'member is {row.ha_state}')
    return '; '.join(parts)


# ---------------------------------------------------------------- 1 preflight
def preflight(ctx, row):
    """Read-only checks. Fills the row's current state; StepError when it must not be touched; status
    'no change' when hostname, object name and SIC CN already match."""
    dom = ctx.reader(row)
    guard('preflight', check_collision, dom, row)
    if row.kind != CLUSTER:
        guard('preflight', read_sic, dom, row)
        guard('preflight', read_gateway, ctx, row)
    if row.kind != MEMBER:
        read_ike_certs(ctx, dom, row)
    row.new_sic_dn = (dn_with_cn(row.old_sic_dn, row.sic_name) if row.needs_sic else row.old_sic_dn)
    if not row.changes:
        row.status, row.message = NOCHANGE, 'hostname, object name and SIC name already match'
    else:
        row.status, row.message = WOULD, plan_text(row)


def check_collision(dom, row):
    """No other object (a different uid) may already have the new object name."""
    if not row.needs_name:
        return
    reply = dom.call('show-objects', {'filter': row.sic_name, 'limit': page, 'details-level': 'standard'})
    clash = [o for o in reply.get('objects', [])
             if o.get('name', '').lower() == row.sic_name.lower() and o.get('uid') != row.uid]
    if clash:
        raise StepError('preflight', f'an object named "{clash[0]["name"]}" ({clash[0].get("type", "?")}) '
                                     f'already exists: cannot rename {row.obj_name} to {row.sic_name}')
    logger.info('[preflight]   name check   : "%s" -> "%s" (no collision)', row.obj_name, row.sic_name)


def read_sic(dom, row):
    """SIC must be healthy now: the whole procedure depends on it."""
    status, dn = sic_info(dom, row.obj_name)
    row.sic_status, row.old_sic_dn = status, dn
    logger.info('[preflight]   mgmt SIC     : status="%s" | DN="%s"', status or 'unknown', dn or '-')
    if status != SIC_OK:
        raise StepError('preflight', f'SIC with {row.obj_name} is "{status or "unknown"}", not communicating: '
                                     f'fix SIC before renaming')


def read_gateway(ctx, row):
    """Through cprid (one combined snapshot): hostname, SIC state, loaded policy, cluster state."""
    t0 = time.time()
    gw = ctx.gateway(row)
    host, state, fw_pol, (ha_mine, ha_states) = gw.snapshot()
    row.old_hostname = host
    if not row.old_hostname:
        raise StepError('preflight', f'cprid_util to {row.ip} returned no hostname')
    if 'established' not in state.lower():
        raise StepError('preflight', f'cp_conf sic state on {row.ip} says "{state or "nothing"}", '
                                     f'not Trust established')
    row.fw_policy = fw_pol
    row.ha_state = ha_mine
    if row.fw_policy.lower() in BAD_POLICIES or not row.fw_policy:
        row.note(f'the gateway has no policy loaded now ("{row.fw_policy or "nothing"}" in fw stat)')
    elif row.policy_package and row.fw_policy != row.policy_package:
        row.note(f'fw stat shows policy "{row.fw_policy}", the management database says "{row.policy_package}" '
                 f'is installed')
    if row.kind == MEMBER and not row.ha_state:
        row.note('cphaprob state shows no cluster state on this member')
    if row.kind == GATEWAY and row.ha_state:
        row.note(f'a cluster member ({row.ha_state}) with a simple-gateway object?')
    ha_info = f' | HA={row.ha_state} {ha_states}' if row.ha_state else ''
    logger.info('[preflight]   gw cprid     : hostname=%s | SIC="%s" | policy=%s%s (%.2fs)',
                row.old_hostname, state, row.fw_policy or '-', ha_info, time.time() - t0)


def cert_fp(pem):
    """A short fingerprint of a certificate as the API returns it (base64-certificate), to tell a new one from the old."""
    return hashlib.sha256(''.join((pem or '').split()).encode()).hexdigest()[:16] if pem else ''


SAN_TYPES = {'IP Address': 'ip address', 'DNS': 'fqdn', 'email': 'email'}     # decoder name -> API name-type


def cert_sans(pem):
    """[[name-type, value]] of a certificate's subjectAltName in the API's terms (alternate-names), from the PEM the
    API returns; None when it cannot be decoded. Uses the standard library's certificate decoder (ssl, as the
    test suite of Python does): no openssl process."""
    if not pem or 'BEGIN CERTIFICATE' not in pem:
        return None
    fd, path = tempfile.mkstemp(prefix='rename_', suffix='.pem')
    try:
        with os.fdopen(fd, 'w', newline='\n') as f:
            f.write(pem.replace('\r', ''))
        info = ssl._ssl._test_decode_cert(path)
    except Exception:
        return None
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    return [[SAN_TYPES[t], v] for t, v in info.get('subjectAltName', ()) if t in SAN_TYPES]


def ike_cn_shape(ctx, cn):
    """True when cn has the shape of an automatic IKE certificate CN (ike_cert_cn, '{name} VPN Certificate')."""
    pre, _, post = ctx.ike_cert_cn.partition('{name}')
    low = cn.lower()
    return len(cn) > len(pre) + len(post) and low.startswith(pre.lower()) and low.endswith(post.lower())


def ica_dn(ctx, dom, row, ca, dn):
    """The internal CA's own DN ('O=mgmt.example.com.5kq2xa'): show-generic-object of the CA (the internal-trusted-ca
    API object has no DN). Cached per domain. When it cannot be read, the part of the certificate's DN after its CN."""
    key = (row.domain, ca.get('uid') or ca.get('name'))
    if key not in ctx.ica_dns:
        try:
            ctx.ica_dns[key] = str(dom.call('show-generic-object', {'uid': ca['uid']}).get('dn') or '')
        except (ApiError, KeyError):
            ctx.ica_dns[key] = ''
    return ctx.ica_dns[key] or (dn.split(',', 1)[1].strip() if ',' in dn else '')


def read_ike_certs(ctx, dom, row):
    """The object's certificates (show simple-gateway / simple-cluster: vpn-settings.certificates). An ICA certificate
    (internal CA, kept on the management server) whose CN has the automatic shape and whose DN is not exactly
    CN=<ike_cert_cn of the new name>,<ICA DN> is replaced in apply (row.ike_certs); any other certificate whose CN
    does not name the new name only gets a warning. A read failure is a warning too: it never blocks the rename.
    Cluster members have no certificate of their own (the cluster object has it, lab), so this is not called for them."""
    cmd = 'show-simple-cluster' if row.kind == CLUSTER else 'show-simple-gateway'
    try:
        reply = dom.call(cmd, {'name': row.obj_name})
    except ApiError as e:
        row.note(f'could not read the IKE certificates of {row.obj_name}: {mask(e)}')
        return
    if row.kind == CLUSTER:
        row.cert_check_ips = [m['ip-address'] for m in reply.get('cluster-members') or [] if m.get('ip-address')]
    else:
        row.cert_check_ips = [row.ip]
    want = ctx.ike_cert_cn.format(name=row.sic_name)
    for c in (reply.get('vpn-settings') or {}).get('certificates') or []:
        name, dn = c.get('name', ''), c.get('distinguished-name', '')
        ca = c.get('certificate-authority') or {}
        if not (ca.get('type') == 'internal-trusted-ca' and 'management' in str(c.get('stored-at', '')).lower()):
            if dn_cn(dn) != want:
                row.note(f'certificate {name} ({dn}) is from {ca.get("name") or "an external CA"}: not renewed by '
                         f'this tool; replace it by hand if its DN must name {row.sic_name}')
            continue
        base = ica_dn(ctx, dom, row, ca, dn)
        expected = f'CN={want},{base}' if base else f'CN={want}'
        if dn == expected:
            logger.info('[preflight]   IKE cert     : %s OK (already "%s", status=%s)', name, dn, c.get('status'))
            if str(c.get('status', '')).lower() != 'signed':
                row.note(f'certificate {name} ({dn}) has status "{c.get("status")}", not signed: check it in SmartConsole')
        elif not ike_cn_shape(ctx, dn_cn(dn)):
            row.note(f'ICA certificate {name} ({dn}) has a custom CN: not renewed by this tool')
        elif not ctx.ike_cert_renew:
            row.note(f'IKE certificate {name} is {dn} (ike_cert_renew is off): it should be {expected}')
        else:
            # the API adds the ICA's DN to the one it is given (lab): the add sends the CN only. Alternate names: those
            # of the old certificate; the object's IP when it had none or cannot be read (an API-added certificate has
            # none unless they are given; SmartConsole's has the object's IP, lab)
            sans = cert_sans(c.get('base64-certificate')) or [['ip address', row.ip]]
            row.ike_certs.append({'name': name, 'dn': dn, 'new_dn': expected, 'add_dn': f'CN={want}',
                                  'ca': ca.get('uid') or ca.get('name') or 'internal_ca',
                                  'sans': sans,
                                  'fp': cert_fp(c.get('base64-certificate'))})
            logger.info('[preflight]   IKE cert     : %s will renew "%s" -> "%s" (SANs: %s)',
                        name, dn, expected, ', '.join(f'{t}:{v}' for t, v in sans))


# ---------------------------------------------------------------- 2 hostname
def set_hostname(ctx, row, gw):
    """Gaia hostname through cprid, verified with `hostname`."""
    t0 = time.time()
    logger.info('[hostname]  %s: setting Gaia hostname "%s" -> "%s"', row.ip, row.old_hostname, row.gaia_name)
    out = gw.set_hostname(row.gaia_name, row.old_hostname)
    now = gw.hostname()
    if now != row.gaia_name:
        raise StepError('hostname', f'hostname is "{now}" after set hostname (clish: {out.strip()[:200] or "no output"})')
    row.step('hostname', f'{row.old_hostname} -> {row.gaia_name}')
    logger.info('[hostname]  %s: verified "%s" -> "%s" (%.1fs)', row.ip, row.old_hostname, now, time.time() - t0)


# ---------------------------------------------------------------- 3 object name
def rename_object(ctx, row):
    """The object name in the management database (and published). The API refuses a rename with the warning
    "Changing the name will require manually regenerating a new certificate" (lab finding): that is what the
    SIC reset does next, so the call passes ignore-warnings. A gateway and a cluster are renamed
    with new-name; a cluster member through the cluster object (method in config: member_rename_method)."""
    t0 = time.time()
    old, new = row.obj_name, row.sic_name
    logger.info('[rename]    %s: renaming %s object "%s" -> "%s" in %s',
                row.ip, row.kind, old, new, row.domain or '(server)')
    if row.kind == MEMBER and ctx.member_rename_method == 'dbedit':
        rename_member_dbedit(ctx, row)
    else:
        with ctx.api.writer(row.domain or None, f'rename {old} to {new}') as s:
            if row.kind == GATEWAY:
                s.call('set-simple-gateway', {'name': old, 'new-name': new, 'ignore-warnings': True})
            elif row.kind == CLUSTER:
                s.call('set-simple-cluster', {'name': old, 'new-name': new, 'ignore-warnings': True})
            else:
                rename_member_api(s, row)
            s.publish()
    row.obj_name = new
    row.step('rename', f'object {old} -> {new}')
    logger.info('[rename]    %s: object "%s" -> "%s" published (%.1fs)', row.ip, old, new, time.time() - t0)


def rename_member_api(session, row):
    """set simple-cluster name <cluster> members.update.1.name <old> members.update.1.new-name <new>.
    ClusterMemberRequest.new-name is in the R81.20 / R82.10 API documentation (v1.6 and later); confirmed on
    R82.10. If it does not work, member_rename_method = 'dbedit' uses rename_member_dbedit."""
    session.call('set-simple-cluster', {'name': row.cluster, 'members.update.1.name': row.obj_name,
                                        'members.update.1.new-name': row.sic_name,
                                        'ignore-warnings': True})


def rename_member_dbedit(ctx, row):
    """The legacy method, kept as a fallback: dbedit on the CMA renames the member
    object directly in the database (rename network_objects <old> <new>). No API session is used and
    dbedit writes without the API's validation: only for when the API form is refused."""
    dbedit_check(row.obj_name, row.sic_name)
    run_dbedit(ctx, row, f'rename network_objects {row.obj_name} {row.sic_name}\nquit -update_all\n',
               f'dbedit_rename_{safe(row.obj_name)}.txt')


DBEDIT_TOKEN = re.compile(r'[A-Za-z0-9=,._-]+')


def dbedit_check(*values):
    """dbedit takes whitespace separated words and quoted strings: only plain names / DNs are written into
    its command file (a name from the database with a space or quote would change the command)."""
    for v in values:
        if not DBEDIT_TOKEN.fullmatch(v or ''):
            raise StepError('dbedit', f'"{v}" has characters that are not safe in a dbedit command: do it by hand')


def run_dbedit(ctx, row, text, saved_as):
    """dbedit -local -f <file> in the domain's context (mdsenv on an MDS). The commands are also saved in
    output/ (they hold no password)."""
    if ctx.outdir:
        with open(os.path.join(ctx.outdir, saved_as), 'w', newline='\n') as f:
            f.write(text)
    fd, path = tempfile.mkstemp(prefix='rename_', suffix='.dbedit')
    try:
        with os.fdopen(fd, 'w', newline='\n') as f:
            f.write(text)
        # never run dbedit when mdsenv failed: it would then work on the wrong (MDS level) database
        prefix = f'mdsenv {shlex.quote(row.cma_ip)} || exit 1\n' if ctx.is_mds and row.cma_ip else ''
        out = shell.runcmd(f'{prefix}dbedit -local -f {path}', timeout=ctx.cmd_timeout)
        logger.info('[dbedit] %s: %s', row.obj_name, ' '.join(out.split())[:200])
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


# ---------------------------------------------------------------- 4 / 5 SIC
def sic_cycle(ctx, row, gw):
    """One full SIC reset (sk86521): gateway side, management side, wait until trust is back. Returns the
    object's SIC DN."""
    otp = register_secret(ctx.new_otp())
    guard('sic', gateway_sic_reset, ctx, row, gw, otp)
    reset_started = ctx.clock.now()
    guard('sic', mgmt_reset_sic, ctx, row)
    guard('sic', mgmt_set_otp, ctx, row, otp, reset_started)
    return guard('verify', wait_sic, ctx, row)


def gateway_sic_reset(ctx, row, gw, otp):
    """Through cprid, while the old SIC still works: private directory, the script (0700), started
    detached. The directory stays until the run has verified SIC (finish_gateway)."""
    t0 = time.time()
    state = gw.sic_state()
    if 'established' not in state.lower():
        raise StepError('sic', f'SIC to {row.ip} is gone before its reset ("{state}"): cprid cannot be used')
    row.otp_dir = gw.make_dir()
    gw.put_script(f'{row.otp_dir}/reset.sh', sic_script(f'{row.otp_dir}/status', otp))
    gw.start_detached(f'{row.otp_dir}/reset.sh')
    row.step('sic', f'gateway: cp_conf sic init norestart, CPD restarted (script in {row.otp_dir}, detached)')
    logger.info('[sic]       %s: gateway detached reset started (sk86521 CPD-only, dir=%s, %.1fs)',
                row.ip, row.otp_dir, time.time() - t0)


def mgmt_reset_sic(ctx, row):
    """reset-sic on the management side (R81.20+; a task), published."""
    t0 = time.time()
    logger.info('[sic]       %s: mgmt reset-sic "%s" + publish ...', row.ip, row.obj_name)
    with ctx.api.writer(row.domain or None, f'reset-sic {row.obj_name}') as s:
        reply = s.call('reset-sic', {'name': row.obj_name})
        for task in s.task_result(reply, ctx.install_timeout, ctx.task_poll, ctx.clock):
            if task.get('status') not in ('succeeded', None):
                raise StepError('sic', f'reset-sic {task.get("status")} for {row.obj_name}')
        s.publish()
    row.step('sic', f'management: reset-sic {row.obj_name}')
    logger.info('[sic]       %s: mgmt reset-sic "%s" published (%.1fs)', row.ip, row.obj_name, time.time() - t0)


def mgmt_set_otp(ctx, row, otp, reset_started=None):
    """set ... one-time-password (gateway: set simple-gateway; member: set simple-cluster members.update),
    published. CPD on the gateway needs a moment: wait the remaining part of cpd_wait since the gateway
    reset started, and retry a refused set."""
    if reset_started is not None:
        elapsed = max(0.0, ctx.clock.now() - reset_started)
        wait = max(0.0, ctx.cpd_wait - elapsed)
    else:
        elapsed = 0.0
        wait = ctx.cpd_wait
    if wait > 0:
        logger.info('[sic]       %s: waiting %.1fs for CPD restart (%.1fs already elapsed of %ss cpd_wait)',
                    row.ip, wait, elapsed, ctx.cpd_wait)
        ctx.clock.sleep(wait)
    elif ctx.cpd_wait > 0:
        logger.info('[sic]       %s: CPD wait already satisfied (%.1fs elapsed >= %ss)',
                    row.ip, elapsed, ctx.cpd_wait)
    last = None
    for attempt in range(1, ctx.otp_attempts + 1):
        t0 = time.time()
        try:
            logger.info('[sic]       %s: setting one-time password for "%s" + publish (attempt %s/%s) ...',
                        row.ip, row.obj_name, attempt, ctx.otp_attempts)
            with ctx.api.writer(row.domain or None, f'sic {row.obj_name}') as s:
                if row.kind == MEMBER:
                    # ignore-warnings: lab, a host object with the cluster's VIP makes every edit of the cluster
                    # fail with "Multiple objects have the same IP address" otherwise
                    s.call('set-simple-cluster', {'name': row.cluster, 'members.update.1.name': row.obj_name,
                                                  'members.update.1.one-time-password': otp,
                                                  'ignore-warnings': True})
                else:
                    s.call('set-simple-gateway', {'name': row.obj_name, 'one-time-password': otp,
                                                  'ignore-warnings': True})
                s.publish()
            row.step('sic', f'management: one-time password set for {row.obj_name}')
            logger.info('[sic]       %s: one-time password accepted & published on attempt %s (%.1fs)',
                        row.ip, attempt, time.time() - t0)
            return
        except ApiError as e:
            last = e
            logger.warning('[sic]       %s: one-time password refused (attempt %s/%s, %.1fs): %s',
                           row.ip, attempt, ctx.otp_attempts, time.time() - t0, mask(e))
            if attempt < ctx.otp_attempts:
                logger.info('[sic]       %s: retrying one-time password in %ss ...', row.ip, ctx.otp_retry_wait)
                ctx.clock.sleep(ctx.otp_retry_wait)
    raise StepError('sic', f'the one-time password was refused {ctx.otp_attempts} times: {mask(last)}')


def fix_sic_name(ctx, row, dn):
    """Not exercised in testing (the DN always followed the rename). If the object's sic-name still names the
    old CN after trust was re-established, rewrite it the legacy way:  modify network_objects <obj> sic_name "<DN>"
    (dbedit -local on the CMA). The gateway's certificate still has the old DN, so the caller runs the SIC
    reset once more to get a certificate with the new one. Only used when config sic_name_fix is True."""
    new_dn = dn_with_cn(dn, row.sic_name)
    dbedit_check(row.obj_name, new_dn)
    run_dbedit(ctx, row, f'modify network_objects {row.obj_name} sic_name "{new_dn}"\nquit -update_all\n',
               f'dbedit_sic_name_{safe(row.obj_name)}.txt')
    row.step('sic-name', f'dbedit: sic_name {dn} -> {new_dn}')
    logger.warning('[sic] %s: sic-name was %s, rewritten to %s with dbedit', row.ip, dn, new_dn)


# ---------------------------------------------------------------- 6 verify
def wait_sic(ctx, row):
    """Poll test-sic-status until communicating (sic_wait seconds in all); returns the SIC DN."""
    t0 = time.time()
    dom = ctx.reader(row)
    seen = {'polls': 0}
    logger.info('[verify]    %s: polling test-sic-status for "%s" (timeout %ss, every %ss) ...',
                row.ip, row.obj_name, ctx.sic_wait, ctx.sic_poll)

    def check():
        seen['polls'] += 1
        try:
            seen['status'], seen['dn'] = sic_info(dom, row.obj_name)
        except ApiError as e:
            seen['status'], seen['dn'] = f'error: {mask(e)}', ''
        return seen['status'] == SIC_OK

    if not poll(check, ctx.sic_wait, ctx.sic_poll, ctx.clock):
        row.sic_status = seen.get('status', '')
        raise StepError('verify', f'SIC with {row.obj_name} is "{row.sic_status}" {ctx.sic_wait}s after the '
                                  f'one-time password was set')
    row.sic_status = seen['status']
    logger.info('[verify]    %s: SIC communicating after %d poll(s) (%.1fs) | DN="%s"',
                row.ip, seen['polls'], time.time() - t0, seen['dn'])
    return seen['dn']


def wait_gateway(ctx, row, gw):
    """cprid works again once the gateway trusts the management server: wait for cp_conf sic state."""
    t0 = time.time()
    polls = [0]

    def check():
        polls[0] += 1
        try:
            return 'established' in gw.sic_state().lower()
        except CpridError:
            return False

    if not poll(check, ctx.sic_wait, ctx.sic_poll, ctx.clock):
        raise StepError('verify', f'cprid_util to {row.ip} does not answer / SIC state is not Trust established '
                                  f'{ctx.sic_wait}s after the SIC reset')
    logger.info('[verify]    %s: gateway cprid reachable & Trust established after %d poll(s) (%.1fs)',
                row.ip, polls[0], time.time() - t0)


def finish_gateway(ctx, row, gw):
    """Read the script's status file for the log, then remove the private directory."""
    if not row.otp_dir:
        return
    try:
        status = gw.read_file(f'{row.otp_dir}/status')
        logger.info('[sic]       %s: gateway script log: %s',
                    row.ip, ' | '.join(x.strip() for x in status.splitlines() if x.strip()))
        gw.remove_dir(row.otp_dir)
        row.otp_dir = ''
    except CpridError as e:
        row.note(f'could not remove {row.otp_dir} on the gateway: {mask(e)}')


def verify(ctx, row, gw, dn):
    """After the SIC reset: the DN's CN is the new name, hostname is the new one, the same policy is still
    loaded (a changed policy is a loud failure: InitialPolicy / defaultfilter means no protection)."""
    row.new_sic_dn = dn
    if dn_cn(dn) != row.sic_name:
        raise StepError('verify', f'the SIC DN is "{dn}", its CN is not {row.sic_name}')
    guard('verify', wait_gateway, ctx, row, gw)
    guard('verify', finish_gateway, ctx, row, gw)
    verify_gateway(ctx, row, gw)


def verify_gateway(ctx, row, gw):
    """hostname, SIC state, loaded policy and (for cluster members) HA health via one cprid snapshot."""
    t0 = time.time()
    host, state, now, (ha_mine, ha_states) = gw.snapshot()
    if host != row.gaia_name:
        raise StepError('verify', f'hostname is "{host}", expected {row.gaia_name}')
    if 'established' not in state.lower():
        raise StepError('verify', f'cp_conf sic state says "{state}", not Trust established')
    if row.fw_policy and now != row.fw_policy:
        raise StepError('verify', f'*** POLICY CHANGED on {row.ip}: fw stat showed "{row.fw_policy}" before and '
                                  f'shows "{now or "nothing"}" now ("InitialPolicy" / "defaultfilter" = the gateway '
                                  f'is not enforcing its policy): install the policy at once')
    if now.lower() in BAD_POLICIES:
        raise StepError('verify', f'*** the gateway {row.ip} shows policy "{now}": install the policy at once')
    if row.kind == MEMBER:
        if cluster_healthy(ha_mine, ha_states):
            row.step('cluster', f'cluster healthy: this member {ha_mine}, members {ha_states}')
            logger.info('[verify]    %s: cluster healthy: this=%s, members=%s', row.ip, ha_mine, ha_states)
        else:
            guard('verify', wait_cluster, ctx, row, gw)
    logger.info('[verify]    %s: OK | hostname=%s | SIC="%s" | policy=%s | DN="%s" (%.1fs)',
                row.ip, host, state, now, row.new_sic_dn, time.time() - t0)


def cluster_healthy(mine, states):
    """One ACTIVE, the rest STANDBY, nobody DOWN / in any other state, and this member is one of them."""
    return (mine in ('ACTIVE', 'STANDBY') and states.count('ACTIVE') == 1
            and all(s in ('ACTIVE', 'STANDBY') for s in states) and len(states) >= 2)


def wait_cluster(ctx, row, gw):
    """A member is only done when the cluster is healthy again (cphaprob state, read on the member): the
    next member is not touched before that."""
    t0 = time.time()
    seen = {'polls': 0}
    logger.info('[verify]    %s: polling cphaprob state until cluster is healthy (timeout %ss, every %ss) ...',
                row.ip, ctx.sic_wait, ctx.sic_poll)

    def check():
        seen['polls'] += 1
        try:
            seen['mine'], seen['states'] = gw.ha()
        except CpridError:
            seen['mine'], seen['states'] = '', []
        return cluster_healthy(seen['mine'], seen['states'])

    if not poll(check, ctx.sic_wait, ctx.sic_poll, ctx.clock):
        raise StepError('verify', f'cluster is not healthy after the SIC reset of {row.ip}: this member '
                                  f'"{seen.get("mine") or "?"}", members {seen.get("states")}')
    row.step('cluster', f'cluster healthy: this member {seen["mine"]}, members {seen["states"]}')
    logger.info('[verify]    %s: cluster healthy after %d poll(s) (%.1fs): this=%s, members=%s',
                row.ip, seen['polls'], time.time() - t0, seen['mine'], seen['states'])


# ---------------------------------------------------------------- 6b IKE certificate
def renew_ike_cert(ctx, row):
    """Replace each ICA certificate of the object with one for the new DN (CN=<new name> VPN Certificate), same name
    (references such as the remote access gateway-authentication-certificate stay), through the API:
    set simple-gateway / simple-cluster vpn-settings.certificates.remove <name> and .add (certificate-authority,
    stored-at, enrollment.enrollment-settings.distinguished-name = CN=... only: the API appends the ICA's DN, lab),
    with ignore-warnings ("The removal of the certificate is irreversible"). The documented `renew` action (and
    SmartConsole's Renew) keeps the old DN (lab).
    The ICA issues the new certificate at the add call (fwm gen-pki-cert-req). Removing a certificate from the object
    does not revoke it in the ICA (lab). With the same CN ignoring case (GW1 -> gw1, or the same CN with another O=
    part) two things refuse the add (lab): FWM while the object still has that certificate ("Certificate with same
    DN already exists"), and the ICA while a certificate with the same DN in other letter case is valid ("Certificate
    with a different letters' case exists. See sk172610." in fwm.elg). Then the removal is published first, the
    removed certificate is revoked in the ICA (revoke_old_cert), and the add follows in a session of its own. With a
    different CN, remove and add go in one session and nothing is revoked. The gateway gets the new certificate only
    with the policy install that follows."""
    cmd = 'set-simple-cluster' if row.kind == CLUSTER else 'set-simple-gateway'
    todo = [c for c in row.ike_certs if c['dn'] != c['new_dn']]

    def remove(s, c):
        s.call(cmd, {'name': row.obj_name, 'vpn-settings.certificates.remove': c['name'], 'ignore-warnings': True})

    def add(s, c):
        body = {'name': row.obj_name, 'vpn-settings.certificates.add.name': c['name'],
                'vpn-settings.certificates.add.certificate-authority': c['ca'],
                'vpn-settings.certificates.add.stored-at': 'management server',
                'vpn-settings.certificates.add.enrollment.enrollment-settings.distinguished-name': c['add_dn']}
        for i, (typ, value) in enumerate(c['sans'], 1):
            body[f'vpn-settings.certificates.add.enrollment.enrollment-settings.alternate-names.{i}.name-type'] = typ
            body[f'vpn-settings.certificates.add.enrollment.enrollment-settings.alternate-names.{i}.value'] = value
        body['ignore-warnings'] = True
        try:
            s.call(cmd, body)
        except ApiError as e:
            raise StepError('cert', f'{mask(e)} (the ICA refused {c["new_dn"]}: is a certificate with this DN in other '
                                    f'letter case still valid? cpca_client lscert -kind IKE -stat Valid in the domain, '
                                    f'sk172610; the reason is in $FWDIR/log/fwm.elg of the domain)')

    for c in todo:
        t0 = time.time()
        what = f'IKE certificate {c["name"]} {row.obj_name}'
        same_cn_case = dn_cn(c['dn']).lower() == dn_cn(c['new_dn']).lower()
        logger.info('[cert]      %s: renewing %s (%s): "%s" -> "%s"',
                    row.ip, c['name'], 'two-session + ICA revoke (case change)' if same_cn_case else 'one-session replace',
                    c['dn'], c['new_dn'])
        if not same_cn_case:
            with ctx.api.writer(row.domain or None, f'replace {what}') as s:
                remove(s, c)
                add(s, c)
                s.publish()
        else:
            with ctx.api.writer(row.domain or None, f'remove {what} (same CN ignoring case)') as s:
                remove(s, c)
                s.publish()
            row.step('cert', f'IKE certificate {c["name"]} {c["dn"]} removed (published first: same CN ignoring case)')
            logger.info('[cert]      %s: removed "%s" and published (%.1fs)', row.ip, c['dn'], time.time() - t0)
            try:
                guard('cert', revoke_old_cert, ctx, row, c)
                with ctx.api.writer(row.domain or None, f'add {what}') as s:
                    add(s, c)
                    s.publish()
            except StepError:
                # a re-run cannot help: the object has no such certificate any more
                row.note(f'{row.obj_name} has NO certificate {c["name"]} now (removed and published): add it again '
                         f'(SmartConsole: IPsec VPN > Repository of Certificates > Add, CA internal_ca; or set '
                         f'{cmd.replace("-", " ", 1)} vpn-settings.certificates.add with DN {c["add_dn"]}), then install '
                         f'the policy; the gateway keeps its old certificate until then')
                raise
        row.step('cert', f'IKE certificate {c["name"]}: {c["dn"]} -> {c["new_dn"]} (published)')
        logger.info('[cert]      %s: "%s" -> "%s" published (%.1fs)', row.ip, c['dn'], c['new_dn'], time.time() - t0)
    guard('cert', wait_ike_cert, ctx, row, todo)


LSCERT_RE = re.compile(r'Subject = (.+?)[ \t]*\r?\n\s*Status = (\w+)\s+Kind = (\w+)\s+Serial = (\d+)')


def parse_lscert(out):
    """[(subject, status, kind, serial)] from cpca_client lscert."""
    return [(m.group(1).strip(), m.group(2), m.group(3), m.group(4)) for m in LSCERT_RE.finditer(out)]


def revoke_old_cert(ctx, row, c):
    """Revoke, in the domain's ICA, the valid IKE certificate(s) with the DN of the certificate just removed from the
    object (compared ignoring case, as the ICA does): only for a same-CN change, where the ICA refuses the new one
    otherwise (sk172610). cpca_client in the domain's context (mdsenv <CMA> on an MDS); it prints to stderr (lab)."""
    prefix = f'mdsenv {shlex.quote(row.cma_ip)} || exit 1\n' if ctx.is_mds and row.cma_ip else ''
    certs = parse_lscert(shell.runcmd(f'{prefix}cpca_client lscert -kind IKE -stat Valid 2>&1', timeout=ctx.cmd_timeout))
    for subject, status, kind, serial in certs:
        if status != 'Valid' or kind != 'IKE' or subject.lower() != c['dn'].lower():
            continue
        out = shell.runcmd(f'{prefix}cpca_client revoke_cert -s {serial} 2>&1', timeout=ctx.cmd_timeout, check=False)
        if 'revoked successfully' not in out:
            raise StepError('cert', f'cpca_client revoke_cert -s {serial} ({subject}): {" ".join(out.split())[:200]}')
        row.step('cert', f'ICA: revoked {subject} (serial {serial}): the new DN has the same CN ignoring case (sk172610)')
        logger.info('[cert] %s: ICA revoked %s serial %s', row.ip, subject, serial)


def wait_ike_cert(ctx, row, todo):
    """The ICA issued it: the object's certificate has the new DN, status signed, and is not the old certificate."""
    dom = ctx.reader(row)
    cmd = 'show-simple-cluster' if row.kind == CLUSTER else 'show-simple-gateway'
    seen = {}

    def check():
        try:
            reply = dom.call(cmd, {'name': row.obj_name})
        except ApiError as e:
            seen['error'] = mask(e)
            return False
        certs = {c.get('name'): c for c in (reply.get('vpn-settings') or {}).get('certificates') or []}
        for c in todo:
            now = certs.get(c['name']) or {}
            seen[c['name']] = f'{now.get("distinguished-name")} ({now.get("status")})'
            if (now.get('distinguished-name') != c['new_dn'] or str(now.get('status', '')).lower() != 'signed'
                    or (c['fp'] and cert_fp(now.get('base64-certificate')) == c['fp'])):
                return False
            sans = cert_sans(now.get('base64-certificate'))
            if sans is not None and any(list(x) not in sans for x in c['sans']):
                seen[c['name']] += f' alternate names {sans}, expected {c["sans"]}'
                return False
        return True

    if not poll(check, ctx.cert_wait, ctx.sic_poll, ctx.clock):
        raise StepError('cert', f'the ICA has not issued the renewed certificate {ctx.cert_wait}s after the publish: {seen}')
    logger.info('[cert]      %s: ICA verified signed cert(s): %s', row.ip, ', '.join(c['new_dn'] for c in todo))


def check_ike_cert(ctx, row):
    """After the policy install: the policy on the gateway (each member of a cluster) carries the new certificate."""
    t0 = time.time()
    renewed = [c['new_dn'] for c in row.ike_certs if c['dn'] != c['new_dn']]
    if not row.cert_check_ips:
        row.note('the new IKE certificate was not checked on the gateways (no member addresses known)')
        return
    for ip in row.cert_check_ips:
        dns = Gateway(ip, row.cma_ip if ctx.is_mds else '', ctx.cmd_timeout).cert_dns()
        missing = [dn for dn in renewed if dn not in dns]
        if missing:
            raise StepError('cert', f'policy installed, but {ip} does not have the new IKE certificate {missing[0]} '
                                    f'(it has: {"; ".join(dns) or "none"})')
    row.step('cert', f'new IKE certificate on {", ".join(row.cert_check_ips)}')
    logger.info('[cert]      %s: verified installed IKE cert in myself_objects.C on %s (%.1fs)',
                row.ip, ', '.join(row.cert_check_ips), time.time() - t0)


# ---------------------------------------------------------------- one row
def run_row(ctx, row):
    """Steps 2-6 for one row (a StepError ends it; what was done before it stays in row.steps)."""
    gw = ctx.gateway(row) if row.kind != CLUSTER else None
    if row.needs_hostname:
        guard('hostname', set_hostname, ctx, row, gw)
    if row.needs_name:
        guard('rename', rename_object, ctx, row)
    if row.needs_sic:
        dn = sic_cycle(ctx, row, gw)
        if dn_cn(dn) != row.sic_name:
            if not ctx.sic_name_fix:
                raise StepError('verify', f'the SIC DN is "{dn}": its CN is not {row.sic_name} '
                                          f'(sic_name_fix is off)')
            guard('sic-name', fix_sic_name, ctx, row, dn)
            guard('verify', wait_gateway, ctx, row, gw)
            guard('verify', finish_gateway, ctx, row, gw)
            dn = sic_cycle(ctx, row, gw)
        guard('verify', verify, ctx, row, gw, dn)
    elif gw:
        guard('verify', verify_gateway, ctx, row, gw)
    if row.needs_cert:
        guard('cert', renew_ike_cert, ctx, row)
    row.status = RENAMED
    row.message = ('; '.join(s['what'] for s in row.steps if s['step'] in ('hostname', 'rename', 'cert'))
                   or 'SIC re-established')


# ---------------------------------------------------------------- 7 policy
def install_policy(ctx, rows, target):
    """install-policy of the installed package on the gateway / cluster `target`, to completion. Access policy
    first (with threat-prevention explicitly False, because Check Point defaults threat-prevention to True when
    omitted), then (when the package has one) the threat prevention policy as a second install: lab, R82.10, a
    single install of both failed on the threat part ("Identity Awareness changes were detected in the Threat
    Prevention Rule Base. Access Policy installation is required") after the access part had succeeded."""
    first = next(r for r in rows if r.policy_package)
    base = {'policy-package': first.policy_package, 'targets.1': target}
    stages = [('access', dict(base, access=True, **{'threat-prevention': False}))]
    if first.threat_policy:
        stages.append(('threat-prevention', dict(base, access=False, **{'threat-prevention': True})))
    for stage_name, body in stages:
        for attempt in range(1, max(1, ctx.install_attempts) + 1):
            t0 = time.time()
            logger.info('[policy]    %s: installing %s policy "%s" (attempt %s/%s) ...',
                        target, stage_name, first.policy_package, attempt, max(1, ctx.install_attempts))
            try:
                with ctx.api.writer(first.domain or None, f'install {first.policy_package} ({stage_name}) on {target}') as s:
                    reply = s.call('install-policy', body)
                    tasks = s.task_result(reply, ctx.install_timeout, ctx.task_poll, ctx.clock)
                bad = [t for t in tasks if t.get('status') != 'succeeded']
                if bad:
                    raise StepError('policy', f'install-policy {bad[0].get("status")}: {task_messages(bad[0])}')
                logger.info('[policy]    %s: %s policy "%s" succeeded on attempt %s (%.1fs)',
                            target, stage_name, first.policy_package, attempt, time.time() - t0)
                break
            except (ApiError, StepError) as e:
                if attempt >= max(1, ctx.install_attempts):
                    raise
                logger.warning('[policy]    %s: %s install attempt %s/%s failed (%.1fs), retrying: %s',
                               target, stage_name, attempt, ctx.install_attempts, time.time() - t0, mask(e))
    return first.policy_package


def install(ctx, rows, changed):
    """Policy install after a unit's rows are done: once per gateway / cluster."""
    t0 = time.time()
    if not ctx.install:
        result = 'skipped (--no-install)'
    elif not any(r.policy_package for r in changed):
        result = 'skipped: no installed access policy package to reinstall'
    else:
        target = next((r.obj_name for r in rows if r.kind == CLUSTER), None) or changed[0].cluster or changed[0].obj_name
        try:
            pkg = guard('policy', install_policy, ctx, rows, target)
            result = f'succeeded ({pkg} on {target})'
        except StepError as e:
            result = f'failed: {e}'
            for r in changed:
                r.status = PARTIAL
                r.message = f'renamed, but the policy install failed: {e}'
            logger.error('[policy]    %s: FAILED after %.1fs: %s', target, time.time() - t0, e)
    for r in changed:
        r.policy_install = result
    logger.info('[policy]    Result: %s (%.1fs)', result, time.time() - t0)
    for r in changed:
        if not any(s['step'] == 'cert' for s in r.steps):
            continue
        if result.startswith('succeeded'):
            try:
                guard('cert', check_ike_cert, ctx, r)
            except StepError as e:
                r.status, r.message = PARTIAL, str(e)
                logger.error('[cert]      %s: %s', r.ip, e)
        else:
            r.note('the renewed IKE certificate reaches the gateway only with a policy install: install the policy')


# ---------------------------------------------------------------- units: what is done together
def build_units(rows):
    """Rows grouped for processing: a gateway alone; a cluster's member rows (STANDBY first, ACTIVE last)
    and its cluster row (last) together, so the policy goes on once. Rows with a problem are left out."""
    units, clusters = [], {}
    for r in rows:
        if r.status not in (WOULD, NOCHANGE):
            continue
        if r.kind in (MEMBER, CLUSTER):
            key = (r.domain, r.cluster)
            if key not in clusters:
                clusters[key] = []
                units.append(clusters[key])
            clusters[key].append(r)
        else:
            units.append([r])
    for u in units:
        u.sort(key=lambda r: (r.kind == CLUSTER, ha_rank(r)))
    return units


def apply_limit(rows, limit):
    """-l: only the first `limit` rows that change anything are done; the others are marked."""
    if not limit:
        return
    taken = 0
    for r in rows:
        if r.status == WOULD:
            if taken >= limit:
                r.status, r.message = LIMIT, f'over the -l {limit} limit for this run'
            else:
                taken += 1


def process_unit(ctx, rows, unit_index=None, unit_total=None):
    """Apply one unit: rows in order, stop at the first failure, then the policy once."""
    if not ctx.apply:
        raise RuntimeError('process_unit called without --apply: refusing to change anything')
    todo = [r for r in rows if r.status == WOULD]
    if not todo:
        return
    unit_name = rows[0].cluster or rows[0].obj_name
    unit_kind = 'cluster' if rows[0].cluster else 'gateway'
    prefix = f'Unit {unit_index}/{unit_total}: ' if unit_index and unit_total else ''
    sub_section(f'{prefix}{unit_kind} {unit_name} ({len(todo)} row(s) to change)')
    t_unit = time.time()
    changed, failed = [], None
    for idx, r in enumerate(rows, 1):
        if r.status != WOULD:
            continue
        if failed:
            r.status = SKIPPED
            r.message = f'not touched: {failed.sic_name} failed first and this cluster is left alone'
            logger.warning('[skip]      %s %s: %s', r.ip, r.obj_name, r.message)
            continue
        start = time.time()
        ha_tag = f' [{r.ha_state}]' if r.ha_state else ''
        logger.info('[%s] %s "%s" -> "%s"%s | plan: %s',
                    r.kind.split()[-1].ljust(9), r.ip, r.obj_name, r.sic_name, ha_tag, plan_text(r))
        try:
            run_row(ctx, r)
            changed.append(r)
            r.seconds = time.time() - start
            logger.info('[done]      %s "%s" -> "%s" [%s] in %s',
                        r.ip, r.old_name, r.sic_name, r.status, duration(r.seconds))
        except StepError as e:
            r.seconds = time.time() - start
            fail_row(r, str(e))
            failed = r
        except Exception as e:
            r.seconds = time.time() - start
            logger.exception('[run]       %s', r.ip)
            fail_row(r, f'unexpected {type(e).__name__}: {mask(e)}')
            failed = r
    if changed and failed:
        for r in changed:
            r.policy_install = 'skipped: another row of this cluster failed'
            r.note('policy NOT installed because a row of this cluster failed: fix it, then install the policy')
    elif changed:
        install(ctx, rows, changed)
    final_name = next((r.obj_name for r in rows if r.kind == CLUSTER), None) or rows[-1].obj_name
    label = f'{unit_name} -> {final_name}' if final_name != unit_name else unit_name
    logger.info('[unit]      %s %s finished in %s', unit_kind, label, duration(time.time() - t_unit))


def fail_row(row, message):
    """FAILED when nothing was changed, PARTIAL when something was (the steps say what)."""
    row.status = PARTIAL if any(s['done'] for s in row.steps) else FAILED
    row.message = mask(message)
    if row.otp_dir:
        row.note(f'working directory {row.otp_dir} is still on the gateway (script output in status). If the gateway '
                 f'SIC reset was started (see the steps), its script (with the one-time password) has deleted itself: if '
                 f'trust is not back, run "cp_conf sic init <new one-time password> norestart" and restart CPD '
                 f'(cpwd_admin stop / start -name CPD) on the gateway, set the same one-time password on the '
                 f'object and publish, then delete the directory')
    logger.error('[%s] %s %s: %s', row.status, row.ip, row.obj_name, row.message)
