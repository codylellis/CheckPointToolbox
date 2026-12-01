"""One CSV row and everything the run learns about it."""
from dataclasses import asdict, dataclass, field

from funcs import dn_cn

# Row.status
WOULD = 'would change'          # preview: the change that -x makes
NOCHANGE = 'no change'
RENAMED = 'renamed'
LIMIT = 'over limit'            # -l: not touched this run
SKIPPED = 'skipped'             # not attempted: unsupported object, an earlier member of the cluster failed
INVALID = 'invalid'             # the CSV row or a name is wrong
NOTFOUND = 'not found'
PARTIAL = 'partial'             # something was changed and something else failed: needs a look
FAILED = 'failed'
PROBLEMS = (SKIPPED, INVALID, NOTFOUND, PARTIAL, FAILED)    # what makes the exit code 2 and the Failures table

# Row.kind
GATEWAY, MEMBER, CLUSTER = 'gateway', 'cluster member', 'cluster'


@dataclass
class Row:
    line: int
    ip: str
    gaia_name: str
    sic_name: str
    lookup_name: str = ''           # when the CSV identifies the object by current name instead of IP
    domain: str = ''
    cma_ip: str = ''                # the domain's CMA (mdsenv <cma_ip>); '' on an SMS
    kind: str = ''
    uid: str = ''
    old_name: str = ''              # object name before the run
    obj_name: str = ''              # object name now (follows the rename)
    cluster: str = ''               # the cluster object (members) / the object itself (cluster rows)
    version: str = ''
    blades: list = field(default_factory=list)
    old_hostname: str = ''
    old_sic_dn: str = ''
    new_sic_dn: str = ''
    sic_status: str = ''
    ha_state: str = ''
    fw_policy: str = ''             # fw stat on the gateway before the run
    policy_package: str = ''        # installed access policy package (management)
    threat_policy: str = ''         # installed threat prevention policy ('' when none)
    policy_install: str = ''
    status: str = ''
    message: str = ''
    warnings: list = field(default_factory=list)
    steps: list = field(default_factory=list)      # [{'step': ..., 'what': ..., 'done': bool}]
    seconds: float = 0.0
    otp_dir: str = ''               # the gateway's working directory, while it still exists
    # ICA (IKE / VPN) certificates of the object to renew: [{'name', 'dn', 'new_dn', 'pem'}] (known after the preflight)
    ike_certs: list = field(default_factory=list)
    cert_check_ips: list = field(default_factory=list)     # gateways whose installed policy must show the new DN

    # what has to change (known after the preflight)
    @property
    def needs_hostname(self):
        return self.kind != CLUSTER and bool(self.old_hostname) and self.old_hostname != self.gaia_name

    @property
    def needs_name(self):
        return self.old_name != self.sic_name

    @property
    def needs_sic(self):
        return self.kind != CLUSTER and dn_cn(self.old_sic_dn) != self.sic_name

    @property
    def needs_cert(self):
        return any(c['dn'] != c['new_dn'] for c in self.ike_certs)

    @property
    def old_ike_dn(self):
        return '; '.join(c['dn'] for c in self.ike_certs)

    @property
    def new_ike_dn(self):
        return '; '.join(c['new_dn'] for c in self.ike_certs)

    @property
    def new_hostname(self):
        return '' if self.kind == CLUSTER else self.gaia_name

    @property
    def changes(self):
        out = []
        if self.needs_hostname:
            out.append('hostname')
        if self.needs_name:
            out.append('object name')
        if self.needs_sic:
            out.append('SIC')
        if self.needs_cert:
            out.append('IKE certificate')
        return out

    @property
    def target_label(self):
        """Human-readable identifier for logs before or after resolution."""
        return self.ip or self.lookup_name or f'line {self.line}'

    @property
    def problem(self):
        return self.status in PROBLEMS

    def note(self, text):
        if text not in self.warnings:
            self.warnings.append(text)

    def step(self, name, what, done=True):
        self.steps.append({'step': name, 'what': what, 'done': done})

    def as_dict(self):
        return asdict(self)
