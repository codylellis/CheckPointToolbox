#!/usr/bin/python3

import shlex
import sys
from time import time

from args import Arguments
from checkpoint import Checkpoint
from funcs import (atomic_write, duration, is_interactive, logger, quiet_output, setup_logger,
                   timing_text, timingfile)
from groups import Groups
from gwinventory import GwInventory
from management import Management
from mgmtinventory import MgmtInventory
from objects import Objects
from output import Output
from report import Report
from version import BUILD
from vpn import Vpn


# The log is replaced by args() once the command line is good; a resend (-r) adds to the
# log of the run it mails, a bad command line, -V and -h only append to it.
# The user asked for this text: it stays on stdout even when nobody is watching.
INFO_FLAGS = {'-V', '--version', '-h', '--help'}


class Generator(Arguments, Checkpoint, Management, MgmtInventory, GwInventory, Groups, Objects,
                Vpn, Output, Report):

    def _stage(self, tag, key, func):
        """Run one stage, timed as TIMED_SECTIONS[key]; key None runs it untimed
        (func times its own parts). A failure is recorded, never fatal: the report
        (and the mail) must still go out, above all when nothing was discovered."""
        try:
            if key is None:
                func()
            else:
                with self.section(key):
                    func()
        except Exception as e:
            logger.exception(f'[{tag}]')
            self.failures[f'run:{tag}'] = f'[{tag}] : Error : {e}'

    def run(self):
        with self.section('setup'):
            self.args()
            if not self.resend:
                # leftovers of an unfinished run go; output/ stays until the swap
                self.cleanup()
                self.createdir()
        if self.resend:
            # the last run's output, mailed again; nothing is discovered or rewritten
            self.remail()
            return
        # targets() times its own three parts (targets_domains / _gateways / _connectivity)
        self._stage('targets', None, self.targets)
        self._stage('management', 'management', self.mgmtservers)
        # which MDM / MLM / SmartEvent ... in management.json answer on the CPRID port
        self._stage('mgmt_connectivity', 'mgmt_connectivity', self.mgmtconnectivity)
        if self.fwmgmt:
            logger.info('[run] -g: firewalls, MDM / MLM / SmartEvent only; management and '
                        'gateway inventory, network groups, objects and VPN skipped')
            for key in ('mgmtinventory', 'gwinventory', 'groups', 'objects', 'vpn'):
                self.skip(key, '-g')
        else:
            # read the ones that answered, over CPRID
            self._stage('mgmtinventory', 'mgmtinventory', self.mgmtinventory)
            # after management: the domain names come from management.json
            self._stage('gwinventory', 'gwinventory', self.gwinventory)
            self._stage('groups', 'groups', self.exportgroups)
            self._stage('objects', 'objects', self.exportobjects)
            # after the groups: a VPN domain group is read from the group export
            if self.novpn:
                logger.info('[run] -nv: VPN communities skipped')
                self.skip('vpn', '-nv')
            else:
                self._stage('vpn', 'vpn', self.exportvpn)
        self.writefiles()

    def exportgroups(self):
        # flatten every network group, one worker per domain
        self.mp(self.groups, self.domainlist)
        logger.info('[groups] %s domains exported, %s groups total',
                    len(self.groupresult), sum(len(g) for g in self.groupresult.values()))

    def exportobjects(self):
        # every local host / network / service, one worker per domain
        self.mp(self.domain_objects, self.domainlist)
        logger.info('[objects] %s objects in %s domains', len(self.objects),
                    len({c['domain'] for c in self.objects}))

    def exportvpn(self):
        # every meshed / star community, one worker per domain (and Global)
        self.mp(self.vpn, self.vpn_domains())
        logger.info('[vpn] %s communities in %s domains',
                    sum(len(c) for c in self.vpn_communities.values()), len(self.vpn_communities))

    def targets(self):
        # discover gateways, one worker per domain
        with self.section('targets_domains'):
            self.domains()
        with self.section('targets_gateways'):
            self.mp(self.gateways, self.domainlist)
        if not self.inventory:
            raise RuntimeError('no gateways discovered')
        self.allgws = {domain: list(gws) for domain, gws in self.inventory.items()}
        logger.info('[targets] Gateway List Complete\n%s', self.allgws)

        # drop gateways that do not answer on the CPRID port
        work = [(domain, gw) for domain, gws in self.allgws.items() for gw in gws]
        logger.info('[targets] testing connectivity to %s gateways', len(work))
        with self.section('targets_connectivity'):
            self.smp(self.testconn, work)
        self.inventory = {domain: [gw for gw in gws if gw not in self.failures]
                            for domain, gws in self.allgws.items()}


def write_timing(gen, command, start, finish, status):
    """timing.txt (next to log.log) and the same lines in the log. Never raises: a
    failed summary must not change the run's result."""
    try:
        scope = (f"target={getattr(gen, 'targetdomain', None)} "
                 f"mode={'SMS' if getattr(gen, 'sms', False) else 'MDM'} "
                 f"scope={'fw-mgmt' if getattr(gen, 'fwmgmt', False) else 'all'}")
        lines = timing_text(getattr(gen, 'build', BUILD), command, scope, start, finish,
                            getattr(gen, 'timings', {}), status)
        atomic_write(timingfile, ''.join(f'{line}\n' for line in lines))
        for line in lines:
            if line:
                logger.info('[timing] %s', line)
    except Exception:
        logger.exception('[timing]')


def main():
    setup_logger(truncate=False)   # attach only: args() replaces the log once the command line is good
    start = time()
    logger.info('Build: %s  Start Time: %s', BUILD, start)
    gen, status = None, 1
    try:
        gen = Generator()
        gen.started = start   # args() logs the start line again into the fresh log
        gen.run()
        if gen.resend:
            status = 0
            return 0   # the failures are the last run's, already reported
        logger.info('[complete] domains=%s gateways=%s responsive=%s objects=%s failures=%s',
                    len(gen.allgws), len(gen.gw2domain),
                    sum(len(g) for g in gen.inventory.values()), len(gen.objects),
                    len(gen.failures))
        status = 2 if gen.failures else 0
        return status
    except SystemExit:
        status = None   # argparse --help / --version / usage errors: no run to time
        raise
    except Exception:
        logger.exception('[main]')
        return 1
    finally:
        finish = time()
        logger.info('Total Run Time : %s', duration(finish - start))
        # a resend must not overwrite the timing of the run it mails
        if status is not None and not getattr(gen, 'resend', False):
            write_timing(gen, ' '.join(shlex.quote(a) for a in sys.argv[1:]) or '(no flags)',
                         start, finish, status)


def cli():
    """The command line entry: from cron (stdout not a terminal) nothing is written
    to stdout / stderr, it all goes to log.log; from a terminal the banner and
    argparse's own output stay on screen. The exit code is main()'s."""
    flags = set(sys.argv[1:])
    setup_logger(truncate=False)   # append first: argparse may reject the command line
    if not is_interactive():
        quiet_output(info_request=bool(INFO_FLAGS & flags))
    return main()


if __name__ == '__main__':
    raise SystemExit(cli())
