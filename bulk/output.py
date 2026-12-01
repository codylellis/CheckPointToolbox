import os
import shlex
import tempfile
from subprocess import TimeoutExpired

from config import cprid_limit
from funcs import CommandError, Funcs, logger, new_session


class Output(Funcs):

    def _run_remote_file(self, prefix, target, sid):
        """Fallback for large output: run the command with its output redirected
        to a file on the gateway, pull it back with cprid_util getfile (which
        has no size cap), then remove the file. Costs three cprid calls, so it
        is only used when the plain rexec result looks truncated.
        """
        remote_out = f'/tmp/bulk_{sid}.out'
        fd, local_out = tempfile.mkstemp(prefix='bulk_', suffix='.out')
        os.close(fd)
        try:
            wrapped = f'({self.command}) > {remote_out} 2>&1'
            rexec = self.runcmd(
                f'{prefix}cprid_util -server {target} -verbose rexec '
                f'-rcmd bash -c {shlex.quote(wrapped)}', check=False)
            if 'NULL' in rexec:
                raise CommandError('rexec', 1, stdout=rexec)

            self.runcmd(
                f'{prefix}cprid_util getfile -server {target} '
                f'-remote_file {remote_out} -local_file {shlex.quote(local_out)}')
            with open(local_out, encoding='utf-8', errors='replace') as f:
                return f.read()
        finally:
            try:
                self.runcmd(
                    f'{prefix}cprid_util -server {target} rexec '
                    f'-rcmd rm -f {remote_out}', check=False)
            except Exception:
                logger.warning('[output] could not remove %s on %s', remote_out, target)
            try:
                os.unlink(local_out)
            except OSError:
                pass

    # get output from connected gateways
    def output(self, domain, gwip):
        with self.gwcount_lock:
            self.gwcount += 1
            count = self.gwcount
        sid = new_session()
        logger.info('[output] session=%s Working on %s : %s : Count %s', sid, domain, gwip, count)

        target = shlex.quote(str(gwip))
        # the MDS level (an inventory key equal to the MDS IP) is where runcmd's shell starts;
        # 'mdsenv <MDS ip>' would print an error into the output
        mds_level = self.sms or (self.mdsip and domain == self.mdsip)
        prefix = '' if mds_level else f'mdsenv {shlex.quote(str(domain))}\n'

        try:
            if self.mv is not None:
                logger.info('[output] Moving File - %s', gwip)
                self.runcmd(
                    f'{prefix}cprid_util putfile -server {target} '
                    f'-local_file {shlex.quote(self.mv)} '
                    f'-remote_file {shlex.quote(self.remote)} -perms 0700')
                if self.exc:
                    logger.info('[output] Executing File - %s', gwip)
                    remote = f'{shlex.quote(self.remote)} >/dev/null 2>&1 &'
                    self.background(
                        f'{prefix}cprid_util -server {target} -verbose rexec '
                        f'-rcmd bash -c {shlex.quote(remote)}')

            if self.command is not None:
                logger.info('[output] Running Command - %s', gwip)
                result = self.runcmd(
                    f'{prefix}cprid_util -server {target} -verbose rexec '
                    f'-rcmd bash -c {shlex.quote(self.command)}')
                if len(result) >= cprid_limit:
                    logger.info('[output] %s bytes from rexec on %s looks truncated, '
                                'refetching via getfile', len(result), gwip)
                    result = self._run_remote_file(prefix, target, sid)
                if not result.strip():
                    logger.info('[output] Empty Output : %s', gwip)
                    self.failures[gwip] = f'[output] : Empty Output : {gwip}'
                elif 'NULL' in result:
                    logger.info('[output] (NULL BUF) : %s', gwip)
                    self.failures[gwip] = f'CPRID Error : (NULL BUF) : {gwip}'
                else:
                    logger.info('[output] __result__ %s (%s lines, %s bytes)\n%s',
                                gwip, len(result.splitlines()), len(result), result)
                    self.stdout[gwip] = result.strip()

        except TimeoutExpired:
            logger.error('[output] Timeout : %s', gwip)
            self.failures[gwip] = f'[output] : Timeout : {gwip}'
        except CommandError as exc:
            # cprid_util reports the sk174346 NULL BUF condition on stdout
            if 'NULL' in exc.stdout:
                logger.info('[output] (NULL BUF) : %s', gwip)
                self.failures[gwip] = f'CPRID Error : (NULL BUF) : {gwip}'
            else:
                self.failures[gwip] = f'[output] : {exc} : {gwip}'
        except Exception as e:
            logger.exception('[output] %s', gwip)
            self.failures[gwip] = f'[output] : Error : {e}'
