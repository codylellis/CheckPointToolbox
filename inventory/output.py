from socket import create_connection

from config import conn_timeout, cprid_port
from funcs import Funcs, logger, new_session


class Output(Funcs):

    # record gateways that do not answer on the CPRID port
    def testconn(self, domain, ip):
        sid = new_session()
        logger.debug('[testconn] session=%s %s : %s', sid, domain, ip)
        try:
            # create_connection resolves the family, so IPv6 targets work too
            with create_connection((ip, cprid_port), timeout=conn_timeout):
                pass
            logger.info('[testconn] Connectivity Good : %s', ip)
        except OSError as e:
            logger.info('[testconn] Check connectivity : %s : Port %s : %s', ip, cprid_port, e)
            self.failures[ip] = f'Check connectivity : {ip} : Port {cprid_port}'
        except Exception as e:
            logger.exception('[testconn] %s', ip)
            self.failures[ip] = f'[testconn] : Error : {e}'
