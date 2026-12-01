import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from config import delete_after, deletedlog, min_strike_gap_hours, statefile
from funcs import ISO, logger
from mail import Mail


def _parse(stamp):
    return datetime.strptime(stamp, ISO).replace(tzinfo=timezone.utc)


class Enforce(Mail):
    """Strike counting across scheduled runs.

    state.json holds {name: {strikes, first, last}} for every administrator
    that was inactive on consecutive -n runs. A strike is one inactive run;
    strikes below delete_after send a warning, strike delete_after deletes the
    account (-x) and sends a deletion notice. Any counted login clears it.
    """

    @staticmethod
    def load_state():
        try:
            state = json.loads(Path(statefile).read_text(encoding='utf-8'))
        except FileNotFoundError:
            return {}
        if not isinstance(state, dict):
            raise ValueError(f'{statefile} must be a json object')
        return state

    @staticmethod
    def save_state(state):
        tmp = f'{statefile}.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(state, f, indent=4, sort_keys=True)
        os.replace(tmp, statefile)  # never leave a half-written state file
        logger.info('[enforce] saved %s: %s', statefile, state)

    def enforce(self):
        state = self.load_state()

        # report only: show the current strikes, change nothing
        if not self.notify:
            for name in self.inactive:
                self.admins[name]['strikes'] = state.get(name, {}).get('strikes', 0)
            return

        # a login (or the account going away) clears the count; errors leave it alone
        for name in list(state):
            admin = self.admins.get(name)
            if admin is None or admin['status'] in ('active', 'new', 'skipped'):
                logger.info('[enforce] %s cleared (%s)', name,
                            admin['status'] if admin else 'no longer exists')
                del state[name]

        now = _parse(self.end)
        for name in self.inactive:
            admin = self.admins[name]
            entry = state.get(name, {'strikes': 0, 'first': '', 'last': ''})
            admin['strikes'] = entry['strikes']

            if entry['last'] and now - _parse(entry['last']) < timedelta(hours=min_strike_gap_hours):
                logger.info('[enforce] %s last strike %s is under %sh ago, not counted',
                            name, entry['last'], min_strike_gap_hours)
                admin['note'] = f"strike not counted, last strike {entry['last']}"
                continue

            strikes = min(entry['strikes'] + 1, delete_after)
            if strikes >= delete_after and self.delete:
                self._delete(name, state)
                continue

            admin['strikes'] = strikes
            if strikes >= delete_after:
                admin['note'] = 'due for deletion (run with -x to delete)'
            if admin['email']:
                if not self.warn_user(name):
                    # the user was not told, so this run does not count
                    admin['strikes'] = entry['strikes']
                    continue
                self.notified[name] = f"warning {strikes}/{delete_after} -> {admin['email']}"
            state[name] = {'strikes': strikes, 'first': entry['first'] or self.end,
                           'last': self.end}
            logger.info('[enforce] %s strike %s/%s', name, strikes, delete_after)

        self.save_state(state)

    def _delete(self, name, state):
        admin = self.admins[name]
        try:
            self.delete_admin(name)
        except Exception as e:
            # keep the strikes so the next run retries
            logger.exception('[enforce] delete %s', name)
            admin['strikes'] = delete_after
            admin['note'] = 'deletion failed'
            self.failures[name] = f'[delete] : {e}'
            return

        admin.update(status='deleted', strikes=delete_after)
        state.pop(name, None)
        self.deleted[name] = admin['email'] or '(no email)'
        with open(deletedlog, 'a', encoding='utf-8') as f:
            f.write(json.dumps(dict(admin, deleted=self.end), sort_keys=True) + '\n')
        if admin['email'] and self.deleted_user(name):
            self.notified[name] = f"deleted -> {admin['email']}"
