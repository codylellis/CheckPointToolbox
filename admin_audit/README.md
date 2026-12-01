# admin_audit

Find Check Point Management administrators that have not logged in for N days, report
them, and optionally warn and then delete them. admin_audit reads the administrators
from the Management API and searches the **audit logs** for each one's last SmartConsole
or API login. Every run writes a report and mails a summary. Warnings and deletions are
opt-in.

> **admin_audit deletes administrators when run with `-x`.** Without `-n` / `-x` a run is
> a report only: nothing is counted, mailed to administrators, or deleted. Run it as a
> report first and check the results before scheduling `-n`, then `-x`.

## Features

- **Logins from the audit logs:** a SmartConsole or Management API (`mgmt_cli`, API key)
  login counts. Gaia OS logins (SSH, Expert shell, console, Web UI) do not.
- **Multi-Domain aware:** one session in the System Data domain sees every administrator
  and the audit logs of every domain. Works on an SMS too (`-s`).
- **Strikes, not instant deletion:** each scheduled `-n` run on which an administrator is
  inactive is a strike. With the default `delete_after` of 3, strikes 1 and 2 send the
  administrator a warning; strike 3 deletes the account with `-x` and sends a deletion
  notice. Any login
  resets the count. A strike only counts if its warning was sent (an administrator with no
  email address still collects strikes), and a re-run within `min_strike_gap_hours` does
  not count.
- **Notices to the right person:** warnings and deletion notices go only to the address on
  the administrator's own object. The system administrators get the summary.
- **Never wrong for lack of data:** if a log server could not be searched, an
  administrator with no login found is an `error` (no strike), not `inactive`. A search
  that times out is retried in shorter date ranges.
- **Exclusions:** names or wildcards (`exclude_admins`, e.g. `svc_*`) and authentication
  methods (`skip_auth_methods`) are never flagged, mailed or deleted.
- **Reports:** CSV and JSON of every administrator, an HTML summary (also the mail body,
  with a light / dark switch on the web copy), and an optional upload to an nginx WebDAV
  location.
- **Cron-ready:** silent when no terminal is attached, independent of the working
  directory.
- **Standard library only** (Python 3.7+), because Gaia ships no third-party packages.

## How a run works

| Stage | What happens |
|---|---|
| Login | One API session for the whole run (`mgmt_cli login -r true`, System Data on an MDS). `-l` log server names are turned into IPs. |
| Administrators | `show administrators`: name, email, authentication method, permission profile, creation time. Excluded ones are `skipped`. |
| Window search | For each administrator, in parallel (`workers`): `show logs` of type audit, filtered on `administrator:"<name>" AND operation:"Log In"` and the counted products, over the last `-D` days, newest first. A hit makes it `active`. |
| Retries | Searches that timed out are run again in shorter slices, newest first, with fewer parallel calls (`slow_workers`). |
| History | For each `inactive` / `new` administrator, the last login in the past `last_login_days`, for the report only. |
| Enforce | With `-n` / `-x`: strikes are counted in `state.json`, warnings sent, and on strike `delete_after` with `-x` the account is deleted, published and logged to `deleted.log`. |
| Report | `output/`: the CSV / JSON files and `admin_audit.html`; the summary mail with the files attached as a `.tgz`. |
| Upload | Optional: the files and `summary.json` to `<upload_url><host name>/`. |

**Status of an administrator:**

| Status | Meaning |
|---|---|
| `active` | A counted login inside the window. |
| `inactive` | No counted login inside the window. |
| `new` | Never logged in, created less than `new_admin_grace_days` ago (no strike). |
| `skipped` | Matches `exclude_admins` or `skip_auth_methods`; never audited. |
| `error` | The search failed or a log server could not be searched; see `failures.json` (no strike). |
| `deleted` | Deleted by this run. |

## Requirements

- A Check Point Multi-Domain Server or Security Management Server, in expert mode
  (developed and tested on R82.10 Multi-Domain).
- Audit logs indexed for the whole window: if the log server keeps less than N days,
  older logins cannot be found.
- The Python 3 that ships with Gaia (3.7 or later). No packages to install.
- An SMTP relay for the summary mail and the notices, or run with `-ne` (report only).

## Install

```bash
# on the management server, expert mode
mkdir -p /home/admin/admin_audit && cd /home/admin/admin_audit
# copy the *.py files here (tests/ is not needed on the server)
dos2unix -q *.py        # if the files were copied from Windows
chmod +x admin_audit.py
vi config.py            # mail_to / mail_from / mail_server, exclude_admins
```

Keep `state.json` (the strike counts) and `deleted.log` when you update
the code.

## Usage

```bash
./admin_audit.py                  # report: last 60 days, mailed (and uploaded if set up)
./admin_audit.py -D 90            # inactive after 90 days
./admin_audit.py -s               # on an SMS
./admin_audit.py -l MLM1          # search one log server only (name or IP)
./admin_audit.py -ne -nu          # no mail, no upload
./admin_audit.py -n               # count strikes and warn, never delete
./admin_audit.py -x               # warn, and delete on strike 3
./admin_audit.py -h               # full help
```

| Flag | Meaning |
|---|---|
| `-s` | Run on an SMS (not an MDS). |
| `-D` | Inactive after this many days without a login (default `inactive_days`, 60). Fractions are for tests only (`0.01` is about 15 minutes). |
| `-l` | Comma-separated log server names or IPs to search (default: all). |
| `-ne` | Send no summary mail. The files are still written and uploaded. Not with `-n` / `-x`. |
| `-n` | Count a strike for each inactive administrator and mail it a warning. |
| `-x` | Also delete administrators on strike `delete_after` and mail them a notice (implies `-n`). |
| `-sub` | Summary mail subject. |
| `-nu` | Upload nothing. |
| `-d` | Debug logging (every command and its output). |
| `-V` | Print the build ID. |

**Exit code:** `0` clean, `2` finished with failures, a failed mail or a failed upload (or
a bad command line), `1` crashed.

Follow a run with `tail -F log.log` next to the script. Every log line carries a short tag
per administrator, so you can grep for one administrator's searches.

### Running from cron

```cron
# report only, every day, no mail
0 0 * * *  /home/admin/admin_audit/admin_audit.py -ne
# scheduled enforcement, every Saturday: warn, delete on strike 3
0 0 * * 6  /home/admin/admin_audit/admin_audit.py -x
```

No `CP.sh` prefix, no redirect and no `cd` is needed: commands run through `bash -c` with
`/etc/profile.d/CP.sh` sourced, paths come from the script's own folder, and with no
terminal attached nothing is written to stdout / stderr (it all goes to `log.log`). The
strike rules assume one scheduled run per period: a run sooner than
`min_strike_gap_hours` after the last strike does not count.

## Configuration (`config.py`)

| Setting | Default | Effect |
|---|---|---|
| `mail_to` / `mail_cc` / `mail_server` | empty | Summary recipients and SMTP relay. admin_audit refuses to start without them unless `-ne`. |
| `mail_from` | `admin_audit@example.com` | Sender of every mail. |
| `mail_subject` / `warn_subject` / `deleted_subject` | `Check Point \| ...` | Subjects of the summary and the two notices. |
| `inactive_days` | 60 | Default for `-D`. |
| `login_products` | `SmartConsole`, `WEB_API` | Audit-log products whose "Log In" counts. |
| `exclude_admins` | `admin`, `*infinity*` | Names never flagged, mailed or deleted (case-insensitive, shell wildcards). |
| `skip_auth_methods` | `[]` | Authentication methods never audited. |
| `new_admin_grace_days` | 0 | A never-used administrator younger than this is `new`, not `inactive`. |
| `delete_after` | 3 | The strike that deletes (`-x`). |
| `min_strike_gap_hours` | 20 | A run sooner than this after an administrator's last strike does not count. |
| `log_servers` | `[]` | Default for `-l`. |
| `ignore_log_servers` | `[]` | Log server IPs that hold no audit logs (for example a SmartEvent server), so their being disconnected cannot hide a login. |
| `last_login_days` | 365 | How far back to look for the last login of an inactive administrator (report only). |
| `workers` / `slow_workers` | 8 / 2 | Parallel searches; the retry and history passes use fewer. |
| `timeout_retries` | 2 | How often a timed-out search is narrowed (0: no retries). |
| `cmd_timeout` / `session_timeout` | 120 / 3600 | Seconds per `mgmt_cli` call, and the API session's idle timeout. |
| `upload_url` / `upload_token` / `upload_mirrors` | empty | See [Upload](#upload-optional). |
| `upload_verify` | `True` | Verify the web server's certificate (`False`, or a CA bundle path). |

## Output

`output/` next to the script, emptied at the start of every run:

| File | Content |
|---|---|
| `admins.csv` / `admins.json` | Every administrator: status, strikes, last login (time, product, log server, client IP), email, created, authentication, profile, note. |
| `inactive.json` | Inactive administrators. |
| `deleted.json` | Deleted by this run. |
| `notified.json` | Warnings and notices sent by this run. |
| `failures.json` | Search, deletion and mail failures. |
| `admin_audit.html` | The summary as a page. |
| `summary.json` | Written for the upload only (see below). |

Next to the script: `state.json` (strikes per administrator, kept between runs) and
`deleted.log` (one JSON line per deletion, append-only).

## Upload (optional)

With `upload_url` set, every run (unless `-nu`) uploads after the mail, so a slow or failed
upload never holds up the summary or the notices:

1. `admin_audit.html`, `admins.csv` and the `.json` files, then `summary.json` last
   (server, window, enforcement, counts, every administrator, deletions, notices,
   failures) to `<upload_url><host name>/`, with `Authorization: Bearer <upload_token>`.
2. The folder is listed and every file this run did not write is deleted.
3. Both steps are repeated for each `upload_mirrors` target, a list of `(url, token)`.

Each server uploads to its own folder, so several management servers can share one
location. Serve a page that reads `summary.json`, or point people at `admin_audit.html`.
A failed upload is logged and makes the exit code `2`; the files, the mail and the
enforcement are not affected.

An nginx location that works with it:

```nginx
map $http_authorization $admin_audit_upload_ok {
    default                 0;
    "Bearer CHANGE_ME"      1;   # the same value as upload_token
}

server {
    # ... listen / server_name / TLS ...

    location /admin_audit-upload/ {
        if ($admin_audit_upload_ok = 0) { return 401; }
        alias /var/www/admin_audit/;
        dav_methods          PUT DELETE;
        create_full_put_path on;
        dav_access           user:rw group:r all:r;
        client_max_body_size 20m;
        autoindex            on;
        autoindex_format     json;
    }
}
```

## Tests

The tests use canned API replies, a fake SMTP server and a local WebDAV server, so they run
anywhere with Python 3.7+ and no Check Point binaries:

```bash
cd admin_audit
python -m unittest discover -s tests -v
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how the code is organized.
