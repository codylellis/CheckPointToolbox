# admin_audit: architecture

Python 3, standard library only, run on the management server. `Audit` in
`admin_audit.py` is one object built from mixins, one per module; they share state
through `funcs.State` (declared attributes, assigned in `Audit.__init__`).

```
Audit(Arguments, Checkpoint, Report, Upload)
        Report(Enforce) -> Enforce(Mail) -> Mail(State)
        Checkpoint(Funcs) -> Funcs(State)
```

## Run order (`Audit.run`)

1. **`args()`** parses and checks the command line. Only once it is good is `log.log`
   started fresh (a usage error, `-h` or `-V` is appended, so it never wipes the log of a
   run that is still going).
2. **`createdir()` / `cleanup()`** empty `output/`.
3. **`window()`** sets the UTC search window (`-D` days), the grace start for new
   administrators and the history start (`last_login_days`).
4. **`login()`** opens the run's one API session (`mgmt_cli login -r true`, System Data on
   an MDS). Every later call passes `--session-id` (masked in the log) and the API port.
   `logout()` runs from a `finally`.
5. **`resolve_log_servers()`** turns `-l` names into IPs from `show mdss` and
   `show checkpoint-hosts` (`show logs` takes IPs only).
6. **`administrators()`** reads `show administrators` (paged) into `self.admins`, marking
   `exclude_admins` / `skip_auth_methods` matches `skipped`.
7. **`audit_logins()`** in three passes:
   1. `last_login()` for each administrator on `workers` threads: the window search
      decides `active`, `inactive`, `new` or `error`.
   2. `retry_login()` for searches that timed out, on `slow_workers` threads:
      `_retry_shorter()` halves the timed-out span (at most 180 days per slice), newest
      first, sharing endpoints, up to `timeout_retries` times.
   3. `history_login()` for `inactive` / `new` administrators: the last login in
      `last_login_days`, report only; a failure leaves a note, never an error.
8. **`writefiles()`** runs `enforce()`, writes the JSON / CSV files and
   `admin_audit.html`, then the summary mail (`ugotmail()`). A failed mail is logged and
   sets `mailed = False`.
9. **`upload_results()`**, after the mail, then **`summary()`** into the log.

`main()` returns 2 when there are failures, a failed upload or a failed mail; 1 on a crash.
`cli()` makes a run without a terminal quiet (`funcs.quiet_output`): stdout, stderr,
warnings and uncaught exceptions go to `log.log`.

## Modules

| Module | Role |
|---|---|
| `admin_audit.py` | `Audit`, the run order, `main()` and its exit codes, `cli()` |
| `args.py` | argparse, the help text, mail / upload checks |
| `config.py` | Every setting |
| `funcs.py` | `State`, `runcmd` (bash with `CP.sh` sourced; the session ID masked), the thread pool, the logger with a per-administrator tag, the cron-quiet helpers |
| `checkpoint.py` | API session, log server names, administrators, the audit-log searches and their retries, `delete_admin` |
| `enforce.py` | Strikes in `state.json` (atomic write), warnings, deletions, `deleted.log` |
| `mail.py` | The summary mail with a `.tgz` of the CSV / JSON files, the warning and deletion notices |
| `report.py` | `writefiles()`: the output files, then the mail; `summary()` |
| `report_html.py` | The HTML summary (mail body and page), the notice bodies, the Auto / Light / Dark web copy |
| `upload.py` | `Uploader`: PUT / JSON listing / DELETE against an nginx WebDAV location, retries, mirrors; `summary.json` |
| `version.py` | `BUILD`, shown in the log, the mails, `admin_audit.html` and `summary.json` |

## The audit-log search

`checkpoint.login_filter(name)` builds
`administrator:"<name>" AND operation:"Log In" AND (product:"SmartConsole" OR product:"WEB_API")`.
Quoted values are exact matches, so `admin` does not also match `admin2`, and filtering
the products in the query keeps the newest matching record on the first page.
`_latest_login()` asks `show logs` (type audit, custom time frame, the `-l` servers) for
up to 10 records and keeps the first whose `administrator` matches exactly.

`show logs` reports log servers it could not search as `incidents`, and leaves `logs` out
entirely when one is disconnected. An incident for a server not in `ignore_log_servers`
turns "no record" into `error` instead of `inactive`, so a missing log server can never
cause a strike.

## Enforcement (`enforce.Enforce`)

`state.json` holds `{name: {strikes, first, last}}`. Without `-n` it is only read, to show
the current strikes. With `-n`:

- An administrator that is `active`, `new`, `skipped` or gone is removed from the state;
  `error` leaves its count alone.
- An inactive administrator whose last strike is under `min_strike_gap_hours` old gets no
  new strike.
- Otherwise the strike goes up by one. Below `delete_after`, a warning is mailed to the
  administrator's own address; if that mail fails, the strike is not counted. At
  `delete_after`, `-x` deletes the account (`delete administrator`, then `publish`;
  `discard` if the publish fails), appends it to `deleted.log` and mails a deletion notice; a
  failed deletion keeps the strikes so the next run retries. Without `-x` it is reported
  as due for deletion.

The state is written to a temporary file and renamed, so it is never half-written.

## Concurrency

The per-administrator searches run on a thread pool, all on the run's one API session.
Each administrator's result keys are written once, so no locking is needed except for the
progress counter. The retry and history passes use `slow_workers` so they never starve the
log server while the status-deciding searches run.

## Tests

`tests/test_admin_audit.py` covers the filter, the administrator and log server reading,
the searches, incidents, timeouts and retries, enforcement, the mails, the files and the
upload, with canned `mgmt_cli` replies, a fake SMTP server and a local WebDAV server.
`tests/test_cron_quiet.py` checks that a run without a terminal writes nothing to stdout /
stderr.
