# rename: architecture

Python 3, standard library only, run on the management server. The Management API is used
through `mgmt_cli`, and the gateways are reached through `cprid_util` (SIC-authenticated, no
SSH). One `Row` per CSV line carries everything the run learns and does; each step is one
small function in `steps.py`.

## Run order (`rename.run`)

1. **Lock.** An exclusive `flock` on `rename.lock` is taken before anything else, so two runs
   never overlap.
2. **`inputs.read_rows` / `check_csv`.** The CSV becomes `[Row]`. A bad row stays in the list
   as `invalid`, with the reason, so the report shows it.
3. **`resolve.resolve` (step 0).** `api.domains_on` lists the domains and their CMA per MDS;
   one `show-gateways-and-servers details-level full` per domain matches each row by IP or
   current name. `unsupported_reason` skips VSX, Scalable Platform, non-Gaia, externally
   managed and pre-R81.20 objects.
4. **`steps.preflight` (step 1)**, for every row, read-only: `check_collision`, `read_sic`,
   `read_gateway` (one combined `cprid_util` snapshot) and `read_ike_certs`. The row ends as
   `would change` with a one-line plan, or `no change`. `apply_limit` applies `-l`.
5. **Apply** (`-x` only). `build_units` groups the rows: a gateway alone; a cluster's members
   (STANDBY first, ACTIVE last) and its cluster row together. `process_unit` runs `run_row`
   for each, stopping the unit at its first failure, then `install` once.
6. **Output.** `output.py` writes `summary.csv`, `changes.json`, `failures.json` and the
   gateway scripts, `report.py` writes `report.html`, and `mail.py` zips them and sends the
   mail.

### One row (`steps.run_row`)

| Step | Function | Notes |
|---|---|---|
| 2 hostname | `set_hostname` | While SIC still works. A case-only change sets `<name>-tmp` first. |
| 3 object name | `rename_object` | `ignore-warnings` is needed: the API warns that the certificate must be regenerated. |
| 4 gateway SIC | `gateway_sic_reset` | A private 0700 directory, the script copied with `putfile`, started with `setsid nohup`. |
| 5 management SIC | `mgmt_reset_sic`, `mgmt_set_otp` | `reset-sic`, publish, wait out `cpd_wait`, then the one-time password, retried. |
| 6 verify | `wait_sic`, `verify`, `verify_gateway`, `wait_cluster` | SIC, DN, hostname, the same policy, cluster health. |
| 6b certificate | `renew_ike_cert`, `revoke_old_cert`, `wait_ike_cert` | Only for gateway and cluster objects. |
| 7 policy | `install`, `install_policy`, `check_ike_cert` | Once per unit, after all its rows. |

A `StepError` names the step that failed. `fail_row` marks the row `failed` when nothing was
changed, or `partial` when something was, and says what is left on the gateway.

## Modules

| Module | Role |
|---|---|
| `rename.py` | `main()` (lock, logger, exit codes), `run()` (the phases above), the final summary |
| `args.py` | argparse, the help text, mail settings checks |
| `config.py` | Every setting; ends by importing `config_local` overrides |
| `inputs.py` | CSV formats and the checks that need no management server |
| `resolve.py` | Step 0, including the per-object fallback for the R82.10 IPv6 listing bug |
| `steps.py` | `Ctx` (API, switches, settings, clock, one-time password source) and every step |
| `gateway.py` | `Gateway`: `cprid_util rexec` / `putfile`, the SIC reset script, output parsers |
| `api.py` | `Api`: `mgmt_cli`, cached read-only sessions per domain, `writer()` sessions, tasks |
| `shell.py` | `runcmd`, the one place a shell is started (bash with `CP.sh` sourced) |
| `model.py` | `Row`, row statuses and kinds |
| `output.py` | The files in `output/` |
| `report.py` | `report.html` |
| `mail.py` | The zip and the summary mail, size-checked against `mail_max_size` and the server's SIZE |
| `log.py` | `log.log`, `register_secret` / `mask` |
| `funcs.py` | `Clock`, `poll`, name rules, DN helpers, version parsing |

## Safety

- **Preview by default.** `process_unit` refuses to run without `--apply`.
- **Sessions.** Every change is made in a `writer()` session: login with a session file
  (never a session ID on a command line), publish, and on any exception discard. The session
  is always logged out. A publish drops that domain's cached read-only session, so later reads
  see the new revision.
- **Secrets.** Each one-time password is registered with `log.register_secret` the moment it
  is made. The log formatter, the report, the CSV / JSON files, the saved scripts and the mail
  all pass through `log.mask`. The gateway script deletes itself after it runs.
- **dbedit.** Only plain names and DNs are written into a dbedit command file
  (`dbedit_check`), and dbedit never runs if `mdsenv` failed (it would edit the MDS-level
  database).

## Tests

`tests/test_rename.py` runs the whole procedure offline. `FakeMgmt` answers API calls keyed on
the command, `FakeShell` answers `cprid_util` calls keyed on the remote command and keeps each
fake gateway's hostname, SIC state, policy and cluster state, and `FakeSMTP` takes the mail. A
`FakeClock` makes every wait and poll instant.

## Check Point behaviour this relies on

Observed on R82.10 Multi-Domain with a single gateway and a two-member ClusterXL cluster:

- **The SIC reset does not interrupt traffic.** After `cp_conf sic init <key> norestart` and a
  CPD restart, only CPD got a new PID; FWD, FWK and the others kept running, uptime continued,
  and `fw stat` kept the same policy. No cluster failover happened.
- **Gaia compares hostnames case-insensitively.** `set hostname gw1` on `GW1` returns 0 and
  changes nothing, so a case-only change goes through a temporary name.
- **The SIC DN follows the object rename.** After rename, `reset-sic` and the one-time
  password, `test-sic-status` showed `CN=<new name>`, for gateways and cluster members alike.
- **`reset-sic` returns no task.** The reply is `{"message": "OK"}`.
- **Cluster members can be renamed through the API:** `set simple-cluster
  members.update.1.name <old> members.update.1.new-name <new>`.
- **A host object with the cluster's VIP** makes every edit of the cluster fail ("Multiple
  objects have the same IP address") unless `ignore-warnings` is passed.
- **`install-policy` defaults `threat-prevention` to true.** Installing access and threat
  prevention together failed with "Identity Awareness changes were detected in the Threat
  Prevention Rule Base. Access Policy installation is required". Access with
  `threat-prevention false`, then threat prevention on its own, succeeded every time.
- **`mgmt_cli install-policy` and `publish` wait for their task** and exit non-zero when it
  fails; the reason is in `task-details[].stagesInfo[].messages[]` (type `err`). A retried
  install took over 120 seconds, hence `install_timeout` for these two commands.
- **The IKE certificate keeps the old DN after a rename,** and so do SmartConsole's Renew and
  the API's `vpn-settings.certificates.renew`. What works is `vpn-settings.certificates.remove`
  plus `.add` with the same name, the internal CA and `stored-at "management server"`.
- **The internal CA appends its own DN** to the DN it is given, so the add sends `CN=...`
  only. The CA's DN comes from `show-generic-object` of the CA.
- **An API-added certificate has no alternate names** unless they are given; SmartConsole's
  has the object's IP. rename copies the old certificate's SANs.
- **Removing a certificate does not revoke it.** A new certificate whose CN differs from a
  valid one only in letter case is refused (sk172610; the reason is only in the CMA's
  `fwm.elg`). For that case rename publishes the removal, revokes the old certificate with
  `cpca_client revoke_cert`, then adds the new one in a session of its own.
- **`cpca_client` prints its results on stderr.**
- **Cluster members have no IKE certificate of their own.** Each member's
  `$FWDIR/database/myself_objects.C` carries the cluster's DN after the install.
- **`cprid_util rexec` turns double quotes into single quotes,** so no command sent through it
  may depend on a literal double quote.
- **R82.10 IPv6 listing bug:** once a cluster member has an IPv6 interface,
  `show-gateways-and-servers details-level full` fails for the whole domain, while
  `show-simple-cluster` still works. `resolve.domain_entries` falls back to reading objects one
  by one.
