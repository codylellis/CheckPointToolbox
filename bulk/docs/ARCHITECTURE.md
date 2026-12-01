# bulk: architecture

Python 3, standard library only, run on the management server. `Bulk` in `bulk.py` is one
object built from mixins, one per module. Each mixin adds methods; they share state
through `funcs.State` (declared there, initial values in `Bulk.__init__`).

```
Bulk(Arguments, Checkpoint, Output)
          Checkpoint(Funcs, Report)   Report(Mail, Upload)   Output(Funcs)
```

## Run order (`Bulk.run`)

1. **`args()`** parses the command line and validates it: targets are IP addresses, `-i`
   files exist, `-mv` comes with `-rm` and never with `-c` / `-f`, mail and upload
   settings are present. Only after every check passes does it create the run folder
   (`runs.Run.start()`: prune old runs, unique folder, `running` marker, `run.log`
   handler), so a usage error leaves nothing behind.
2. **`createdir()` / `cleanup()`** make sure the run's `output/` exists and is empty. This
   only matters for a caller-supplied `--run-dir`, which `runs.check_run_dir()` has
   already vetted.
3. **`targets()`**
   - *Cache:* `read_inventory()` loads the `-i` files (default `inventory.json`) and
     merges them in order, skipping an IP already listed. With `-m <ips>` only those
     domains are kept; a domain missing from the cache switches the run to discovery
     (missing from `-i` files, it is an error).
   - *MDS level:* `mds_ip()` (`$MDSVERUTIL MDSIp`). An inventory key equal to it runs
     without `mdsenv`.
   - *Discovery:* `domains()` (`mdsstat` CMA IPs minus `exclude_domains`, or the `-m`
     list), then `gateways(domain)` in one thread per domain: simple gateways
     (externally managed ones skipped), cluster members, and VSX members
     (`queryDB_util`, which the Management API does not expose).
   - *Work:* `output(domain, gw)` in one thread per gateway: `cprid_util putfile`
     (`-mv`), a detached `rexec` (`-ex`), or `rexec bash -c <command>` (`-c` / `-f`).
     Output at or over `cprid_limit` is fetched again via a file on the gateway and
     `cprid_util getfile`.
4. **`writefiles()`** writes the JSON / CSV files and the inventory cache (atomically: a
   temp file + `os.replace`; merged per domain for `-m <ips>`, replaced for `-m all`),
   sorts failures into CPRID / other buckets, then calls `reportfiles()` (`report.html`,
   the PDF), `mailzip()` (the zip), `upload_results()` and `ugotmail()` (the summary
   mail), in that order, so the mail can link the uploaded run.

`execute()` wraps the run and always closes it in a `finally` (`Run.finish`: result line,
log handler removed, marker removed, `index.log` line). Exit code `2` when any gateway
failed or the upload failed, `1` on a crash.

## Modules

| Module | Role |
|---|---|
| `bulk.py` | `Bulk`, `targets()`, `execute()` / `main()` / `cli()` and the exit codes |
| `args.py` | argparse, the help text, argument / mail / upload sanity checks |
| `config.py` | Every setting |
| `funcs.py` | `State`; the logger with per-thread session IDs and per-run file handlers (`attach_log` / `detach_log`, `RunFilter`); the cron-quiet helpers (`setup_quiet_log`, `LogStream`, `quiet_output`, `log_uncaught`); `runcmd` (bash with `CP.sh` sourced, `CommandError` on a non-zero exit); `background`; the thread pools `mp` / `smp` |
| `runs.py` | `Run` (the per-run folder lifecycle), `prune()`, `check_run_dir()`, `sanitize_caller()` |
| `checkpoint.py` | Discovery: `domains()`, `gateways()`, the paginated Management API (`mgmt_cli -r true`) and `queryDB_util` |
| `output.py` | The per-gateway CPRID work and its failure classification (`NULL BUF`, empty, timeout, exit code) |
| `report.py` | `writefiles()`: JSON / CSV, the inventory cache, failure buckets, then the report, upload and mail |
| `mail.py` | The report as text + HTML (capped for the mail body, full for `report.html`), the PDF's tables and output blocks, the zip, the summary mail (`_send` checks the size against `mail_max_size` and the server's SIZE and drops the attachment if needed), `ProgressSMTP` (sends large messages in 1 MB pieces with progress logging), and the light / dark theme for `report.html` |
| `upload.py` | `Uploader` (PUT / JSON listing / DELETE against an nginx WebDAV location, retries, mirrors, retention `prune()`), `write_summary()` (`summary.json`), `page_url()`, `Upload.upload_results()` |
| `pdf.py` | A standard-library PDF writer: bordered Courier tables, then one page per output block in the largest font from 8 to 3 pt that fits (`fit`) |
| `version.py` | `BUILD`, shown in the log, `-V`, the mail, `report.html` and the PDF footer |

## Design notes

- **One failure never stops the run.** Errors are caught per gateway and per domain,
  recorded in `failures` (keyed by gateway IP, or `domain:<ip>`), logged, and the run
  carries on. The summary still goes out when every gateway failed or the upload failed.
- **Threads, not processes.** The work is I/O bound (waiting on `mgmt_cli` /
  `cprid_util`), so a thread pool (up to 32 workers) gives the parallelism with little
  overhead. Each worker is bound to its run's ID so concurrent in-process runs never write
  into each other's `run.log`.
- **Nothing sensitive on disk.** Commands are handed straight to `bash -c`; a child's
  stderr is logged as one short line naming only the program, never the command line.
- **Python 3.7 compatible.** Gaia's Python can be older than a workstation's, so the code
  avoids newer syntax (walrus, `match`, `list[str]` annotations, `str.removeprefix`).

## CPRID behaviour

- `cprid_util rexec` returns at most about 60 KB; larger output is cut short, hence the
  `getfile` fallback.
- It reports the `NULL BUF` condition (sk174346) on stdout, sometimes with exit code 0.
- It passes on the remote exit code, so a command whose last step fails counts as a
  failed gateway.
- `-ex` starts the file with `rexec ... &` detached, so its output and exit code are never
  seen.

## Records

**Result** (`Mail._results`, one per gateway): `domain, gateway, status, lines`. Status is
`ok`, `file copied` / `file copied, started` (`-mv -rm` / `-mv -rm -ex`), or the failure
reason.

**inventory.json** (the cache, next to `bulk.py`): domain IP -> [gateway IPs]. Only a run
that built the list writes it. `-i` accepts any file of this shape, for example one that
lists the MDS / MLM / SmartEvent servers under the MDS's own IP.

## Tests

`tests/test_bulk.py` covers the modules with canned command replies (`OutputHarness`,
`CheckpointHarness`), a real `Bulk` after a two-gateway run (`ReportHarness`), a fake SMTP
server, and a local WebDAV server for the upload. `tests/test_cron_quiet.py` covers cron
behaviour: quiet non-TTY runs, usage errors in `log.log`, starting from another directory,
and the build ID.
