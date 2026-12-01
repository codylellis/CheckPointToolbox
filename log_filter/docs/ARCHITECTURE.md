# log_filter: architecture

Python 3, standard library only, run on the management or log server in expert mode.
Shell commands run through bash with `/etc/profile.d/CP.sh` sourced: `funcs.runcmd`
streams output (`CPLogFilePrint`, `mdsstat`) and `install.run` returns it whole
(`mgmt_cli`, `cprid_util`). The tests swap both for canned output.

`LogFilter` (in `log_filter.py`) is built from mixins: `Arguments`, `Distribute` and
`Report`, which brings in `Funcs`, `Mail` and `Upload`. `funcs.State` declares the
attributes they share, so editors and type checkers know them.

## Run order (`LogFilter.run`)

1. **`args`** parses the flags. It handles the modes that exit early (`-s` without `-t`,
   `--install`, `-V`). It resolves the inputs (`-l` files, `-s` + `-t` domain logs, or
   nothing for `-d`), applies the per-run overrides of the config query, and checks the
   mail / upload settings.
2. **`createdir` / `cleanup`** make `output/` and remove the last run's files.
3. **`filter`** (one server) or **`distribute`** (`-d`) fills `self.rows`, a `Counter`
   of field-value tuples, plus `stats` per input file and `failures`.
4. **`writefiles`** groups (when `group_by` is set), writes `records.csv`, `groups.csv` and
   `report.json`, renders the PDF, mails (`-e`) and uploads. Each of PDF, mail and upload
   is caught on its own and recorded in `failures`, so one failing never stops the next.
5. **`main`** logs a summary. The exit code is `2` when `failures` is not empty, `1` on an
   unexpected exception, otherwise `0`.

## Parsing (`records.py`)

- **`plan`** turns the inputs into tasks: a binary log is one task (`CPLogFilePrint <file>`
  streamed by `raw_lines`). An exported text file is cut into `chunk_mb` byte ranges.
  `text_lines` starts each range at the first record that begins inside it, and reads the
  last record past the end of the range. Every record is then read exactly once, whatever
  the chunk size.
- **`iter_records`** joins lines from `N ==>` to the line ending in `<==` (identity values
  contain newlines). A record cut off by the next one is counted as malformed.
- **`Matcher.extract`** returns the tuple of configured field values, or `None`. First a
  substring test checks that required fields are present, then the header is split on the
  known header names. A non-greedy regex per bracketed name handles values that contain
  `]`. Then come `require`, `match`, `exclude` and `-O` (the CN of `OriginSicName`).
- **`process`** runs in a worker (`multiprocessing`, fork) and returns rows and counters. It
  never raises: an error is returned with whatever was parsed before it.

## Domains (`distribute.py`, `install.py`)

- **`install.discover`** finds this server's IP (`$MDSVERUTIL MDSIp`) and the
  Multi-Domain Servers (`mgmt_cli show mdss`, or `mdsquerydb MDSs` when the API does not
  answer).
- **`plan_jobs`** reads `show domains` and, per domain, `show simple-gateways` /
  `simple-clusters` (paged, `details-level full`). `gateway_logs` keeps internal gateways
  and their `send-logs-to-server`. `choose` is a greedy set cover: the log server that
  covers the most remaining gateways wins. Ties go to a Multi-Domain Log Server, then to
  the host with the fewest jobs so far. A server picked after the first gets `-O` with
  only its own gateways' SIC CNs (`gateway_origins`).
- **`Host`** wraps one server: `shell` / `put` / `get` over `cprid_util` (or locally for
  this MDS), and `prepare`, which installs the code (`install.install_one`: `putfile` a
  `.tgz`, `rexec` to unpack, import and `md5sum`, then compare).
- **`run_job`** writes a job script, `putfile`s it, starts it with `setsid nohup`, polls
  for its exit code, `getfile`s a `.tgz` of its `output/` and `log.log`, and unpacks it into
  `output/<DOMAIN>_<server>.*`. One thread per host. Jobs on a host run one after the
  other.
- **`merge`** adds every job's records into `self.rows` and fills `sources` (one row per
  job for the PDF) and `failures`.

Commands sent with `rexec` contain no `$` and no `"`, because `cprid_util` leaves `$`
inside double quotes unexpanded and breaks on `\"`. The job script is a file, so it can
use both.

## Modules

| Module | Role |
|---|---|
| `log_filter.py` | `LogFilter` (`run`, `filter`), `main()` (logger, exit codes) |
| `args.py` | argparse and help text; `-s` log discovery (`find_logs`, `log_groups`, `mdsstat` names / IPs, time windows); the query overrides and checks |
| `config.py` | Every setting; ends by importing `config_local` overrides |
| `records.py` | `Matcher`, `iter_records`, `plan`, `process` |
| `report.py` | Grouping, sort keys, reverse DNS, totals, `writefiles` |
| `pdf.py` | A minimal PDF writer and the report layout; also runs on its own to render `report.json` again |
| `mail.py` | HTML and plain-text summary, the zip of CSV / JSON, SMTP |
| `upload.py` | `Uploader`: WebDAV PUT, JSON listing and DELETE with retries, mirrors and retention |
| `distribute.py` | `-d`: plan, jobs over CPRID, merge, `commands.sh` |
| `install.py` | `--install`: discovery, packaging, per-server install and verification |
| `funcs.py` | Logger, `runcmd`, sort keys, `State`, output folder housekeeping |
| `version.py` | `BUILD`, shown in the log, `report.json`, the PDF footer and the mail |

## Design notes

- **Read-only towards Check Point.** The only commands are `CPLogFilePrint`, `mdsstat`,
  read-only `mgmt_cli -r true show ...` calls, `$MDSVERUTIL` / `mdsquerydb`, and
  `cprid_util` to copy and run this tool's own files under `/var/tmp` and `install_dir`.
- **Memory follows distinct rows.** Records are never kept, only the `Counter` of field
  tuples. That is why the README warns against `s_port` and `Time` as fields.
- **No duplicates across log servers.** `-d` reads one copy of each gateway's logs: the
  set cover picks the servers, and `-O` limits every server after the first.
- **Whole files for time windows.** A log belongs to a window when it was still being
  written inside it (the switch time in its name, or its mtime for `fw.log`). The oldest
  file can hold entries from before the window, and the README says so.
- **Uploads are atomic for readers.** nginx writes each PUT to a temporary file and
  renames it.
