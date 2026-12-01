# bulk

Run a command, or copy and start a file, on **every gateway** managed by a Check Point
Multi-Domain Server (MDS) or Security Management Server (SMS), in parallel, over CPRID.
Every run produces a JSON / CSV record of each gateway's output, an HTML report, a PDF,
and a summary email, and can publish the results to a web server.

> **bulk changes gateways** when given `-mv` / `-ex`, or a `-c` command that changes
> something. Try new commands on a lab or a single domain first.

## Features

- **Fleet-wide execution:** one thread per gateway (up to 32); `uptime` across 300+
  gateways finishes in about 3 minutes.
- **Automatic discovery:** simple gateways, cluster members and VSX members, per domain,
  from the Management API and the management database; cached in `inventory.json`.
- **Large output handled:** `cprid_util rexec` caps output at about 60 KB, so larger
  results are rerun into a file on the gateway and fetched with `getfile`.
- **Failures never stop a run:** each gateway's failure (CPRID `NULL BUF`, empty output,
  timeout, non-zero exit) is classified and reported, and the rest carry on.
- **Reports:** an HTML report (light / dark theme), a PDF with every gateway's output on
  its own page, and a single summary email that falls back gracefully when the PDF is too
  large to attach.
- **Optional upload** of the report, PDF and a zip of every file to an nginx WebDAV
  location, with retention clean-up and mirrors.
- **Cron-ready:** silent when no terminal is attached, independent of the working
  directory, isolated per-run folders, safe to overlap.
- **Standard library only** (Python 3.7+), because Gaia ships no third-party packages.
  The PDF writer is built in.

## How a run works

| Stage | What happens |
|---|---|
| Targets | The gateway list comes from `inventory.json` (the cache) or the `-i` files, narrowed to the `-m` domains. With `-g`, no cache, or a domain missing from it, gateways are discovered from the Management API (`show simple-gateways` / `simple-clusters`) plus VSX members from `queryDB_util`. |
| Work | Either `-c` / `-f` runs the command with `cprid_util rexec` and keeps its output, or `-mv` copies a file with `cprid_util putfile` (mode 0700) and `-ex` then starts it detached. |
| Report | `<run folder>/output/`: `*.json`, `stdout.csv`, `report.html`, `mail/bulk.pdf` and a zip of everything. |
| Upload | Optional. A run with `-c` / `-f` PUTs the report, PDF, zip and `summary.json` to the configured nginx location(s), then prunes runs older than `upload_keep_days`. |
| Mail | One `BULK \| Summary` mail: the report as the body, the PDF attached, and a link to the uploaded results (or where the files are on the server). |

## Requirements

- A Check Point MDS or SMS, in expert mode (developed and tested on R82.10 Multi-Domain).
- CPRID (TCP 18208) from the management server to the gateways.
- The Python 3 that ships with Gaia (3.7 or later). No packages to install.
- An SMTP relay for the summary mail, or run with `-ne`.

## Install

```bash
# on the management server, expert mode
mkdir -p /home/admin/bulk && cd /home/admin/bulk
# copy the *.py files here (tests/ is not needed on the server)
dos2unix -q *.py        # if the files were copied from Windows
chmod +x bulk.py
vi config.py            # set mail_to / mail_server (or always run with -ne)
```

Keep `inventory.json` (the gateway cache, written next to `bulk.py`) when you update the
code.

## Usage

```bash
./bulk.py -m all -c 'uptime'                                  # every domain (from mdsstat)
./bulk.py -m 10.1.1.10,10.1.1.20 -c 'uptime'                  # only these domains
./bulk.py -s -m 10.1.1.5 -f /tmp/commands.txt                 # SMS, commands from a file
./bulk.py -m all -mv /tmp/script.sh -rm /tmp/script.sh        # copy a file
./bulk.py -m all -mv /tmp/script.sh -rm /tmp/script.sh -ex    # copy and start a script
./bulk.py -m all -g -c 'uptime'                               # rebuild the gateway cache first
./bulk.py -m all -c 'cpinfo -y all' -sub 'pre-upgrade check'  # label the uploaded run
./bulk.py -m all -c 'uptime' -ne -nu                          # no mail, no upload
./bulk.py -h                                                  # full help
```

| Flag | Meaning |
|---|---|
| `-m` | Required. `all`, one domain IP, or comma-separated domain IPs (`-s`: the SMS IP). Only the gateways of these domains are worked on. |
| `-s` | The target is an SMS, not an MDS; `-m` must be exactly one IP. |
| `-c` | Command to run on every gateway (`bash -c`); its output is kept. |
| `-f` | File of commands, run as one script; its output is kept. |
| `-mv` / `-rm` | Local file to copy / its full path on the gateways. Always together, never with `-c` / `-f`. |
| `-ex` | Start the copied file in the background (needs `-mv` / `-rm`). Nothing comes back from it. |
| `-i` | Inventory files to read the targets from instead of `inventory.json`, merged in order (an IP listed twice is worked on once). Read only. |
| `-g` | Rebuild `inventory.json` from the Management API first. With `-m <ip>` only those domains are refreshed; `-m all` replaces it. |
| `-ne` | Send no mail. The report, PDF and zip are still written. |
| `-nu` | Upload nothing. |
| `-sub` | Label for the uploaded run (shown on the page and added to the folder and download names). |
| `--caller` / `--run-dir` | For another tool that runs bulk; see [Calling bulk from another tool](#calling-bulk-from-another-tool). |
| `-d` | Debug logging (every command and its output). |
| `-V` | Print the build ID. |

**Exit code:** `0` clean, `2` finished with gateway failures (or a failed upload), `1`
crashed.

Follow a run with `tail -F <run folder>/run.log` (the path is printed at the start). Every
log line carries a short session ID, so you can grep for one gateway's work end to end.

### Things to know

- **Non-zero exit = failure.** A command (or a script's last command) that exits non-zero
  marks the gateway as failed and its output is dropped. End with `; true` when that is
  expected, for example a `grep` that may find nothing.
- **No double quotes in commands.** `cprid_util rexec` mangles `"`, and every gateway then
  fails with `unexpected EOF while looking for matching`. Use single quotes, write a
  literal `"` as `\042`, or copy a script with `-mv -rm` and run it with
  `-c 'bash /path/script.sh'`.
- **The MDS level.** An inventory key equal to the MDS's own IP runs `cprid_util` without
  `mdsenv`, which is how to reach the MDS / MLM / SmartEvent servers themselves.
  `mdsenv <MDS IP>` would print an error into the output.

## Configuration (`config.py`)

| Setting | Default | Effect |
|---|---|---|
| `mail_to` / `mail_cc` / `mail_server` | empty | Recipients and SMTP relay. bulk refuses to start without them unless `-ne`. |
| `mail_from` / `mail_subject` | `bulk@example.com` / `BULK` | Sender and subject prefix. |
| `exclude_domains` | `[]` | Domain IPs that `-m all` never targets. |
| `cmd_timeout` | 120 | Seconds per `mgmt_cli` / `cprid_util` call. |
| `cprid_limit` | 59000 | `rexec` output this big is treated as truncated and fetched again through a file. |
| `mail_max_size` / `mail_timeout` | 25 MB / 120 s | Largest mail with attachments / SMTP time per step. |
| `email_rows` / `email_lines` | 300 / 20 | Rows per table / output lines per gateway in the mail body. |
| `run_retention_days` / `stale_marker_days` | 7 / 2 | Local run folders older than this are pruned at the start of a run. |
| `upload_url` / `upload_token` | empty | nginx WebDAV location and bearer token (`''`: no upload). |
| `upload_mirrors` | `[]` | More `(url, token)` targets that get the same upload. |
| `upload_keep_days` | 7 | Uploaded runs older than this are deleted from the server (0 keeps all). |
| `upload_verify` / `upload_timeout` / `upload_retries` / `upload_retry_wait` | True / 120 / 2 / 10 | TLS check (True, False or a CA bundle path), seconds per request step, retries for connection errors and 5xx. |

`config.py` holds the upload token once you set it, so keep your deployed copy out of
version control.

## Output

Each run gets its own folder, `runs/<caller>_<YYYYmmdd-HHMMSS>_<pid>/`, holding `run.log`
and `output/`:

| File | Content |
|---|---|
| `stdout.json` | Output per gateway, one tidy line per entry (whitespace collapsed, blank lines dropped) |
| `stdout_dump.json`, `stdout.csv` | Output per gateway exactly as returned |
| `failures.json` | Gateway IP (or `domain:<ip>` for a discovery failure) and the reason |
| `allgws.json` | The gateways worked on, by domain |
| `inventory.json`, `devtype.json`, `gwscount.json`, `clcount.json`, `smbcount.json` | Only when the gateway list was built this run: gateways by domain, OS per gateway, single gateways, cluster members, SMB appliances |
| `report.html` | Every gateway's status and output, with a light / dark switch |
| `mail/bulk.pdf` | Run details, totals, results and failures as tables, then one page per gateway with its output exactly as returned (the font shrinks from 8 pt to 3 pt to fit) |
| `mail/bulk_<time>.zip` | Everything above except `mail/` |

`runs/index.log` gets one line per finished run (time, caller, folder, result, duration).
Run folders are created with mode 0700, since they hold gateway output.

## The summary mail

Every run (unless `-ne`) sends one mail, `<mail_subject> | Summary`. It contains the run
time, target, what ran, where the files are, totals, each gateway's status with the first
`email_lines` lines of output, and the failures. The PDF is attached. If the mail would
exceed `mail_max_size` or the size the server advertises, it goes without the PDF and
says where the PDF is.

## Upload (optional)

With `upload_url` set, a run with `-c` / `-f` uploads before the mail, so the summary can
link to the results:

1. `report.html`, `mail/bulk.pdf` and the zip, then `summary.json` last (run, target,
   command, counts, each gateway's status, failures, files), to
   `<upload_url><host name>/<run folder>/`, with `Authorization: Bearer <upload_token>`.
2. Every server folder there is listed, and runs older than `upload_keep_days` are
   deleted, so the web server needs no clean-up job of its own.
3. Both steps are repeated for each `upload_mirrors` target.

Runs with `-mv` / `-g` (no output), `-nu`, or started by another tool upload nothing. A
failed upload is logged, named in the summary, and makes the exit code `2`.

The summary links to `<upload_url minus "-upload">/#<host>/<run folder>` (for example
`https://reports.example.com/bulk/#mds1/bulk_20260101-120000_4242`). Serve a page there
that reads `summary.json`, or point people at the upload folder itself.

An nginx location that works with it:

```nginx
map $http_authorization $bulk_upload_ok {
    default                 0;
    "Bearer CHANGE_ME"      1;   # the same value as upload_token
}

server {
    # ... listen / server_name / TLS ...

    location /bulk-upload/ {
        if ($bulk_upload_ok = 0) { return 401; }
        alias /var/www/bulk/;
        dav_methods          PUT DELETE;
        create_full_put_path on;
        dav_access           user:rw group:r all:r;
        client_max_body_size 200m;
        autoindex            on;
        autoindex_format     json;
    }
}
```

## Running from cron

```cron
*/15 * * * * /home/admin/bulk/bulk.py -m all -mv /home/admin/collect.sh -rm /tmp/collect.sh -ex -ne
```

No `CP.sh` prefix, no redirect and no `cd` is needed:

- Every command runs through `bash -c` with `/etc/profile.d/CP.sh` sourced first, so
  cron's bare environment is enough.
- Paths are derived from the script's own folder. Use absolute paths for `-i` / `-f` /
  `-mv`.
- With no terminal attached, nothing is written to stdout / stderr. The banner, usage
  errors, tracebacks and warnings go to `log.log` next to the script, which is emptied
  at the start of each run (a usage error is appended instead, so it never wipes the log
  of a run that is still going).
- Overlapping runs never share a log or output folder. `inventory.json` is written
  atomically (temp file + rename).

## Calling bulk from another tool

- `--caller NAME` names the run folder after your tool.
- `--run-dir DIR` puts `run.log` and `output/` in a folder your tool owns. Nothing is
  pruned and nothing is written outside it. A non-empty `output/` there is refused unless
  it is a previous bulk run.
- Set `BULK_NO_QUIET=1` when you pipe bulk's output and want its error text on the pipe.
- As a library: `bulk.execute(argv, caller=, run_dir=)` returns `(exit code, run folder)`.

Runs started this way upload nothing; the calling tool publishes its own results.

## Tests

The tests use canned command replies, a fake SMTP server and a local WebDAV server, so they
run anywhere with Python 3.7+ and no Check Point binaries (Gaia itself has no `unittest`):

```bash
cd bulk
python -m unittest discover -s tests -v
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how the code is organized.
