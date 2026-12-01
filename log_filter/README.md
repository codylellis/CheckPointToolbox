# log_filter

Summarize Check Point logs by the fields you choose (destination, service, user, rule,
anything `CPLogFilePrint` prints) on the management or log server itself. A run reads
binary logs, or text already exported with `CPLogFilePrint`, in parallel and writes one
row per distinct combination with a count. Output is CSV, JSON and a PDF, with an
optional mail and upload to a web server. On a Multi-Domain Server, `-d` runs the same
query for whole domains on the log servers that hold their logs, and adds the results up.

The tool only reads logs. It never writes to the log files or the management database.
The `-d` and `--install` options copy this tool's own files to the Multi-Domain Log
Servers over CPRID (see [Domains](#domains--d) and [Install](#install-on-the-log-servers---install)).

## Why

Questions like "which destinations, ports and users went through this VPN in the last six
months" or "how many different users logged in to Remote Access this year" need months of
logs. SmartConsole's log views are slow over that range, cap the result, and work one
query at a time. Gaia ships `CPLogFilePrint`, which reads any log file, but its output is a
few kilobytes per record. log_filter streams that output, keeps only the fields you asked
for, and counts. Memory depends on the number of distinct rows, not on the number of
logs, so six months of logs is no harder than one day.

## Features

- **Any field.** Header fields (`Origin`, `Action`, `OriginSicName`, ...) and bracketed
  fields (`src`, `dst`, `service`, `user`, `rule_name`, `product`, ...) by the names
  `CPLogFilePrint` prints. Multi-line values (identity fields) are handled.
- **Filters.** Required fields (`-r`), shell-style include / exclude patterns per field
  (`-m` / `-x`), and only the logs of some gateways (`-O`).
- **Fast.** Binary logs are one task each. Large exported text files are split into
  chunks and parsed by every worker at once. A cheap substring test rejects most records
  before any regular expression runs.
- **Time windows.** `-s <domain> -t last-30-days` finds a domain's logs and picks the ones
  written in the window.
- **Grouping.** `-g dst` gives one row per destination with the services and users seen
  with it. Reverse DNS names are added for IPs.
- **Reports.** `records.csv`, `groups.csv`, `report.json` and a PDF. The PDF writer is
  built in (no reportlab on Gaia).
- **Whole domains (`-d`).** It reads each domain's gateway log settings from the
  Management API and picks the fewest log servers that hold every gateway's logs once.
  It runs one job per log server over CPRID and adds the results up.
- **Mail and upload.** A summary mail with the PDF and a zip of the CSV / JSON files.
  An optional WebDAV upload to nginx, with retention and mirrors.
- **Standard library only** (Python 3.7+), because Gaia ships no third-party packages.

## Requirements

- A Check Point Multi-Domain Server, Multi-Domain Log Server, Security Management Server
  or dedicated log server, in expert mode (developed and tested on R82.10 Multi-Domain).
- The Python 3 that ships with Gaia. No packages to install.
- `-d` and `--install`: a Multi-Domain Server with SIC trust to its log servers
  (`cprid_util`), and the Management API.
- An SMTP relay for `-e`.

## Install

```bash
# on the management / log server, expert mode
mkdir -p /home/admin/log_filter && cd /home/admin/log_filter
# copy the *.py files here (tests/ and docs/ are not needed on the server)
dos2unix -q *.py        # if the files were copied from Windows
chmod +x log_filter.py
vi config.py            # the fields and filters you want (see Fields and filters)
vi config_local.py      # optional: mail_to / mail_server, upload_url (see Configuration)
```

## Usage

```bash
./log_filter.py -s                                  # domains with logs (and their IPs on an MDS)
./log_filter.py -s Branches_Server                  # that domain's logs, listed per time window
./log_filter.py -s Branches_Server -t last-7-days   # parse that domain's last 7 days
./log_filter.py -s management_server -t last-30-days        # an SMS: its own logs
./log_filter.py -l $FWDIR/log/2026-09-24_000000.log         # given files (comma-separated)
./log_filter.py -l /var/tmp/export/ -T 'Q3 export' -e       # every exported file in a folder, mailed
./log_filter.py -s VPN_Server -t last-30-days -g dst -o service,logs
./log_filter.py -d HQ,Branches -t last-6-months             # whole domains, from the MDS
./log_filter.py -h                                  # full help, with the current settings
```

Unique users that logged in to Remote Access in the last six months (one row per user,
so the "Distinct user" total is the answer):

```bash
./log_filter.py -s VPN_Server -t last-6-months -F user -r user \
    -m event_type=Login -m status=Success -x none -T 'Remote Access users'
```

| Flag | Meaning |
|---|---|
| `-l` | Comma-separated log files, folders or globs. A folder means every `input_patterns` file in it. |
| `-s` | Show logs and exit: `-s` lists the domains, `-s all` every log, `-s <names or IPs>` those domains' logs per time window. With `-t`, parse them instead. |
| `-t` | Time window: `last-<N>-hours / -days / -weeks / -months` (30 days each) or `all-time`. With `-s` it picks the logs. With `-l` it narrows the list. Whole files are read, so the oldest one can hold some older entries. |
| `-d` | On an MDS: these domains (or `all`), read on their log servers over CPRID. Needs `-t`. |
| `-F` | Fields for this run (replaces `fields`). |
| `-r` | Fields a record must have a value for (replaces `require`; `none` = no field). |
| `-m` / `-x` | `FIELD=PATTERN[,PATTERN]` to keep / drop (replaces `match` / `exclude`; repeat for more fields; `none` turns it off). |
| `-O` | Only logs from these gateways (the CN of `OriginSicName`; cluster members log under their own names). |
| `-g` | Group by this field (`none` turns `group_by` off). |
| `-o` | Sort by these fields, ascending, and/or `logs` (most first). |
| `-T` | Text added to the report title, the mail subject and the uploaded file name. |
| `-e` | Mail the results. |
| `-sub` | Start of the mail subject (default `mail_subject`). It also names the uploaded PDF. |
| `-nu` | Upload nothing. |
| `-i`, `--install` | Copy this tool to the Multi-Domain Log Servers and exit. |
| `-D` | Debug logging. |
| `-V` | Print the build ID. |

Progress goes to `log.log` next to the script, which is started fresh on each run:
`tail -F log.log`. **Exit code:** `0` done, `2` a file could not be read, or the
PDF, mail or upload failed (the rest of the run still completes), `1` an unexpected
error. A usage error also exits `2`, with the message on stderr.

## Fields and filters

Every `CPLogFilePrint` record is a header followed by bracketed fields:

```text
0 ==>Version: 5 ... Origin: 10.1.1.1 Time: 23Sep2026-06:40:12 ... Action: accept
     OriginSicName: "CN=gw1,O=mgmt..abc" ['src': 10.2.2.2] ['dst': 10.3.3.3]
     ['service': 443] ['user': "jsmith"] ['rule_name': "VPN access"] ... <==
```

Any header name or bracketed name can be used, case-sensitive, exactly as printed (minus a
trailing `:`). A name that appears more than once in a record (`rule_name`, `layer_name`)
has its distinct values joined with `; `.

```python
# config.py (or config_local.py)
fields = ['dst', 'service', 'user']       # columns of records.csv
group_by = None                           # or one of fields, e.g. 'dst'
sort_by = []                              # e.g. ['service', 'logs']
require = ['dst']                         # a record needs a value for these
match = {'Action': ['accept']}            # keep only these (shell wildcards, case-insensitive)
exclude = {'service': ['53', '123']}      # drop these
```

Avoid high-cardinality fields (`s_port`, `Time`) unless you need them, because every
distinct value is another row held in memory.

## Output

Written to `output/` next to the script. The previous run's files are removed first.

| File | Content |
|---|---|
| `records.csv` | One row per distinct field combination, with a count. |
| `groups.csv` | Only when grouping: one row per `group_by` value, with its reverse DNS name, log count and every other field's values. |
| `report.json` | Title, build, settings, totals, files read, failures, groups and records. `python3 pdf.py -i output/report.json` renders the PDF again. |
| `log_filter.pdf` | Totals, settings, the top values of each field, then the records (or one table per group, split by private / public / multicast addresses). |
| `log_filter_<time>.zip` | The CSV / JSON files, attached to the mail (`-e` only). |
| `commands.sh` | `-d` only: every job, to run again by hand. |
| `<DOMAIN>_<server>.*` | `-d` only: each log server's PDF, CSVs, report and log. |

## Domains (`-d`)

On the Multi-Domain Server, `./log_filter.py -d HQ,Branches -t last-6-months`:

1. **Plan.** For each domain it reads every internal gateway and cluster with read-only
   `mgmt_cli` calls (`show simple-gateways` / `simple-clusters`), and the log servers each
   one sends logs to. Externally managed gateways are left out. A gateway that sends to two
   log servers has the same logs on both, so only one is read. Per domain, it picks the
   fewest log servers that cover every gateway. A Multi-Domain Log Server is preferred over
   a domain management server, and the jobs are spread over the log servers. When a domain
   needs a second log server (some gateways log only there), that server is read with `-O`
   for those gateways alone, so nothing is counted twice. A gateway that cannot be covered
   is a note in the log and the PDF.
2. **Run.** Each chosen server first gets this copy of the code and `config.py` (as
   `--install`), so the query set here is the query every server runs. Its jobs then run
   one at a time, with all servers in parallel. Each job is a detached
   `./log_filter.py -s <log server> -t <window> -nu` (plus `-F -r -m -x -g -o`). The job
   is started with `cprid_util putfile` + `rexec`, polled every `job_poll` seconds and
   stopped after `job_timeout_hours`. Its results come back with `cprid_util getfile`. A
   log server on the MDS itself runs in `mds_job_dir`.
3. **Report.** Each log server's files land in `output/` as `<DOMAIN>_<server>.*`, and their
   records are added up into the combined report, PDF and mail. The upload sends every file
   of `output/` into one folder.

## Install on the log servers (`--install`)

`./log_filter.py --install` (or `--install MLM1,10.1.1.12`) copies every `*.py` here
(the code, `config.py` and `config_local.py`; not the tests) to each Multi-Domain Log Server
over CPRID, into `install_dir` (default: the same path as this copy). It then checks that
`python3` can import it and that the md5 sums match. The target's `log.log` and `output/`
are left alone. `-d` does this on its own before every run, so `--install` is only needed to
run the tool by hand on a log server.

## Configuration (`config.py`)

Put site values in `config_local.py` next to the script (git-ignored). Any name assigned
there replaces the default in `config.py`, and `--install` / `-d` copy it along:

```python
# config_local.py
mail_to = ['firewall-team@example.com']
mail_server = 'smtp.example.com'
mail_from = 'mds1@example.com'
upload_url = 'https://reports.example.com/log_filter-upload/'
upload_token = 'CHANGE_ME'
```

| Setting | Default | Effect |
|---|---|---|
| `fields` / `group_by` / `sort_by` / `require` / `match` / `exclude` | see [Fields and filters](#fields-and-filters) | The query. |
| `input_patterns` | `*.log *.adtlog *.CPLogFilePrint` | Files a folder given to `-l` expands to. |
| `raw_suffixes` | `.log .adtlog` | Binary logs, streamed through `CPLogFilePrint`. Anything else is read as exported text. |
| `show_patterns` | `/opt/**/fw1/log/*.log`, `/var/log/opt/**/fw1/log/*.log` | Where `-s` looks for logs. |
| `chunk_mb` / `workers` | 64 / 0 | Text chunk size; parser processes (0 = half the CPUs). |
| `reverse_dns` / `dns_workers` | True / 32 | PTR names for grouped IPs. |
| `pdf_title` / `pdf_max_values` / `pdf_top` / `pdf_max_records` | `Connection Report` / 100 / 25 / 5000 | Title, values per cell, rows per "Top" table, record rows (CSV always has all). |
| `mail_to` / `mail_cc` / `mail_server` | empty | Recipients (lists) and SMTP relay. `-e` refuses to start without them. |
| `mail_from` / `mail_subject` | `log_filter@example.com` / `Check Point \| Log Filter` | Sender and subject. |
| `mail_max_mb` / `mail_timeout` | 20 / 30 | The zip is left out above this size; seconds per SMTP step. |
| `upload_url` / `upload_token` | empty | nginx WebDAV location and bearer token (`''`: no upload). |
| `upload_mirrors` | `[]` | More `(url, token)` targets that get the same upload. |
| `upload_keep_days` | 7 | Retention on the web server (0 keeps everything). |
| `upload_verify` / `upload_timeout` / `upload_retries` / `upload_retry_wait` | True / 60 / 2 / 10 | TLS check (True, False or a CA bundle path), seconds per request step, retries for connection errors and 5xx. |
| `job_poll` / `job_timeout_hours` / `mds_job_dir` | 30 / 24 / `<here>/mds_job` | `-d` job polling and limit; where a log server on the MDS itself runs. |
| `install_dir` / `install_timeout` | this path / 120 | Where `--install` / `-d` put the code; seconds per `cprid_util` / `mgmt_cli` call. |

## Upload (optional)

With `upload_url` set, every run (unless `-nu`) PUTs its PDF to
`<upload_url><host name>/log_filter_<YYYYmmdd-HHMMSS>[_<-sub> <-T>].pdf` with
`Authorization: Bearer <upload_token>`. A `-d` run uploads every file of `output/` into a
folder of that name instead. Each run keeps its own file, so the folder lists every
report, newest first.

After the upload, files older than `upload_keep_days` are deleted from **every** host's
folder under `upload_url`, not only this one's. A host folder left empty is removed too.
That keeps the web server at one week of reports with no cron job there. Give log_filter
a location of its own. Every `upload_mirrors` target gets the same upload and clean-up.
Each is tried even when one before it failed.

An nginx location that works with it:

```nginx
map $http_authorization $log_filter_upload_ok {
    default                 0;
    "Bearer CHANGE_ME"      1;   # the same value as upload_token
}

server {
    # ... listen / server_name / TLS ...

    location /log_filter-upload/ {
        if ($log_filter_upload_ok = 0) { return 401; }
        alias /var/www/log_filter/;
        dav_methods          PUT DELETE;
        create_full_put_path on;
        dav_access           user:rw group:r all:r;
        client_max_body_size 200m;
        autoindex            on;
        autoindex_format     json;
    }

    # read-only view of the same files
    location /log_filter/ {
        alias /var/www/log_filter/;
        autoindex on;
    }
}
```

## Running from cron

Gaia rewrites admin's crontab from its own database. Add the job with clish (`add cron
job`) or put it in another user's crontab (`crontab -u <user> -e`). cron's `PATH` has no
`python3` or `CPLogFilePrint`, so source `CP.sh` first:

```cron
0 5 * * 1 . /etc/profile.d/CP.sh; cd /home/admin/log_filter && ./log_filter.py -d all -t last-7-days -T 'Weekly' -e > run.out 2>&1
```

## Tests

The tests use canned `CPLogFilePrint`, `mdsstat`, `mgmt_cli` and `cprid_util` output, a
fake SMTP server and a local WebDAV server. They run anywhere with Python 3.7+ and no
Check Point binaries:

```bash
cd log_filter
python -m unittest discover -s tests -v
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how the code is organized.
