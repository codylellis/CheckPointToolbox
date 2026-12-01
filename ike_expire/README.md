# ike_expire

List the valid **IKE (VPN) certificates** of every Internal CA (ICA) on a Check Point
Multi-Domain Server (MDS) or Security Management Server (SMS), and when each one expires.
Every run writes a filterable HTML page, a CSV and a PDF, mails the expired and expiring
certificates with the full list, and can publish the files to a web server.

The tool only reads. It runs `mdsstat`, `cpca_client lscert` and `mgmt_cli -r true
show-domains`, and changes nothing on the management server or the gateways.

## Why

Each gateway's IKE certificate is issued by its domain's ICA and has an end date. When it
passes, VPN tunnels and Remote Access that authenticate with that certificate stop working.
On a Multi-Domain Server the dates are spread across every domain's ICA, and SmartConsole
shows them one domain at a time. This report lists them all, soonest first.

## Features

- **Every ICA at once.** On an MDS, every Domain Management Server (CMA) whose CPCA is up,
  with its domain name. On an SMS, its own ICA.
- **Four statuses.** `expired` (past Not_After), `critical` (within `--warn` days, default
  30), `expiring` (within `--days` days, default 90) and `ok`.
- **HTML page** with light / dark themes, a search filter, a "not OK only" switch, sortable
  columns and download links for the CSV / PDF. It is a single file that needs no server.
- **CSV** for Excel and a **PDF** for print, both written by the standard library only. The
  PDF writer is built in.
- **One mail per run.** The subject counts the certificates that need attention (`IKE Expire
  (2 expiring/expired)`), and the CSV / PDF are attached.
- **Optional upload** to an nginx WebDAV location, including a `summary.json` for a
  dashboard, with mirrors.
- **Failures are reported, not hidden.** A CMA whose CPCA is down, a `cpca_client` that
  fails or times out, or a certificate without a date is listed as "not checked" and makes
  the exit code `2`.
- **Standard library only** (Python 3.7+), because Gaia ships no third-party packages.

## Requirements

- A Check Point MDS or SMS, in expert mode (developed and tested on R82.10 Multi-Domain).
- The Python 3 that ships with Gaia. No packages to install.
- An SMTP relay for the mail, or run with `-ne`.

## Install

```bash
# on the management server, expert mode
mkdir -p /home/admin/ike_expire && cd /home/admin/ike_expire
# copy the *.py files here (tests/ and docs/ are not needed on the server)
dos2unix -q *.py        # if the files were copied from Windows
chmod +x ike_expire.py
vi config_local.py      # mail_to / mail_server, optionally upload_url (see Configuration)
```

## Usage

```bash
./ike_expire.py                         # every CA, mailed (and uploaded if configured)
./ike_expire.py -ne                     # no mail
./ike_expire.py -ne -nu                 # no mail, no upload: files only
./ike_expire.py --days 120 --warn 45    # other thresholds
./ike_expire.py -ne -d Branches         # one domain (or CMA name); repeat -d for more
./ike_expire.py -o /var/tmp/ike         # another output folder
./ike_expire.py -h                      # full help
```

| Flag | Meaning |
|---|---|
| `-d` | Only the CA of this domain or CMA name (case-insensitive, repeatable). A `-d` run is partial and never uploads, so it cannot replace the full list on the server. |
| `--days` | `expiring` threshold in days (default `alert_days`, 90). |
| `--warn` | `critical` threshold in days (default `warn_days`, 30); not more than `--days`. |
| `-o` | Output folder (default `output/` next to the script). Only this tool's four files are replaced there. |
| `-ne` | Send no mail. |
| `-sub` | Mail subject (default `mail_subject`). |
| `-nu` | Upload nothing. |
| `-debug` | Also log every command and its output. |
| `-V` | Print the build ID. |

**Exit code:** `0` every CA was read (and the mail / upload worked), `2` a CA could not be
read or the mail / upload failed.

Nothing is printed. Every message goes to `log.log` next to the script, which is started fresh
on each run: `tail -F log.log`.

## How a run works

| Stage | What happens |
|---|---|
| CAs | `mdsstat` lists the CMAs and their CPCA state. `mgmt_cli -r true show-domains` maps each CMA to its domain (when the API is unavailable, CMAs are listed by name only). No `mdsstat` means an SMS: its own ICA. |
| Certificates | For each CMA with CPCA `up`: `mdsenv <cma>; cpca_client lscert -stat Valid -kind IKE`. One row per certificate: gateway (from `CN=<object> VPN Certificate`), domain, CMA, Not_After, days left, Not_Before, serial, subject. The same certificate seen through two CMAs of one domain is listed once. |
| Files | `ike_expire.html`, `ike_expire.csv`, `ike_expire.pdf` and `summary.json` in the output folder, soonest expiry first. |
| Upload | Optional (see below). |
| Mail | The expired / expiring certificates, then all of them, with the CSV / PDF attached and a link to `page_url`. |

## Configuration (`config.py`)

Put site values in `config_local.py` next to the script (git-ignored). Any name assigned
there replaces the default in `config.py`:

```python
# config_local.py
mail_to = ['firewall-team@example.com']
mail_server = 'smtp.example.com'
mail_from = 'mds1@example.com'
upload_url = 'https://reports.example.com/ike_expire-upload/'
upload_token = 'CHANGE_ME'
page_url = 'https://reports.example.com/ike_expire/{server}/ike_expire.html'
```

| Setting | Default | Effect |
|---|---|---|
| `alert_days` / `warn_days` | 90 / 30 | Default `--days` / `--warn`. |
| `files` | `['csv', 'pdf']` | Downloads written next to the HTML page (and attached to the mail); `[]` for the page only. |
| `cmd_timeout` | 60 | Seconds for each `mdsstat` / `cpca_client` / `mgmt_cli` call. |
| `mail_to` / `mail_cc` / `mail_server` | empty | Recipients (lists) and SMTP relay. A run that mails refuses to start without them. |
| `mail_from` / `mail_subject` | `ike_expire@example.com` / `IKE Expire` | Sender and subject. |
| `mail_timeout` / `mail_attach` | 60 / True | Seconds per SMTP step; attach the CSV / PDF. |
| `page_url` | empty | Link in the mail. `{server}` is replaced with the host name; without it, `#<host name>` is appended. |
| `upload_url` / `upload_token` | empty | nginx WebDAV location and bearer token (`''`: no upload). |
| `upload_mirrors` | `[]` | More `(url, token)` targets that get the same upload. |
| `upload_verify` / `upload_timeout` / `upload_retries` / `upload_retry_wait` | True / 60 / 2 / 10 | TLS check (True, False or a CA bundle path), seconds per request step, retries for connection errors and 5xx. |

## Upload (optional)

With `upload_url` set, every full run (not `-d`, not `-nu`) uploads to
`<upload_url><host name>/`, with `Authorization: Bearer <upload_token>`:

1. `ike_expire.csv` / `.pdf` and `ike_expire.html`.
2. `summary.json` last (server, build, run time, thresholds, counts, every certificate,
   failures), so a page that reads it only sees a complete run.
3. The folder is listed, and files this run did not write are deleted.

A failed PUT stops the upload before `summary.json` and the deletes, so the folder keeps the
last complete run. Each management server gets its own folder, so several of them can share
one location. Every `upload_mirrors` target gets the same upload; each is tried even when
one before it failed.

An nginx location that works with it:

```nginx
map $http_authorization $ike_upload_ok {
    default                 0;
    "Bearer CHANGE_ME"      1;   # the same value as upload_token
}

server {
    # ... listen / server_name / TLS ...

    location /ike_expire-upload/ {
        if ($ike_upload_ok = 0) { return 401; }
        alias /var/www/ike_expire/;
        dav_methods          PUT DELETE;
        create_full_put_path on;
        dav_access           user:rw group:r all:r;
        client_max_body_size 50m;
        autoindex            on;
        autoindex_format     json;
    }

    # read-only view of the same files
    location /ike_expire/ {
        alias /var/www/ike_expire/;
        autoindex on;
    }
}
```

## Running from cron

Gaia rewrites admin's crontab from its own database, so add the job with clish (`add cron
job`) or to another user's crontab (`crontab -u <user> -e`). cron's `PATH` has no `python3`
or `mgmt_cli`, so source `CP.sh` first:

```cron
0 6 * * * . /etc/profile.d/CP.sh; /home/admin/ike_expire/ike_expire.py > /home/admin/ike_expire/run.out 2>&1
```

## Tests

The tests use canned `mdsstat` / `cpca_client` / `show-domains` output, a fake SMTP server and
a local WebDAV server, so they run anywhere with Python 3.7+ and no Check Point binaries:

```bash
cd ike_expire
python -m unittest discover -s tests -v
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how the code is organized.
