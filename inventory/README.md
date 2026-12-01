# inventory

A read-only inventory of a Check Point Multi-Domain Server (MDS) or Security Management
Server (SMS). It discovers every gateway and management server, reads hardware, version
and Jumbo details from each over CPRID, flattens network groups, exports local objects and
VPN communities, and writes everything as JSON + CSV, plus Prometheus target files, Check
Point network feeds, a PDF and a summary email.

**It never changes anything:** only `show` calls through `mgmt_cli -r true` or a read-only
API session, and `cpstat` / read commands on the gateways.

## What it collects

| Area | Details |
|---|---|
| Gateways | Every simple gateway, cluster member and VSX member per domain (VSX from `queryDB_util`, which the API does not expose); CPRID port probe; responsive gateways by domain |
| Management servers | Every MDS, CMA / CLM and Check Point host (SmartEvent, log servers), with a CPRID probe of each |
| Hardware and versions | Per gateway and management server over CPRID: hostname, model, serial, version, Jumbo take, build (Gaia and SMB / Embedded) |
| Threat prevention | Per gateway: access and threat policy names and install times, IPS on/off, profile, version and last update, Anti-Virus / Anti-Bot status |
| Topology | Every interface and IP, cluster VIPs, and each gateway's external interface (its route to a probe address) |
| Network groups | Every group, nested groups and groups with exclusion, flattened to IP leaves |
| Objects | Every local host, network and TCP / UDP service, with the settings needed to review or recreate it |
| VPN communities | Meshed and star communities in every domain and Global: members, roles, IKE / IPsec settings, and each gateway's VPN domain resolved to networks. **Shared secrets are never written** (redacted before anything is stored or logged) |

## Highlights

- **Fault tolerant:** every stage, domain and gateway catches its own errors into
  `objects/failures`; one failure never stops the run, and the report still goes out.
- **Safe output swap:** a run writes into `output.staging/` and swaps it in only once
  every file is written, so readers always see a complete previous run.
- **Exporter safety net:** the Prometheus target files and the network feed are only
  refreshed when the run reached at least `target_min_ratio` (50%) of the previous run's
  gateways, so a connectivity blip never shrinks them.
- **Gentle on the API:** at most `show_concurrency` (5) `show` calls at once across all
  threads, with retries on timeouts and busy-server answers.
- **Secrets stay out of logs:** session IDs, the `queryDB_util` password and any secret-named
  field in an API answer are redacted, even in debug mode.
- **Timed:** every stage is timed into `timing.txt` and the log.
- **Standard library only** (Python 3.7+, as shipped with Gaia), including the PDF writer.

## Requirements

- A Check Point MDS or SMS, in expert mode (developed and tested on R82.10 Multi-Domain,
  Management API 2.1).
- CPRID (TCP 18208) from the management server to the gateways, for the hardware /
  version / threat details. Gateways that don't answer are still listed.
- An SMTP relay for the summary mail, or run with `-ne`.

## Install

```bash
# on the management server, expert mode
mkdir -p /home/admin/inventory && cd /home/admin/inventory
# copy the *.py files here (tests/ is not needed on the server)
dos2unix -q *.py        # if the files were copied from Windows
chmod +x inventory.py
```

Put site-specific values (mail settings, the upload token, the `queryDB_util` login) in an
optional `config_local.py` next to `config.py`. Any name assigned there overrides the
default, so `config.py` can stay as shipped:

```python
# config_local.py
mail_to = ['firewall-team@example.com']
mail_server = 'smtp.example.com'
mail_from = 'inventory@example.com'
```

## Usage

```bash
./inventory.py                          # every domain (from mdsstat)
./inventory.py -m 10.1.1.10,10.1.1.20   # only these domains
./inventory.py -s -m 10.1.1.5           # SMS: exactly one IP
./inventory.py -g                       # firewalls and management servers only (fast)
./inventory.py -ne                      # no mail; every file is still written
./inventory.py -r                       # resend the last run's summary mail
./inventory.py -sub 'Weekly inventory'  # mail subject
./inventory.py -h                       # full help, every output file
```

| Flag | Meaning |
|---|---|
| `-m` | `all` (default), or comma-separated domain IPs (`-s`: the SMS IP) |
| `-s` | The target is an SMS, not an MDS |
| `-g` | Firewalls and management only: gateways, the MDM / MLM / SmartEvent servers and their CPRID probe, the target files and feeds. No CPRID reads, groups, objects or VPN. Replaces only the files it writes; everything else stays from the last full run |
| `-nv` | Skip the VPN communities |
| `-ne` | Send no mail (the files and `output/mail/` are still written, so `-r` can send it later) |
| `-r` | Only resend the last run's summary from `output/mail/` |
| `-sub` | Mail subject, followed by ` - Summary` |
| `-nu` | Upload nothing |
| `-d` | Debug logging (every command, secrets redacted) |
| `-V` | Print the build ID |

**Exit code:** `0` clean, `2` finished with failures in `objects/failures`, `1` crashed.

Follow a run with `tail -F log.log`. Every log line carries a short session ID, so you can
grep for one domain or gateway. `timing.txt` holds the time of every stage of the last run.

## Output

Every report is written as `.json` and `.csv` (only when it has content):

| Folder | Files |
|---|---|
| `objects/` | `inventory` (responsive gateways by domain), `inventory_mgmt` (responsive management servers, in the same shape), `main_fw` / `smb_fw` / `all_fw`, `externally_managed`, `interoperable_device`, `interop_topology`, `groups`, `groups_unsupported`, `hosts`, `networks`, `services_tcp`, `services_udp`, `run`, `failures` |
| `topology/` | `all_gateway_topology` (every gateway and interface), `gateway_inventory` (model, serial, version, Jumbo, hostname), `management`, `management_inventory`, `threat_IPS_AV_AB_report`, `all_firewall_topology`, `external_topology` |
| `feeds/` | `chkp-fw_all.txt`, `chkp-fw_external.txt`, `chkp-mgmt.txt` (Check Point network feeds) |
| `blackbox/` | `blackbox_{main,smb,all}_converted`: Prometheus `file_sd` target lists, labelled with hostname, SIC name, domain, OS and IP |
| `informational/` | `gateway_to_domain`, `gateway_count` / `cluster_count` / `smb_count` / `vsx_count`, `total_object_count`, `device_type`, `cluster_vip` |
| `vpn/` | `vpn_communities` (one row per community), `vpn_gateways` (one row per community, gateway and resolved VPN domain entry), `raw/` (the API's answer, secrets redacted) |
| `mail/` | `inventory.pdf` (the reports as tables), a zip of every folder, and `mail.json` (the summary's data, for `-r`) |

`objects/inventory_mgmt.json` has the same shape as `objects/inventory.json`, so
[bulk](../bulk/) can run commands on the management servers with
`-i inventory.json inventory_mgmt.json`.

`inventory.json`, `devtype.json` and `all_firewalls.txt` are also written next to the
script (outside the swap) as stable paths for exporters and a web server to read.

## Network feed of every firewall

`feeds/chkp-fw_all.txt` lists every firewall's IP addresses in the format of a Check Point
Network Feed object:

```
#CXL
192.168.1.246 # eth0
10.10.246.1 # eth2
#CXL1
192.168.1.247 # eth0
203.0.113.22 # eth1
```

- Gateways, cluster members and VSX members: the main IP and every interface IP. Clusters:
  the VIP and every cluster interface VIP. `0.0.0.0` is left out.
- Feed object settings: Format **Flat List**, Data type **IP Address**, Delimiter
  **space**, Data column **1**, Ignore lines with prefix **#**. Over the API:
  `add network-feed ... feed-format "Flat List" feed-type "IP Address" fields-delimiter " "
  data-column 1 ignore-lines-that-start-with "#"`.
- The feed URL must be reachable from the gateways over HTTP(S), so serve the copy at
  `fw_feed` (`all_firewalls.txt`) from a web server. It is only refreshed together with
  `inventory.json`, so a bad run never shrinks it.
- A Network Feed object takes up to 50,000 addresses; more is reported as a failure.

## The summary mail

Every run (unless `-ne`) sends one mail, `<subject> - Summary`, with the totals, the
management and gateway inventory, the threat report, the VPN communities and the failures
(tables capped at `email_rows`), the PDF attached, and a link to the uploaded files (or
where they are on the server).

## Upload (optional)

With `upload_url` set, every full run (all domains) PUTs every file under `output/` to
`<upload_url><host name>/<folder>/<file>` with `Authorization: Bearer <upload_token>`,
`mail/mail.json` last, then deletes what the run did not write there. A `-g` run uploads
only its own files. `upload_mirrors` repeats the upload on more servers. An nginx location
that works with it:

```nginx
map $http_authorization $inventory_upload_ok {
    default                 0;
    "Bearer CHANGE_ME"      1;   # the same value as upload_token
}

server {
    # ... listen / server_name / TLS ...

    location /inventory-upload/ {
        if ($inventory_upload_ok = 0) { return 401; }
        alias /var/www/inventory/;
        dav_methods          PUT DELETE;
        create_full_put_path on;
        dav_access           user:rw group:r all:r;
        client_max_body_size 200m;
        autoindex            on;
        autoindex_format     json;
    }
}
```

## Configuration (`config.py`)

| Setting | Default | Effect |
|---|---|---|
| `exclude_domains` | `[]` | Domain IPs never targeted |
| `max_workers` / `group_workers` | 16 / 4 | Domains worked on at once / group lookups per domain |
| `show_concurrency` | 5 | `mgmt_cli show` calls running at once across all threads |
| `show_attempts` / `show_retry_delay` | 3 / 10 | Tries for a `show` that times out, 10 s then 20 s apart |
| `cmd_timeout` | 120 | Seconds per `mgmt_cli` / `queryDB_util` / `cprid_util` call |
| `target_min_ratio` | 0.5 | Exporter files and the feed are only replaced when this run reached this share of the last run's gateways |
| `object_types` | `network, host, service-tcp, service-udp` | Object types exported, one file each |
| `vpn_community_types` | `meshed, star` | VPN community types read; `[]` for none |
| `external_probe` | `8.8.8.8` | Address whose route names each gateway's external interface |
| `querydb_user` / `querydb_password` | `admin` / `admin` | `queryDB_util` login for VSX members (masked in the log) |
| `mail_to` / `mail_cc` / `mail_server` / `mail_from` | empty / `inventory@example.com` | Mail settings; a mailing run refuses to start without them |
| `upload_url` / `upload_token` / `upload_mirrors` | empty | Optional upload targets |

## Running from cron

```cron
0 0 * * SUN /home/admin/inventory/inventory.py
```

Gaia regenerates the `admin` crontab, so add the job with `crontab -u <user> -e`. No
`CP.sh` prefix, redirect or `cd` is needed: every command sources
`/etc/profile.d/CP.sh` itself, paths are derived from the script's folder, and with no
terminal attached nothing is written to stdout / stderr (it all goes to `log.log`).

## Tests

The tests use canned API replies, so they run anywhere with Python 3.7+ and no Check Point
binaries (Gaia itself has no `unittest`):

```bash
cd inventory
python -m unittest discover -s tests -v
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how the code is organized.
