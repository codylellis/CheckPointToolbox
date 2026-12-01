# inventory: architecture

Python 3, standard library only, run on the management server. `Generator` in
`inventory.py` is one object built from mixins, one per module. Each mixin adds
methods; they share state through `funcs.State`.

```
Generator(Arguments, Checkpoint, Management, MgmtInventory, GwInventory, Groups, Objects,
          Output, Report)                                                Report(Mail)
```

## Run order (`Generator.run`)

1. **`args()`** parses and validates the command line (`-V` prints the build and exits).
2. **`cleanup()` / `createdir()`** remove what an unfinished run left (`output.staging/`, a
   half-swapped `output.old/`) and create an empty `output.staging/`. `output/` is not
   touched.
3. **`targets()`**
   - `domains()`: `mdsstat` CMA IPs minus `exclude_domains`, or the `-m` list.
   - `gateways(domain)`, one thread per domain: simple gateways, cluster members and VSX
     members (`queryDB_util`). Externally managed gateways are only recorded;
     `interoperable(domain)` reads third-party devices.
   - `testconn(domain, ip)`, one thread per gateway: a TCP connect to the CPRID port.
     Gateways that don't answer drop out of the inventory.
   - `mgmtservers()` lists every management server; `mgmtconnectivity()` probes each one
     (except CMA / CLM) from the right CPRID context (see below).
   - `mgmtinventory()` / `gwinventory()`, one thread per responsive server or gateway, run a
     read-only script over `cprid_util rexec` (`cpstat os`, hostname, Jumbo take, the route
     to `external_probe`, threat blade status) and parse it.
4. **`exportgroups()`** flattens every network group to IP leaves (`groups.GP` walks the
   tree, with lookups cached per domain).
5. **`exportobjects()`** lists every local host, network and TCP / UDP service, in one
   read-only API session per domain.
6. **`exportvpn()`** reads every meshed / star community and resolves each gateway's VPN
   domain, reusing the group export.
7. **`writefiles()`** writes every report into the staging folder (`Report._write`: a
   `.json` + `.csv` pair, skipped when empty), the PDF, the zip and `mail.json`, then swaps
   staging into `output/` (`funcs.swap_dirs`, undone if the second rename fails), then
   uploads and mails from the final `output/`. A `-g` run merges its files into `output/`
   instead (`funcs.merge_dirs`) and removes only the stale files that `-g` owns
   (`report.FW_MGMT_FILES`).

Every stage is timed (`State.section(key)`); `main()` writes `timing.txt` from a `finally`.
Every stage and every domain catches its own errors into `self.failures`, keyed like
`domain:<ip>`, `objects:<ip>`, `gwinventory:<ip>`. `main()` returns 2 when there are any.

## Modules

| Module | Role |
|---|---|
| `inventory.py` | `Generator`, the stage order, `main()` and its exit codes, `cli()` (quiet from cron) |
| `args.py` | argparse, the help text (with the full output file list), mail / upload checks |
| `config.py` | Every setting; ends by importing `config_local` overrides |
| `funcs.py` | `State`, stage timing, `swap_dirs` / `merge_dirs`, `runcmd` (bash with `CP.sh` sourced; credentials and session IDs redacted), `_mgmt_json` / `_mgmt_cli` (concurrency slots and retries for `show` calls; the whole process group is killed on a timeout), `_list_objects` (pagination), thread pools, `atomic_write`, logging and the cron-quiet helpers |
| `checkpoint.py` | Domains, gateways, clusters, VSX, externally managed gateways, interoperable devices |
| `output.py` | The CPRID connectivity test |
| `management.py` | `mgmtservers()` (`management.json`), `reported_management()` (the `-g` view) |
| `mgmtinventory.py` | The management server inventory over CPRID, each from its own context |
| `gwinventory.py` | The gateway inventory and threat report over CPRID (Gaia and SMB) |
| `groups.py` | Network group flattening (`GP`, `Groups`) |
| `objects.py` | Local hosts, networks and services; `KEEP_FIELDS` (the settings that recreate each type) |
| `vpn.py` | VPN communities: paged listing, `redact_secrets`, flattened community settings and resolved VPN domains |
| `report.py` | `writefiles()`: every report, the exporter target files (guarded by `target_min_ratio`), the network feeds, `run.json`, the PDF, then the mail files |
| `mail.py` | `mailfiles()` (PDF, zip, `mail.json`), `ugotmail()` (the summary mail, size-checked against `mail_max_size` and the server's SIZE), `remail()` (`-r`) |
| `upload.py` | `Uploader`: PUT / JSON listing / DELETE against an nginx WebDAV location, retries, mirrors, stale-file clean-up |
| `pdf.py` | A standard-library PDF writer; `SECTIONS` lists which reports become tables (also a standalone CLI) |
| `version.py` | `BUILD`, shown in the log, mail, PDF footer, `run.json`, `mail.json` and `timing.txt` |

## Concurrency

Every stage works per domain on a thread pool (`max_workers`); the inventories and the
connectivity test work per gateway. Shared containers are only extended under their lock,
or written once per key. However many threads run, no more than `show_concurrency`
`mgmt_cli show` calls run at once (`funcs.show_slots`); a show that times out is retried
`show_attempts` times, waiting outside the slot between tries.

## Records

**Object** (`objects/hosts|networks|services_tcp|services_udp`): `domain, type, name, uid,
address` (the port for a service), `comments, object` (the settings that recreate it:
`objects.KEEP_FIELDS`), `tags`. Only the domain's own objects; Global and predefined ones
are left out.

**objects/run.json**: `build, finished, target, mode` (MDM / SMS), `scope`, `domains,
object_types, object_files`. A `-g` run writes none and keeps the full run's.

## Check Point API behaviour

- A `read-only true` login rejects `session-name` / `session-comments` /
  `session-description`.
- In a read-only session every object reads `read-only: true`, so locality is decided by
  `domain.domain-type` (`domain` = local, `global domain` = Global, `data domain` =
  predefined).
- `show simple-cluster` returns at most 50 interfaces unless given `limit-interfaces`.
- VSX cluster members are not in the API; `queryDB_util` reads them.
- `cprid_util rexec -rcmd /bin/bash -c '<script>'` runs on Gaia and SMB alike. It reports
  the `NULL BUF` condition (sk174346) on stdout.
- `cprid_util` only reaches a host from the context whose ICA signed its SIC. The MDS
  level (no `mdsenv`) reaches the other MDS / MLM servers, Global SmartEvent and itself,
  but not a gateway; `mdsenv <domain>` reaches that domain's gateways. `mdsenv <MDS IP>`
  prints "There is no Domain Management Server" and keeps the current context, so the MDS
  level is "no `mdsenv`", never `mdsenv <ip>`.

## Tests

Harnesses replace `_mgmt_json` / `runcmd` with canned replies keyed on the command words
(`CheckpointHarness`, `ObjectsHarness`, `ManagementHarness`, `GwInventoryHarness`), and
the upload tests run against a local WebDAV server, so the whole suite runs without Check
Point binaries.
