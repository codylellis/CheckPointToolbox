# rename

Rename Check Point gateways and cluster members from a CSV. For each one, rename makes the
**Gaia hostname**, the **SmartConsole object name**, the **SIC name** and the **IKE (VPN)
certificate** match the new name. It does this without restarting firewall services or
interrupting traffic (sk86521: only CPD is restarted). It then checks SIC, installs policy,
writes a report and mails it.

> **rename changes gateways when run with `-x`.** Without `-x` it is a read-only preview.
> Run a preview first, then try `-x -l 1` on a lab gateway or a single row.

## Features

- **One CSV, three formats:** look objects up by management IP or by current object name;
  set the hostname and object name together or separately.
- **Preview by default:** every row is resolved and checked (name rules, duplicates, name
  collisions, SIC health, CPRID reachability, the loaded policy, cluster state), and the
  report says what `-x` would do.
- **No traffic interruption:** SIC is reset with `cp_conf sic init <key> norestart` and a CPD
  restart only. `cpstop`, `cpstart`, `cprestart`, `cpconfig`, `fwm sic_reset` and `reboot` are
  never used.
- **Clusters done safely:** members go one at a time, STANDBY first. Each member is verified,
  and the cluster must be healthy again, before the next one starts. Policy is installed once
  per cluster, after all its members.
- **IKE certificate renewed:** internal-CA certificates still carrying the old name are
  replaced with `CN=<new name> VPN Certificate`. Alternate names are kept, and a case-only
  change (GW1 to gw1) is handled (sk172610).
- **Verified end to end:** after the change, rename checks that SIC is communicating, that the
  SIC DN carries the new name, the hostname, and that `fw stat` shows the same policy as before
  (a changed policy is a loud failure). After the install it checks that the gateway has the
  new certificate.
- **Re-runnable:** a half-finished row is picked up where it stopped; anything already done
  shows as `no change`.
- **One-time passwords never leak:** a fresh random SIC activation key is used for each reset.
  It is masked in the log, the report, the saved scripts and the mail, and the script that
  uses it on the gateway deletes itself.
- **Standard library only** (Python 3.7+), because Gaia ships no third-party packages.

## How a run works

| Stage | What happens |
|---|---|
| Resolve | Per domain (on an MDS: every domain except `exclude_domains` and Global), one `show gateways-and-servers` finds the object that owns each IP or name: a gateway, a cluster member, or a cluster (its VIP). VSX, Scalable Platform, non-Gaia, externally managed and pre-R81.20 objects are skipped. Domains active on another MDS are listed, not checked. |
| Preflight | Names are valid and not reserved, no duplicates in the CSV, no other object already has the new name, `test-sic-status` is communicating, and CPRID reaches the gateway (hostname, SIC state, `fw stat`, `cphaprob state` in one call). The IKE certificates of a gateway or cluster object are read. A row with nothing to do is `no change`. |
| Hostname | `clish -sc "set hostname <new>"` through `cprid_util`, verified. |
| Object name | `set simple-gateway` / `set simple-cluster` with `new-name`; a member through `members.update.1.new-name` (or dbedit, see `member_rename_method`). Published. |
| SIC reset | A script on the gateway (`cp_conf sic init <key> norestart`, CPD stop / start), started detached. Then `reset-sic` and the one-time password on the management side, published. |
| Verify | SIC communicating, DN CN equals the new name, hostname, SIC state, the same policy loaded, and for a member a healthy cluster. |
| IKE certificate | Each internal-CA certificate whose DN is not `CN=<new name> VPN Certificate,<ICA DN>` is removed and added again under the same name, with the same alternate names. Published. |
| Policy | `install-policy` of the installed package: access first, then threat prevention as a separate install. Once per gateway, once per cluster. Then `myself_objects.C` on each gateway or member must show the new certificate DN. |
| Report | `output/`: `report.html`, `summary.csv`, `changes.json`, `failures.json`, the gateway scripts, and a zip of them that the mail attaches. |

Rows are processed one after the other: it is a risky change, so clarity wins over speed. A
failure stops that gateway or cluster, never the whole run.

## Requirements

- A Check Point Security Management Server or Multi-Domain Server, **R81.20 or later**
  (`reset-sic` does not exist before it), in expert mode, as `admin`. Developed and tested on
  R82.10 Multi-Domain.
- Gaia gateways and ClusterXL clusters with working SIC. VSX and Scalable Platform are not
  supported.
- CPRID (TCP 18208) from the management server to the gateways.
- The Python 3 that ships with Gaia (3.7 or later). No packages to install.
- An SMTP relay for the summary mail, or run with `-ne`.

## Install

```bash
# on the management server, expert mode
mkdir -p /home/admin/rename && cd /home/admin/rename
# copy the *.py files and renames.csv here (tests/ is not needed on the server)
dos2unix -q *.py renames.csv    # if the files were copied from Windows
chmod +x rename.py
vi config.py                    # set mail_to / mail_server (or always run with -ne)
```

Site-specific values can go in `config_local.py` next to `config.py` instead: any name set
there replaces the default, and the file is git-ignored.

## The CSV

`renames.csv` next to `rename.py` is used when `-f` is not given. A header row is required
(any letter case, any column order); spaces around values are ignored, Windows line endings
are fine, and blank lines and lines starting with `#` are skipped.

```csv
# 1) by current object name: sets the hostname and the object / SIC name
Current Name,New Name
GW-1,GW-1-complete
CXL-1,CXL-1-complete

# 2) by management IP: sets the hostname and the object / SIC name
IP Address,New Name
192.0.2.245,GW-1-complete

# 3) by management IP, with a separate Gaia hostname and object / SIC name
IP Address,Gaia Name,SIC Name
192.0.2.245,gw1,GW-1
```

`Old Name`, `Object Name` and `Name` are accepted for `Current Name`, and `Gaia Name` + `SIC
Name` can be combined with `Current Name` too.

| Column | Meaning |
|---|---|
| IP Address / Current Name | Identifies the gateway, cluster member or cluster object (by its VIP). A cluster row renames only the cluster object and its IKE certificate (no SIC, no hostname) and installs policy. |
| New Name | Sets both the Gaia hostname and the object / SIC name. |
| Gaia Name | The new Gaia hostname: letters, digits and hyphens. Ignored for a cluster row. |
| SIC Name | The new object name; the CN of the SIC DN must end up equal to it. |

To rename a whole cluster, list its members and the cluster object; rename orders them
itself.

## Usage

```bash
./rename.py                          # PREVIEW renames.csv, mailed
./rename.py -ne                      # preview, no mail
./rename.py -x -l 1                  # apply: the first row that needs a change only
./rename.py -f other.csv -x          # apply a specific CSV
./rename.py -x --no-install          # apply, but install no policy
./rename.py --domain Branch          # only look in this domain (repeatable)
./rename.py -h                       # full help
```

| Flag | Meaning |
|---|---|
| `-f` | CSV path (default `renames.csv` next to `rename.py`, `csv_file` in `config.py`). |
| `-x`, `--apply` | Make the changes. Without it nothing is changed. |
| `-l N` | Change at most N rows (the first that need a change); the rest are `over limit`. |
| `--no-install` | Skip the policy install. |
| `--domain` | Only look in this domain (repeatable). |
| `-o` | Output directory (default `output/` next to `rename.py`). |
| `-ne` | Send no mail. The files are still written. |
| `-sub` | Subject base (default `Check Point \| rename`); ` \| preview`, ` \| changes made` or ` \| no changes made` is added. |
| `-d`, `--debug` | Also log every API call (one-time passwords masked). |

**Exit code:** `0` clean, `1` crash or unusable CSV, `2` finished with failures (or domains
not checked, or the mail not sent), `3` another run holds `rename.lock`, `130` Ctrl-C.

Follow a run with `tail -F log.log`. Only a one-line hint and the final summary line go to
stdout. Only one run at a time: a lock is taken before anything else.

### Things to know

- **VPN peers that know a gateway by its certificate DN** (externally managed or third-party
  peers) need the new DN after the rename. The preflight warns when the VPN, Mobile Access or
  Identity Awareness blade is on.
- **The new IKE certificate reaches the gateway only with a policy install.** With
  `--no-install`, install the policy yourself afterwards.
- **A member whose SIC is already broken is not touched** (the preflight needs healthy SIC).
  Fix SIC by hand, then run again.
- **If a SIC reset is interrupted,** the row's message says what was done and the steps to
  finish by hand. Setting a fixed `sic_otp` makes that easier, at the cost of a known key.
- **Certificates from other CAs, or internal-CA certificates with a custom CN,** are reported
  and never touched.

## Configuration (`config.py`)

| Setting | Default | Effect |
|---|---|---|
| `mail_to` / `mail_cc` / `mail_server` | empty | Recipients and SMTP relay. rename refuses to start without them unless `-ne`. |
| `mail_from` / `mail_subject` | `rename@example.com` / `Check Point \| rename` | Sender and subject base. |
| `mail_max_size` | 25 MB | A mail over this (or over the server's advertised SIZE) goes out without the zip and says where the files are. |
| `csv_file` | `renames.csv` | The CSV used when `-f` is not given. |
| `exclude_domains` | `[]` | Domains never touched (Global never is). |
| `sic_otp` | `''` | `''`: a fresh random one-time password for each SIC reset. Set a value to use a fixed one. |
| `sic_wait` / `sic_poll` | 180 / 3 | Seconds in total to wait for SIC (and CPRID) to come back, and the poll interval. |
| `cpd_wait` | 10 | Seconds CPD gets to come back after its restart before the one-time password is set. |
| `otp_attempts` / `otp_retry_wait` | 4 / 15 | A refused one-time password is retried. |
| `install_timeout` / `install_attempts` | 900 / 2 | Seconds an install-policy task may take, and tries per install. |
| `member_rename_method` | `api` | `api`, or `dbedit` (legacy) for cluster members. |
| `sic_name_fix` | `False` | If the SIC DN still has the old CN after trust is back, `True` rewrites it with dbedit and resets SIC once more. Not needed on the versions tested. |
| `ike_cert_renew` | `True` | Replace the IKE certificate with one for the new name; `False` only warns. |
| `ike_cert_cn` | `{name} VPN Certificate` | The CN an IKE certificate must have (SmartConsole's default). |
| `cert_wait` | 60 | Seconds the internal CA gets to issue the new certificate. |
| `cmd_timeout` / `session_timeout` | 120 / 1800 | One command, one API session. |

## Output (`output/`, cleared at the start of every run)

| File | Content |
|---|---|
| `report.html` | The run in one page (light and dark theme). |
| `summary.csv` | One line per CSV row: IP, domain, object type, old / new hostname, object name, SIC DN and IKE certificate DN, SIC status, policy package, policy install, status, message, duration, warnings. |
| `changes.json` | What was (apply) or would be (preview) changed, with the steps taken. |
| `failures.json` | Rows with a problem. |
| `<ip>_<name>.sh` | The commands run on that gateway, one-time password redacted. |
| `dbedit_*.txt` | Only when a dbedit method ran. |
| `rename_<time>.zip` | All of the above; what the mail attaches. |

**Row status:** `would change` (preview), `no change`, `renamed`, `over limit`, `skipped`,
`invalid`, `not found`, `partial` (something was changed and something failed: read the
message), `failed`.

## Tests

```bash
python -m unittest discover -s tests
```

The tests run on any workstation, Windows included: the management server, the gateways and
the mail server are fakes. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how the code
is organized and the Check Point behaviour it relies on.
