# ike_expire: architecture

Python 3, standard library only, run on the management server in expert mode. Every Check
Point command goes through one function, `certs.sh`, which runs it in bash with
`/etc/profile.d/CP.sh` sourced. The tests swap that function for canned output.

## Run order (`ike_expire.run`)

1. **`prepare`** creates the output folder and removes the last run's four files (only those).
2. **`certs.collect`** builds the certificate rows:
   - `mdsstat` → `parse_mdsstat` reads the table by its column headers: `[(CMA, CPCA state)]`.
     Exit code 127 / "command not found" means an SMS, whose own ICA is the only one.
   - `cma_domains` maps CMA names to domains with paged `mgmt_cli -r true show-domains`. On
     failure the CMAs are listed by name.
   - `-d` filters by domain or CMA name. A CMA with CPCA `down` is a failure. Any other state
     is skipped and logged.
   - Per CA: `mdsenv <cma>; cpca_client lscert -stat Valid -kind IKE` → `parse_lscert`
     (Subject, Status / Kind / Serial, Not_Before / Not_After, several date formats).
     `gateway_name` takes the CN without " VPN Certificate", and `status` gives `expired` /
     `critical` / `expiring` / `ok`. Rows are de-duplicated per (domain, serial, subject) and
     sorted by days left.
   - Returns `(rows, checked CA labels, failure strings)`.
3. **`write_files`** writes the CSV / PDF (per `config.files`) and the HTML page, which links
   to them.
4. **`upload.write_summary`** writes `summary.json`.
5. **`upload`** (`Uploader.publish`) runs only for full runs with `upload_url` set.
6. **`Mail.send`** runs unless `-ne`. A mail failure is logged and makes the exit code `2`.
7. Summary lines go to the log. The exit code is `2` if any CA failed or the mail / upload
   failed, otherwise `0`.

## Modules

| Module | Role |
|---|---|
| `ike_expire.py` | `main()` (logger, exit codes), `run()` (the steps above), `prepare`, `write_files`, `upload` |
| `args.py` | argparse, the help text, threshold and mail / upload settings checks; `-d` sets `partial` (no upload) |
| `config.py` | Every setting; ends by importing `config_local` overrides |
| `certs.py` | `sh`, the `mdsstat` / `lscert` parsers, `cma_domains`, `collect`, `status`, `counts` |
| `report.py` | `write_csv`, `write_pdf` (table pages with a header row and footers), `write_html` (data embedded as JSON in a single-file page) |
| `pdf.py` | A minimal PDF writer: standard Type 1 fonts, text, rectangles, lines, Flate-compressed pages |
| `mail.py` | `Mail`: plain text and HTML bodies, attachments, `page_link` |
| `upload.py` | `write_summary`, `Uploader`: PUT / GET listing / DELETE with retries, mirrors |
| `log.py` | `log.log` (fresh each run); every line carries a short run ID |
| `version.py` | `BUILD`, shown in the log, the page, the PDF, the mail and `summary.json` |

## Design notes

- **Read-only by construction.** The only commands are `mdsstat`, `mdsenv`, `cpca_client
  lscert` and `mgmt_cli -r true show-domains`. No session is opened and nothing is published.
- **Partial runs never upload.** The server folder holds one host's full list, and a `-d` run
  would replace it with a subset.
- **Upload order.** `summary.json` is uploaded last, and stale files are deleted only after
  everything else succeeded. nginx writes each PUT to a temporary file and renames it, so a
  reader sees the old run or the new one, never a mix.
- **HTML safety.** The rows are embedded with `</` escaped, and the page escapes every value
  before inserting it.
