# Check Point Utilities

Tools for operating Check Point Multi-Domain and Security Management environments at
scale. Each tool lives in its own folder with its own README.

| Tool | What it does |
|---|---|
| [admin_audit](admin_audit/) | Find Management administrators with no SmartConsole or API login in N days from the audit logs, report them, and optionally warn them by email and delete them after repeated scheduled audits, with CSV / JSON / HTML reports, a summary email and optional upload |
| [bulk](bulk/) | Run a command, or copy and start a file, on every gateway of an MDS or SMS in parallel over CPRID, with JSON / HTML / PDF reports and a summary email |
| [inventory](inventory/) | Read-only inventory of an MDS or SMS: gateways, management servers, hardware / versions / Jumbo, threat blades, topology, network groups, objects and VPN communities, as JSON / CSV, Prometheus targets, network feeds, a PDF and a summary email |
| [ike_expire](ike_expire/) | Read-only report of every Internal CA's valid IKE (VPN) certificates and when they expire, as a filterable HTML page, CSV and PDF, with a summary email and optional upload |
| [log_filter](log_filter/) | Summarize Check Point logs by any fields (destination, service, user, rule, ...) on the management or log server, with filters, time windows and grouping, as CSV / JSON / PDF with a summary email and optional upload; on an MDS, whole domains are read on their log servers over CPRID and added up |
| [password](password/) | Rotate the admin, expert and GRUB passwords on every gateway (full Gaia and SMB) with bulk, and check them with a real SSH login |
| [rename](rename/) | Rename gateways and cluster members from a CSV (Gaia hostname, object name, SIC name and IKE certificate) without interrupting traffic: preview by default, SIC reset with only CPD restarted, cluster members one at a time, policy install, a report and a summary email |

All tools run on the management server (or the gateway) in expert mode, use only what
ships with Gaia (bash and the Python standard library), and include unit tests that run
on any workstation.
