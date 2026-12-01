# Check Point Utilities

Tools for operating Check Point Multi-Domain and Security Management environments at
scale. Each tool lives in its own folder with its own README.

| Tool | What it does |
|---|---|
| [bulk](bulk/) | Run a command, or copy and start a file, on every gateway of an MDS or SMS in parallel over CPRID, with JSON / HTML / PDF reports and a summary email |
| [inventory](inventory/) | Read-only inventory of an MDS or SMS: gateways, management servers, hardware / versions / Jumbo, threat blades, topology, network groups, objects and VPN communities, as JSON / CSV, Prometheus targets, network feeds, a PDF and a summary email |

All tools run on the management server in expert mode, use only the Python standard
library that ships with Gaia, and include unit tests that run on any workstation.
