# Netskope Log Analyzer

A zero-dependency, single-file HTML diagnostic tool for analyzing Netskope Client log bundles. Runs entirely in the browser — no installation, no server, no data transmitted.

---

## Quick Start

1. Download **`index.html`** from this repo (or the versioned file for the latest release from [`releases/`](releases/)).
2. Open it in any modern browser (Chrome, Edge, Firefox, Safari).
3. Drop a Netskope Client log ZIP onto the drop zone.
   No ZIP? Drop just the **`nsdebuglog.log`** (or several loose logs, e.g. `nsdebuglog.log` + `nsdebuglog.1.log`, `.gz` accepted). Log-based tabs and findings work; config/device panels need the full bundle.
   All rotated `nsdebuglog.N.log` / `npadebuglog.N.log` files in the ZIP are loaded, not only the latest.
4. Start on the **Findings & Recommendations** tab.

`index.html` is always the current version. Prior releases are archived in the [`releases/`](releases/) folder.

---

## Features

### Device Bar
A pinned header that persists across all tabs, showing the most important context at a glance:

| Chip | What it shows |
|---|---|
| HOST | Device hostname and OS version |
| USER | Authenticated user and tenant |
| CLIENT | Netskope Client version and release tag |
| TENANT | Tenant name (shortened) and Tenant ID or Org Key |
| GATEWAY | Active PoP and tunnel status |
| STEERING | Steering configuration and traffic mode |
| FINDINGS | Count and severity of detected issues |
| LOG RANGE | Date range of loaded logs, plus file count and line count |

### Tabs

| Tab | Purpose |
|---|---|
| 🔍 **Findings & Recommendations** | Detected issues ranked by severity with evidence links and recommended actions |
| 📊 **Log Summary** | Histogram, file inventory, and log-level breakdown |
| 📋 **Log Viewer** | Virtual-scroll log viewer with filter, regex, invert, and per-finding quick-jump. **🧾 Domains & Binaries** lists every domain and binary (Windows `.exe` and macOS process names) found in the shown lines, current file or whole bundle; select some or all and copy them one per line or comma-separated |
| 🔄 **Traffic** | Steering events, bypass activity, and tunnel transitions |
| 🌐 **GSLB** | Gateway selection history and PoP switching analysis |
| 🔒 **NPA** | Private Access tunnel events and connectivity status |
| 🛡️ **EPDLP** | Endpoint DLP events extracted from client logs |
| 🤖 **AI Discovery** | Detected AI agents, browser and editor extensions, local LLM servers, and (R143+) per-agent network telemetry |
| ⚡ **Flow Path** | Step-by-step connection flow visualization |
| 📈 **Timeline** | Event timeline and lifecycle strip |
| 🔬 **PCAP** | Packet capture summary (when included in log bundle) |
| ⚙️ **Config Files** | Raw config file viewer (steering, policy, device info) |
| 💻 **Device Details** | Enrollment status, network interfaces, DEM probes, and full system info |

### Findings Engine
- Pattern-based detection across all log files simultaneously
- GTF (Group Troubleshooting Framework) checks run alongside native patterns
- Findings are severity-ranked: Critical → High → Warning → Info
- Each finding card links directly to matching log lines via **↗ Log Viewer**
- Evidence is collapsed by default to keep the view clean

### Export
Generate a self-contained HTML diagnostic report from any loaded log bundle — includes Case Summary, all findings with severity, device info, enrollment state, network interfaces, EPDLP/SD-WAN/DEM sections, and the log file inventory.

Tick **🕶 Anonymize exports** to replace identifying data with aliases in both HTML reports and in findings copied to a case: users (`usuario-1`), devices (`equipo-1`), IPs (`ip-privada-1`, `ip-publica-1`), tenant (`tenant-1`), and also domains, MACs, serial numbers, private apps and internal hosts. The same value gets the same alias in every export of a loaded bundle. Public site names, process names and log wording are kept, so review the report before sharing it. With a loose log (no ZIP) there are no config files to learn the device and user names from, so detection relies on patterns alone and needs a closer look.

---

## Repository Structure

```
index.html          ← current version (download this)
releases/           ← archived releases (netskope_log_analyzer_vX.Y.Z.html)
tests/              ← browser tests (not needed to use the tool)
```

`index.html` on `main` is always the latest release. Prior versions in `releases/` are provided for rollback — download the specific file and open it directly in your browser.

---

## Requirements

- A modern browser (Chrome 90+, Edge 90+, Firefox 88+, Safari 15+)
- A Netskope Client log bundle (ZIP exported from the client or collected via support tools)

No internet connection is required after downloading the tool. All analysis runs locally — no log data is ever uploaded or transmitted. The page also carries a Content Security Policy that makes the browser refuse network requests from it.

---

## Tests

The tool itself has no dependencies. The browser tests need Node.js 22+:

```
npm ci
npx playwright install chromium
npm test
```

---

## License

Apache 2.0 — see [LICENSE](LICENSE).

---

## Support

This tool is maintained by the Netskope SE team. For issues or feature requests, open a GitHub Issue on this repository.
