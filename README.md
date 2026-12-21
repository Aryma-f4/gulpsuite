<div align="center">

<img src="assets/logo.png" alt="Gulpsuite Logo" width="120" height="120" />

# Gulpsuite (`v0.3.1`)

> ***"Gulp it before burp"***

**Ultra-Fast, Lightweight Native Rust Web Security Testing, DAST Vulnerability Scanner, Nuclei YAML Engine & HTTP/HTTPS/WebSocket Interception Proxy Suite**

[![Latest Release](https://img.shields.io/github/v/release/Aryma-f4/gulpsuite?style=flat-square&color=f56700&label=release)](https://github.com/Aryma-f4/gulpsuite/releases/latest)
[![Listed in Awesome Reverse-Engineered](https://img.shields.io/badge/listed%20in-awesome--reverse--engineered-ffb000?style=flat-square&labelColor=0e0f0d)](https://github.com/alexgaoth/awesome-reverse-engineered)
[![Build Status](https://img.shields.io/github/actions/workflow/status/Aryma-f4/gulpsuite/release.yml?style=flat-square&label=installers)](https://github.com/Aryma-f4/gulpsuite/actions)
[![Rust](https://img.shields.io/badge/rust-1.89%2B-f56700?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![Memory Footprint](https://img.shields.io/badge/RAM-~50%20MB%20idle-1f883d?style=flat-square)](#why-gulpsuite-performance--memory-benchmarks)
[![Cold Start](https://img.shields.io/badge/startup-%3C%200.2s-0068b5?style=flat-square)](#why-gulpsuite-performance--memory-benchmarks)
[![Platforms](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-5b4fff?style=flat-square)](https://github.com/Aryma-f4/gulpsuite/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-2ea44f?style=flat-square)](LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=flat-square)](CONTRIBUTING.md)
[![Code of Conduct](https://img.shields.io/badge/Contributor%20Covenant-2.1-4baaaa.svg?style=flat-square)](CODE_OF_CONDUCT.md)

[**Download v0.3.1 Installers**](https://github.com/Aryma-f4/gulpsuite/releases/tag/v0.3.1) · [**What's New in v0.3.1**](#-whats-new-in-v031) · [**Screenshots**](#-visual-tour--screenshots) · [**Performance Benchmarks**](#why-gulpsuite-performance--memory-benchmarks) · [**Contributing**](CONTRIBUTING.md) · [**Security Policy**](SECURITY.md)

</div>

---

## Overview

> ***"Gulp it before burp"***

**Gulpsuite** is a native, cross-platform web application security testing workbench, MITM HTTP/1.1, HTTP/2, TLS & WebSocket interception proxy, automated DAST vulnerability scanner, native ProjectDiscovery Nuclei YAML template engine, worldwide CVE/OSV auditor, fuzzer, and request manipulation suite written 100% in Rust (`eframe` / `egui` + `tokio` + `rustls` + `rcgen`).

Designed for bug bounty hunters, penetration testers, red teams, and AppSec engineers who want a **full-featured desktop security suite that launches in `< 0.2 seconds` and uses `~50 MB` of RAM** without runtime garbage-collection pauses or multi-gigabyte memory bloat.

---

## ✨ What's New in `v0.3.1`

- **Smaller downloads:** the Gulpsuite program is about 38% smaller, the bundled Chromium ships only its English files, and the macOS `.dmg` for Apple Silicon is 120 MB instead of 188 MB.
- **Calmer Proxy history:** scan, Intruder and Repeater requests are listed in the **Logger** and no longer flood Proxy **HTTP history**, and the row you select stays selected.
- **Better crash reports** ([#9](https://github.com/Aryma-f4/gulpsuite/issues/9)): on Linux and macOS, stopping Gulpsuite with Ctrl+C, `kill` or a logout is no longer reported as a crash, and a real crash report names the signal that ended it.
- **Cleaner Windows setup:** it no longer runs a temporary script or hidden processes, and it states its publisher and version.

See the [v0.3.1 changelog](CHANGELOG.md#031).

### `v0.3.0`

- **Logged-in scans** ([#5](https://github.com/Aryma-f4/gulpsuite/issues/5)): scan as a signed-in user with the browser's current session, a username and password, a recorded login, or a token header. The scan checks its session as it goes, logs in again when it can, pauses when it cannot, and never requests logout links. See [Logged-in scans](docs/logged-in-scans.md).
- **JavaScript crawl** ([#5](https://github.com/Aryma-f4/gulpsuite/issues/5)): scans crawl single-page apps with the bundled headless Chromium. It clicks and fills forms with safe values, audits the app's XHR and `fetch` calls with their real method and body, stays in scope, and never clicks logout or destructive controls. The new **Crawl paths** tab shows every path it took. If the browser cannot start, the scan falls back to the HTTP crawl. See [Browser crawl](docs/vulnerability-classes.md#browser-crawl-javascript).
- **Safer scans:** neither crawl follows or submits links and forms that read as destructive or as spending money, **Stop** stops every request at once, and **Application login** now logs in before the crawl.
- **Crash reporter:** after a crash, Gulpsuite saves a crash report, with best-effort redaction, and offers to open a prefilled GitHub issue for you to review and submit yourself, and it never sends anything on its own. Where reports are kept and what is redacted: [Crash reports](SECURITY.md#crash-reports).

See the [v0.3.0 changelog](CHANGELOG.md#030).

### `v0.2.9`

- **Security fix: Live audit crash** ([GHSA-v3c9-62f2-jr83](https://github.com/Aryma-f4/gulpsuite/security/advisories/GHSA-v3c9-62f2-jr83), [#4](https://github.com/Aryma-f4/gulpsuite/issues/4)): a response with multibyte UTF-8 text, such as `é`, could crash Gulpsuite while Live audit was running. Upgrade if you browse untrusted sites through the proxy.
- **Fewer false positives** ([#5](https://github.com/Aryma-f4/gulpsuite/issues/5)): missing security headers are rated like Burp (HSTS Low, the rest informational), HSTS is reported only on HTTPS, and cookie flags are read from the cookie's attributes.
- **XSS behind GET search forms is found** ([#3](https://github.com/Aryma-f4/gulpsuite/issues/3)).
- **Built-in browser:** starts on Ubuntu 23.10+ with its sandbox on ([#5](https://github.com/Aryma-f4/gulpsuite/issues/5)), and loads pages on Windows per-user installs.
- **Windows:** silent installs honour `/D=<folder>`, and the status bar shows memory use.

See the [v0.2.9 changelog](CHANGELOG.md#029).

### `v0.2.8`

- **Real scan tiers and a live audit view:** Lightweight, Fast, Balanced and Deep now change attack strength, report threshold, insertion points and page caps, with confirmed time-based and true/false detection. **Dashboard → Audit items** shows each address's rules, requests and issues live. See [Scan tiers and rules](docs/vulnerability-classes.md).

See the [v0.2.8 changelog](CHANGELOG.md#028).

### `v0.2.7`

- **Choose vulnerability classes** ([#3](https://github.com/Aryma-f4/gulpsuite/issues/3)): Limit a scan's active phase to selected built-in classes. The next release replaces this picker with the rules table in [Scan tiers and rules](docs/vulnerability-classes.md).
- **Safer updates and installers:** Windows in-app updates now replace the running copy in its own folder. Linux packages are owned by root and update with their own package type. Each macOS package installs only on its own architecture. See [Updates and installers](docs/updates-and-installers.md).

See the [v0.2.7 changelog](CHANGELOG.md#027).

### Previous release — `v0.2.6`

- **Dashboard:** Navigate the site map and task cards with the arrow keys. The **Issues** and **Audit items** tabs show Request, Response, and Audit item details with a read-only Inspector.
- **Proxy:** Connections stay open between requests; 8 sequential HTTPS requests took about 0.59 s instead of 1.70 s. Match and replace rules rewrite live traffic, and a client that disconnects mid-transfer no longer appears as "Incomplete response: Broken pipe".
- **Settings that take effect:** Many Proxy listener, Intruder, Scanner, Repeater, and session-handling options that previously did nothing now change behavior. Options Gulpsuite does not support are disabled with an explanation.

See the [v0.2.6 changelog](CHANGELOG.md#026).

### Previous release — `v0.2.5`

- Redesigned Proxy empty-state illustrations for Intercept, HTTP history, and WebSockets history.
- Refined the Collaborator radar and the Target site map's topology and tree icons for light and dark themes.
- Standardized primary action buttons on the reference orange in both themes.

See the [v0.2.5 changelog](CHANGELOG.md#025).

### Previous release — `v0.2.4`

- The updater verifies downloads before launching the platform installer and stages AppImage updates before replacing the installed file.

See the [v0.2.4 changelog](CHANGELOG.md#024).

### Previous release — `v0.2.3`

- Proxy → Match and replace now has separate HTTP and WebSocket tables, compact rows, and aligned rule controls.
- Table entries are drafts; live Bambda rules remain available under **Advanced Bambda rules**.

See the [v0.2.3 changelog](CHANGELOG.md#023).

### Previous release — `v0.2.2`

- **WebSockets history:** Sortable capture columns, filtering, notes, inspector, and Up/Down navigation through visible rows.
- **Message menu:** Copy, prettify, export selected text, or open a capture in Repeater, Comparer, or Decoder. Repeater shows the original frame beside its captured connection history; the WebSocket capture viewer does not replay live traffic.
- **Merged pull request of @unlikeneptunev:** [#2 — fix: set explicit Wayland application ID](https://github.com/Aryma-f4/gulpsuite/pull/2). The app ID matches the Linux desktop entry for correct launcher association.

See the [v0.2.2 changelog](CHANGELOG.md#022).

### Previous release — `v0.2.1`

- The Dashboard **Issues** and **Event log** tabs now show task-scoped records with search, filtering, and illustrated empty states.
- Dashboard and Logger artwork can use optional local PNG files. See the [local icon setup guide](docs/dashboard-icons.md).

### Previous release — `v0.2.0`

- **Target → Issues** opens the offline catalog of 183 bundled definitions. Sort by name, typical severity, or type index and read remediation and references alongside the list.
- **Keyboard navigation**: Focus a row and press **↑** or **↓**. Selection follows the current sort order, scrolls into view, and updates the details pane.
- **Project findings** remains separate from the reference catalog. It shows findings and supporting evidence for the current project.

See the [Target Issues guide](docs/target-issues.md) and [v0.2.0 release notes](https://github.com/Aryma-f4/gulpsuite/releases/tag/v0.2.0).

### Previous release — `v0.1.2`

- **Complete POST request history**: Capture form bodies across normal streaming, request interception, held responses and chunked uploads. Chromium login POST → 302 → dashboard flows are covered over HTTP and HTTPS.
- **Visible control characters**: Repeater and Proxy Intercept show CRLF, LF, standalone CR and tab markers without changing request bytes or breaking editing.
- **Real Chromium Render preview**: Visual snapshots support CSS, inline JavaScript and embedded images. External HTTP(S) resources require explicit per-response opt-in; relative URLs use the Repeater request URL. Preview uses an isolated profile without original-session cookies.
- **Logger filtering and sorting**: Search all retained traffic, including records older than 500 entries; distinguish no matches from an empty capture.

See the [v0.1.2 release notes](https://github.com/Aryma-f4/gulpsuite/releases/tag/v0.1.2) and [Repeater preview details](docs/repeater-preview.md). Native installers include Chromium and SHA-256 checksums. macOS packages are development-signed, not notarized.

### Previous release — `v0.1.1`

**macOS layout maintenance release**, addressing [Mac M4 macOS UI Issues (#1)](https://github.com/Aryma-f4/gulpsuite/issues/1).

- **Bounded split panes**: Long content no longer pushes adjacent panes outside the window; divider dragging is preserved.
- **Aligned Logger table**: Headers and populated rows use shared column geometry and virtualized scrolling.
- **Refined Target Scope**: Include/Exclude headers and rows stack correctly, with consistent single-line action buttons.
- **Native macOS appearance**: Window chrome follows the active application theme.
- **Verified release**: 490 Rust tests and 13 packaging tests passed; installer builds succeeded for macOS ARM64/Intel, Windows and Linux. The downloaded ARM64 package passed UI and bundled Chromium HTTP/HTTPS smoke checks on Retina 2×. Actual M4 hardware was not tested.

See the [v0.1.1 release notes](https://github.com/Aryma-f4/gulpsuite/releases/tag/v0.1.1) and [verification details](docs/issue-1-macos-layout.md). Installers include SHA-256 checksums; macOS packages are development-signed, not notarized.

### Previous highlights — `v0.1.0`

- **Official Gulpsuite Brand Identity**: Crisp orange `#F56700` `"g"` application icon integrated across native OS windows, macOS `.app` bundles (`.icns`), Windows executables/shortcuts (`.ico`), Linux desktop entries, and the graphical Setup Wizard.
- **Worldwide CVE, Retire.js & Real-Time OSV.dev Vulnerability Audit**:
  - **477 Built-in Client-Side JS & npm Library Rules**: Detects vulnerable versions of jQuery, Bootstrap, Angular, React, Vue, Lodash, Moment.js, Handlebars, DOMPurify, Axios, Next.js, Vite, Webpack, and hundreds more via URI, filename, file-content regex, and global variable probes.
  - **Live OSV.dev API Querying**: Queries `https://api.osv.dev/v1/query` in real time for discovered libraries and backend packages, enriching findings with every published `CVE-*` and `GHSA-*` advisory.
  - **Active High-Impact Infrastructure CVE Probes**: Non-destructive active checks for `CVE-2021-41773` / `CVE-2021-42013` (Apache path traversal), `CVE-2022-22965` (Spring4Shell), `CVE-2021-44228` (Log4Shell OOB), `CVE-2023-46604` / `CVE-2024-23897` / `CVE-2024-4577`, and exposed `.git/HEAD` & `.env` secrets.
- **Native ProjectDiscovery Nuclei YAML Template Engine**:
  - Load single `.yaml` templates or entire `nuclei-templates/` directories directly inside **Scanner → Nuclei templates**.
  - Supports `http:` / `requests:` blocks, `raw:` requests, `payloads:` (`batteringram`, `pitchfork`, `clusterbomb`), `matchers:` (`word`, `regex`, `status`, `binary`, `dsl`), and `extractors:`.
- **Dockable `Inspector` & `Notes` Side Panel**:
  - Collapsible vertical rail in **Repeater** and **Proxy → Intercept** with recursive multi-step `Selection` decode/re-encode chains (`URL`, `Base64`, `HTML`, `ASCII hex`) and live editable tables for `Request attributes`, `Query parameters`, `Body parameters`, `Request cookies`, and `Request headers`.
- **Automatic Gzip / Deflate / Chunked HTTP & WebSocket (`permessage-deflate`) Decompression**:
  - Transparently inflates `Content-Encoding: gzip | deflate | x-gzip` and unchunks `Transfer-Encoding: chunked` payloads for human-readable inspection and syntax highlighting while preserving raw wire bytes.
  - Dedicated **Proxy → WebSockets history** master table + split detail pane with automatic RFC 7692 `permessage-deflate` decompression.
- **Upgraded Settings Dialog & 5-Tab Proxy Listener Editor**:
  - Hierarchical `Tools`, `Project`, `Sessions`, `Network`, `User interface`, `Suite`, and `Extensions` navigation tree with `All | User | Project` filter pills, `Project setting` / `User setting` badges, and the 5-tab `Add / Edit proxy listener` modal (`Binding`, `Request handling`, `Certificate`, `TLS Protocols`, `HTTP`).

---

## Why Gulpsuite? (Performance & Memory Benchmarks)

| Metric | **Gulpsuite (`v0.1.0` Native Rust)** | Traditional JVM-Based Security Suites | Advantage |
|---|---|---|---|
| **Idle Memory (RSS)** | **~50 MB** | ~850 MB – 2.2 GB+ | **~20× – 40× lower RAM** |
| **Active Scan / Fuzzing Memory** | **~55 – 120 MB** (bounded ring buffers) | 2 GB – 6 GB+ | **Zero GC pauses or OOM freezes** |
| **Idle CPU Usage** | **0.0% – 0.4%** (reactive immediate-mode UI) | 3% – 12% | **Cooler laptop & longer battery life** |
| **Standalone Binary Size** | **~20 MB** | ~650 MB – 820 MB | **40× smaller footprint** |
| **Cold Startup Time** | **< 0.2 seconds** | 4 – 10 seconds | **Instant launch** |

---

## Cross-Platform Installers (`v0.3.1`)

Check available native installers at [**GitHub Releases (`v0.3.1`)**](https://github.com/Aryma-f4/gulpsuite/releases/tag/v0.3.1):

| Platform | Architecture | Installer Packages | Format |
|---|---|---|---|
| **macOS (Apple Silicon)** | `arm64` | `Gulpsuite-0.3.1-macos-arm64.dmg` / `Gulpsuite-0.3.1-macos-arm64-setup.pkg` | macOS Disk Image (`.dmg`) & Native GUI Setup Package (`.pkg`) |
| **macOS (Intel)** | `x86_64` | `Gulpsuite-0.3.1-macos-x64.dmg` / `Gulpsuite-0.3.1-macos-x64-setup.pkg` | macOS Disk Image (`.dmg`) & Native GUI Setup Package (`.pkg`) |
| **Windows** | `x86_64` | `Gulpsuite-0.3.1-windows-x64-setup.exe` | Self-Contained Windows Graphical Setup Wizard + Bundled Chromium (`.exe`) |
| **Linux (CachyOS / Arch / Universal)** | `x86_64` | `Gulpsuite-0.3.1-x86_64.AppImage` / `gulpsuite-0.3.1-1-x86_64.pkg.tar.gz` | FUSE-free Portable AppImage (`.AppImage`) & Native CachyOS/Arch Package (`.pkg.tar.gz`) |
| **Linux (Debian / Ubuntu / Setup)** | `x86_64` | `Gulpsuite-0.3.1-linux-x64-setup.run` / `gulpsuite_0.3.1_amd64.deb` | Self-Extracting Setup Installer (`.run`) & Debian/Ubuntu Package (`.deb`) |

### Quick Start on CachyOS / Arch Linux (`AppImage` or `pacman`)
```bash
# Option 1: Run Portable AppImage directly (FUSE-free — works out of the box on CachyOS)
chmod +x Gulpsuite-0.3.1-x86_64.AppImage
./Gulpsuite-0.3.1-x86_64.AppImage

# Optional: Integrate AppImage into CachyOS desktop launcher & ~/.local/bin/gulpsuite
./Gulpsuite-0.3.1-x86_64.AppImage --install

# Option 2: Install native CachyOS / Arch Linux pacman package
sudo pacman -U gulpsuite-0.3.1-1-x86_64.pkg.tar.gz
```

Each installer has a matching `.sha256` file. Gulpsuite verifies it before installing an in-app update. Each macOS `.pkg` installs only on its own architecture. macOS packages are development-signed and not notarized, so allow the first launch in **System Settings → Privacy & Security**. See [Updates and installers](docs/updates-and-installers.md) for how each platform updates and for known limitations.

---

## 📸 Visual Tour & Screenshots

### 1. Dashboard (Light & Dark Themes)
Live task orchestration (`Live passive crawl from Proxy`, `Live audit from Proxy`, active/crawl scan tasks), fixed-width progress bars, categorized `Issue activity` with severity & confidence badges, interactive `Advisory` & `Request`/`Response` evidence tabs, and bottom `Event log` / `All issues` drawers.

![Dashboard — Light Theme](docs/screenshots/01-dashboard-light.png)

![Dashboard — Dark Theme](docs/screenshots/02-dashboard-dark.png)

---

### 2. New Scan Launcher (`Crawl and audit` / `Crawl` / `Audit selected items` / `API-only scan`)
Standalone scan configuration window featuring `#26649D` navigation tiles (`Scan details`, `Scan configuration`, `Application login`, `Resource pool`), full-card clickable scan type and preset cards (`Crawl strategy: Fastest / Faster / More complete / Most complete` & `Audit coverage: Critical issues only / Light / Medium / Thorough`), OpenAPI/SOAP/Postman API definition parser, custom `.bcheck` checks, and ProjectDiscovery Nuclei YAML templates.

Under **Scan configuration → Enable active vulnerability checks**, **Vulnerability classes to scan** limits the active phase to the classes you select from 12 built-in classes (see [Choosing vulnerability classes](docs/vulnerability-classes.md)).

![New Scan Launcher](docs/screenshots/03-new-scan-launcher.png)

---

### 3. Target (`Site map` / `Scope` / `Issues`)

**Issues** opens the 183-entry definition catalog. Select a row to see its description, remediation, references, and vulnerability classifications. Click a column header to sort; use **↑ / ↓** when the table has focus. Open **Project findings** to see findings for the current project, or **Issue definitions** to return to the catalog.

![Target — Site Map](docs/screenshots/04-target-sitemap.png)

![Target — Issue definitions](docs/screenshots/04c-target-issue-definitions.png)

---

### 4. Proxy (`Intercept` / `HTTP history` / `WebSockets history` / `Proxy settings`)
MITM HTTP/1.1, HTTP/2, TLS (dynamic per-host X.509 certificate minting via `rcgen` + `rustls` with shared client/server config caches), and WebSocket interception proxy with live `Intercept` queue, dockable `Inspector` & `Notes` sidebar, `Configure filter` modal (Settings mode & Bambda script mode), automatic gzip/deflate/chunked decoding, and 9-section `Proxy settings`.

![Proxy — HTTP History](docs/screenshots/05-proxy-history.png)

---

### 5. Intruder (`Sniper` / `Battering ram` / `Pitchfork` / `Cluster bomb`)
Multi-tab automated fuzzing and brute-force workbench with `§` payload position markers (`Add §`, `Clear §`, `Auto §` with mint-green `#CFE8DF` highlight spans), 19 payload generator types, 13-rule `Payload processing` pipeline, `Payload encoding`, `Resource pool` concurrency & throttling, `Grep - match / extract / payloads`, and real-time results table.

![Intruder — Getting Started](docs/screenshots/06a-intruder-getting-started.png)

![Intruder — Attack Workbench](docs/screenshots/06-intruder-attack.png)

---

### 6. Repeater (`Getting started` & Multi-Tab Request/Response Workbench)
Interactive HTTP request manipulation and replay across multiple grouped tabs, featuring:
- **50/50 Getting Started guide** when first opened
- **Single-row Action Toolbar**: `Send` + `▼` group send (`sequence single connection`, `sequence separate connections`, `parallel`), `Cancel`, `<` / `History ▼` / `>` with per-tab exchange history, `Follow redirection`, tab-specific gear connection/header/redirect settings, and `Target:` / `Override SNI` configuration
- **Dockable `Inspector` & `Notes` Side Panel**: Inspect and re-encode selected bytes across multiple layers or edit query/body parameters, cookies, and headers in place
- **Line-numbered `Request` & `Response` editors/viewers** with `[ Pretty | Raw | Hex | Render ]  [\n] [≡]` pill bars, full HTTP/HTML/JSON/JS syntax highlighting, and in-place right-click `Convert selection`.

![Repeater — Getting Started](docs/screenshots/07-repeater-getting-started.png)

![Repeater — Active Tab Workspace](docs/screenshots/08-repeater-workspace.png)

---

### 7. Decoder, Comparer, Sequencer, Collaborator, Logger, Organizer, Extensions & Discover
- **Decoder**: Multi-layer `Smart decode`, URL, HTML, Base64, ASCII hex, Gzip, and SHA-256/SHA-512/MD5 transformations with live Text & Hex dump views and in-place selection conversion.
- **Comparer**: Word-level and Byte-level visual diff engine for comparing any two requests or responses.
- **Sequencer**: FIPS-style token randomness and entropy analyzer (character-level & bit-level uniformity across live captures or manual token lists).
- **Collaborator**: Multi-tab out-of-band (OOB) DNS, HTTP, and SMTP interaction client & local listener server with payload generator, automatic 60s polling, protocol filters, health check probes, Base64 CSV export, and `Description` / `DNS query` / `Request to Collaborator` / `Response from Collaborator` inspection.
- **Logger**: Full-fidelity stream of HTTP, WebSocket, DNS, and SMTP traffic across all tools.
- **Organizer**: Long-term request/response storage with collections, notes, and search.
- **Extensions (Bambda)**: Live HTTP traffic filter and transformation scripting engine.
- **Discover**: Threaded directory and content discovery scanner.
- **In-App Auto-Updater**: Automatic startup & on-demand (`Help -> Check for updates…`, `Settings -> Suite -> Software Updates`, `Extensions -> Updates`) GitHub Releases checker with SHA-256 verification and 1-click native installer launch across macOS, Windows, and Linux. See [Updates and installers](docs/updates-and-installers.md).

![Collaborator — Out-of-Band Interactions](docs/screenshots/10-collaborator-interactions.png)

![Decoder — Smart Decode](docs/screenshots/09-decoder-smart-decode.png)

---

## Building from Source

### Prerequisites
- Rust toolchain (`rustup`, `cargo` 1.89+)
- Python 3 (for cross-platform installer packaging)

### Build Release Binaries & Run Full Test Suite
```bash
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 ./build.sh
```
This compiles the optimized release binaries (`./gulpsuite` and `./gulpsuite-setup`) and runs all unit, integration, and headless `egui_kittest` UI parity tests.

### Cross-Platform Installation
- **macOS / Linux**:
  ```bash
  ./install.sh
  # or launch the graphical setup wizard:
  ./gulpsuite-setup
  ```
- **Windows**:
  ```bat
  install.bat
  REM or launch the graphical setup wizard:
  gulpsuite-setup.exe
  ```

### Launch Gulpsuite
```bash
./gulpsuite       # macOS / Linux
gulpsuite.exe     # Windows
```

### Build macOS `.app` Bundle
```bash
./bundle.sh
open Gulpsuite.app
```

---

## Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `↑ / ↓` in the issue definitions table | Move to the previous or next definition |
| `↑ / ↓` in the Dashboard tasks, Issues, Audit items, and Event log | Move to the previous or next row |
| `↑ / ↓` and `Home / End` in the Target site map | Move to the previous, next, first, or last node |
| `→` in the Target site map | Expand a collapsed node, or move to its first child |
| `←` in the Target site map | Collapse an expanded node, or move to its parent |
| `Cmd/Ctrl + R` | Send selected request to **Repeater** (or send active Repeater tab) |
| `Cmd/Ctrl + I` | Send selected request to **Intruder** (or toggle Proxy Intercept) |
| `Cmd/Ctrl + K` / `Cmd/Ctrl + F` | Open Command Palette & Global Search |
| `Cmd/Ctrl + ,` | Open Global & Project Settings |
| `Alt + D / T / P / N / R / O / S / E / C / L / G / X / I` | Switch directly to Dashboard, Target, Proxy, Intruder, Repeater, Collaborator, Sequencer, Decoder, Comparer, Logger, Organizer, Extensions, or Discover |

---

## Community & Governance
- **Everyone Can Contribute**: Pull requests, issues, vulnerability checks, and platform improvements are welcome from anyone! See the [Contributing Guide](CONTRIBUTING.md).
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Security Policy](SECURITY.md)

## License
Licensed under the permissive open-source **[MIT License](LICENSE)** — Copyright (c) 2026 Aryma-f4 and Gulpsuite Contributors. Provided for authorized security testing, research, and educational use.

---

## Contributors

Thanks to everyone who has contributed to Gulpsuite:

<p>
  <a href="https://github.com/Aryma-f4" title="Aryma-f4"><img src="https://github.com/Aryma-f4.png?size=96" width="48" height="48" alt="Aryma-f4"></a>
  <a href="https://github.com/unlikeneptunev" title="unlikeneptunev"><img src="https://github.com/unlikeneptunev.png?size=96" width="48" height="48" alt="unlikeneptunev"></a>
  <a href="https://github.com/aringo-bf" title="aringo-bf"><img src="https://github.com/aringo-bf.png?size=96" width="48" height="48" alt="aringo-bf"></a>
</p>

Want to be on this list? See the [Contributing Guide](CONTRIBUTING.md).
