# Changelog

## Unreleased

### Scanner
- Choose which active vulnerability classes a scan runs ([#3](https://github.com/Aryma-f4/gulpsuite/issues/3)). Under **Enable active vulnerability checks**, open **Vulnerability classes to scan** and select from 12 built-in classes, such as SQL injection, reflected XSS, SSRF, and XXE. All classes are selected by default. If none are selected, the active phase sends no injection payloads. See [Choosing vulnerability classes](docs/vulnerability-classes.md).

### Updater and installers
- **Windows:** In-app updates rename the running `gulpsuite.exe` before writing the new copy. Previously, Windows refused the overwrite, and the update still reported success.
- **Windows:** Updates install into the folder of the running copy (`--prefix`) instead of creating a second installation in the default folder.
- **Windows:** **Apps & features** runs a quoted uninstall command that names its own folder, so installations in paths with spaces uninstall correctly.
- **Windows:** `tar`, `reg`, and `wscript` always run from `System32` instead of being resolved through `PATH`. A same-named program in the download folder can no longer run during setup, and Git's GNU `tar` is no longer used to extract the Chromium zip.
- **Linux (security):** Files in the `.run` installer and the Arch package are recorded as owned by `root` instead of the build user. Previously, a root installation extracted them with the CI user's uid, so a local user with that uid could replace a binary that root runs.
- **Linux:** `.deb` and Arch installations update through their own package type instead of receiving the `.run` installer, which left a second, older copy on `PATH`.
- **macOS:** Each `.pkg` installs only on its own architecture. An arm64 package no longer installs on Intel Macs, where it failed with "bad CPU type", and the reverse.
- **macOS:** The setup wizard and the packages use the same bundle identifier (`net.gulpsuite.app`), so an upgrade replaces the existing app instead of adding a second one.
- **All platforms:** Earlier update downloads are deleted before a new one is staged. Each could leave about 380 MB behind.
- **Release pipeline:** A tag must match the version in `engine/Cargo.toml`. Releases are created as drafts and published only after all four platform builds succeed. Manual runs no longer default to an old tag, and a newer run no longer cancels an upload in progress.

See [Updates and installers](docs/updates-and-installers.md) for how each platform updates.

## 0.2.6

### Dashboard
- Navigate the site map tree and task cards with the arrow keys.
- **Issues** and **Audit items** tabs show Request, Response, and Audit item details with a read-only Inspector.
- Task counters for requests, network errors, and in-progress items come from captured traffic.

### Proxy
- Client and origin connections stay open between requests. In a test of 8 sequential HTTPS requests, total time fell from about 1.70 s to 0.59 s.
- Match and replace rules rewrite request headers, request bodies, and response headers.
- Listener bind address, redirect, forced TLS, keep-alive, `Connection: close`, header-stripping, and captive-portal options take effect. The history filter applies its MIME type, no-response, and file-extension options.
- When a client disconnects during a body transfer, the history no longer reports "Incomplete response: Broken pipe".

### Intruder
- The attack engine applies retries with a pause, the unmodified baseline request, `Connection: close`, auto-throttle on configured status codes, the store-responses setting, and payload-reflection matching (**Grep - payloads**).

### Scanner, Repeater, and session handling
- Report options for detail, background, remediation, and CWE control the generated report. Auto-throttle uses the configured status codes. API scans no longer add a fabricated `?id=1` request.
- Repeater's **Override SNI** changes the server name sent in the TLS handshake.
- The cookie jar session rule replays captured cookies in Repeater, Scanner, and Intruder. DOM Invader follows its enable setting and canary.
- Unsupported options are disabled with an explanation: DoS mode, HTTP/2, redirect following, connection reuse, custom certificates and TLS versions, upstream proxy, automatic backup, task scheduler, and recorded-login replay.

## 0.2.5

### UI refinements
- Redesigned Proxy empty-state illustrations for Intercept, HTTP history, and WebSockets history.
- Refined the Collaborator radar and the Target site map's topology and tree icons for light and dark themes.
- Standardized primary action buttons on the reference orange in both themes.

## 0.2.4

### Updater stability
- Reject interrupted downloads and require a valid matching SHA-256 checksum before staging an installer.
- Select the native installer for supported Windows, macOS, and Linux architectures; reject unsupported packages instead of guessing.
- Use the native installer on macOS without replacing the running binary. Replace an installed Linux AppImage only after the new file has been fully staged.

## 0.2.3

### Proxy
- Updated the Match and replace layout with separate HTTP and WebSocket rule tables, fixed-width columns, compact rows, and aligned editing controls.
- Added editable draft rules and disabled HTTP examples. Drafts do not modify traffic; existing Advanced Bambda controls are unchanged.

## 0.2.2

### WebSockets
- Reworked the Proxy and Logger WebSockets history with sortable columns, filter and search controls, and Up/Down navigation in the visible sort order.
- Added a read-only Message viewer with Pretty, Raw, and Hex views where captured data is available, plus Notes and an upgrade-handshake Inspector.
- Added a right-click menu for copying, formatting, and exporting text or sending captures to Repeater, Comparer, and Decoder.
- Repeater separates the original captured message from the upgrade request and shows the connection history beside it. Live WebSocket replay is not supported by this capture view.
- Kept closed connections in the bounded history and added connection and message metadata: TLS, listener port when known, and receive time in UTC.

### Merged pull requests
- **Merged pull request of @unlikeneptunev** — [#2: fix: set explicit Wayland application ID](https://github.com/Aryma-f4/gulpsuite/pull/2). The `gulpsuite` app ID matches `gulpsuite.desktop` so Wayland can associate the window with the correct launcher icon.
