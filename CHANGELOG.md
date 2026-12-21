# Changelog

## Unreleased

### Fixed
- **The installed Windows app saves crash reports.** The `gulpsuite.exe` that the Windows setup installs closed without a crash report when it crashed, and could not open the window that offers to report one. It now starts exactly like the other builds, with the same window size: 1360 × 820, at least 860 × 540.
- **Uninstalling on Windows removes the shortcuts and the icon.** The desktop and Start menu shortcuts and `gulpsuite.ico` were left behind. A shortcut that starts another copy of Gulpsuite stays, and the Start menu's `Gulpsuite` folder is removed only when it is empty.

## 0.3.1

### Changed
- **Smaller installers.**
  - The Gulpsuite program is built with link-time optimisation, which makes it about 38% smaller (24 MB to 15 MB). Crash reports still show function names.
  - The bundled Chromium ships only its English language files, about 54 MB less unpacked. Chromium's own menus and pages are in English on every system language.
  - The macOS `.dmg` is LZMA-compressed: 120 MB instead of 188 MB on Apple Silicon. It needs macOS 10.15 or later (Chromium itself needs macOS 12). Drag Gulpsuite to Applications: run straight from the open `.dmg`, its browser takes about two minutes to start the first time.
  - The Linux `.run` and `.deb` are xz-compressed. The `.run` setup needs `xz` installed (`xz-utils` on Debian and Ubuntu) and says so if it is missing.
  - The Windows setup and the Arch package keep their current compression for now: the Windows setup unpacks with the `tar` built into Windows, and installed copies of Gulpsuite look for the Arch package by its `.pkg.tar.gz` name to update.

### Fixed
- **Cleaner Windows setup.** One of 53 scanners on VirusTotal gave the 0.3.0 setup a bad machine-learning score; none recognised a known threat. The setup now creates its shortcuts and its **Installed apps** entry directly, instead of through a temporary script and hidden `reg.exe` processes, and `gulpsuite.exe` and the setup state their product name, publisher and version (**Properties > Details**). The setup is not code-signed yet, so SmartScreen or a scanner may still warn.
- **No more false "closed unexpectedly" reports on Linux and macOS** ([#9](https://github.com/Aryma-f4/gulpsuite/issues/9)). Stopping Gulpsuite with Ctrl+C, by closing its terminal, with `kill` or by logging out was reported as a crash at the next start. Gulpsuite now closes normally: it stops the running scan and its browser first. A second Ctrl+C ends it at once.
- **"Closed unexpectedly" reports say what happened.** A new **Ended by** line names the signal that ended Gulpsuite on Linux and macOS, such as `SIGSEGV (invalid memory access)`, and the issue title includes it. It says `unknown` when nothing could be recorded, for example after a force-quit or when the system runs out of memory.
- Two **Render** previews started at the same moment no longer fail with "File exists".
- **Proxy history stays readable during a scan.** Requests a tool sends (Scanner probes, the scan's own browser, Intruder, Repeater) are listed in the **Logger** and no longer in Proxy **HTTP history**, which now shows only traffic through your proxy listener. Tool traffic also no longer pushes your own traffic out of the 1,000-row history: when it is full, the oldest tool requests are dropped first. Your oldest requests are dropped only to keep the Logger's 250 newest tool requests. The `#` column numbers only your own requests.
- **Selecting a row in Proxy history no longer jumps to another request.** When older rows were dropped from the full history, the selection, notes and highlights stayed at the same row number, which by then held a different request. They now stay with their request, and are cleared when it is dropped or the history is cleared.

## 0.3.0

### Added
- **Logged-in scans** ([#5](https://github.com/Aryma-f4/gulpsuite/issues/5)). The launcher's **Application login** step offers four ways to log in: the browser's current session, a username and password, a recorded login, or fixed headers such as a token or a `Cookie` header. The browser's current session uses the proxy's cookies for the scan's hosts, and the scan does not start without one. Each scan keeps its own cookies, so it never changes the session you browse with. See [Logged-in scans](docs/logged-in-scans.md).
- **Session check and re-login.** The scan learns a page that looks different when logged out, or uses a check you set (a URL and the text it shows when logged in). It checks every 50 requests and after any response that looks logged out. A username and password or a recorded login logs in again on its own; after three failed attempts in a row, or with the browser session or headers, the scan pauses and the task shows **Session lost. Log in again in the browser, then resume.** The task Summary shows the session state: Logged in, Re-logging in, Lost (paused) or Not used.
- **Session protection.** Logged-in scans never crawl or request logout links (`logout`, `sign-out`, `sign_out`, `logoff`, `end-session` and similar), never fuzz the session cookies or anti-forgery token fields, and never audit the login page or the fields the login submits.
- **JavaScript crawl** ([#5](https://github.com/Aryma-f4/gulpsuite/issues/5)). **Crawl and audit** and **Crawl** scans now crawl with the bundled Chromium, run headless, so single-page apps are explored the way a user sees them. The browser goes through a proxy listener of the scan's own, which **Intercept** never holds, which keeps out of your proxy's cookie jar, and which refuses anything outside the scan's scope or a logout URL. It clicks controls and fills forms with safe values, dismisses JavaScript dialogs, refuses downloads, and records every XHR and `fetch` call as an audit target with its real method and body. A paused scan's browser sends nothing, and starting another scan or quitting Gulpsuite ends it. It never clicks or follows logout links or controls and URLs that read as destructive or as spending money (`delete`, `remove`, `destroy`, `unsubscribe`, `deactivate`, `pay`, `purchase`, `checkout`, `buy`), never submits a form whose submit button or hidden fields read that way (a `Delete` button, `_method=delete`), never sends a `DELETE` from the browser, and stays in scope, WebSockets included. The start URLs you give are always visited. Untick **Use Gulpsuite's browser for crawl and audit** in the launcher's **Scan configuration** step to crawl over HTTP instead. If the browser cannot start, the scan logs `Browser crawl unavailable: <reason>. Using the HTTP crawl.` and crawls over HTTP. See [Browser crawl](docs/vulnerability-classes.md#browser-crawl-javascript).
- **Crawl paths.** The scan task's new **Crawl paths** tab lists, live, every path the crawl took: URL, how it was found (link, click, form, XHR, fetch, redirect, sitemap or robots), method, depth, status and requests.
- **Crash reporter.** When Gulpsuite crashes it saves a crash report and asks whether to report it. **Report on GitHub** opens a new issue on the Gulpsuite tracker, filled in with the report, for you to submit with your own GitHub account. The full report is also copied to the clipboard. Nothing is sent unless you choose to. Before the report is saved, Gulpsuite replaces with `<redacted>` what it recognizes in the crash message and backtrace: URLs after the scheme, host names, IP addresses, email addresses, the values of the `Cookie`, `Set-Cookie`, `Authorization`, `Proxy-Authorization`, `Host`, `Origin`, `Referer`, `X-Api-Key`, `X-Auth-Token` and `X-CSRF-Token` headers, secret-named fields such as `password=` or `access_token=`, and long tokens. This is best effort and can miss things, so read the report, and edit it, before it goes anywhere. A crash that cannot be caught as it happens is reported the next time Gulpsuite starts.

### Fixed
- The HTTP crawl no longer follows links that read as destructive or as spending money, such as `/account/delete?id=7`, and the audit no longer fuzzes forms whose submit button or hidden fields read that way. A start URL the crawl skips is no longer reported as unreachable.
- The audit sends a well-formed JSON body for every JSON field it tests. A payload or field name with a line break, tab or other control character used to produce invalid JSON, so the request tested nothing.
- Stopping a scan stops it at once. Crawl, audit, origin probes and the stored-XSS re-fetch all check the stop before they send, so no request goes out after **Stop**.
- **Application login** logs in before the crawl. It used to send a fixed `POST /login` after the crawl and throw the answer away, so no page was ever scanned as a logged-in user. The old **Use login credentials** option, now **Username and password**, finds the login form from the start URLs (or the pages they link to), keeps its hidden fields such as CSRF tokens, and submits it the way the form says.
- The Windows setup always installs itself. It looked for a `gulpsuite.exe` beside the downloaded installer (and in up to five folders above it) before using its own copy, so an old portable build or a development build sitting nearby was installed instead. That binary has no uninstall mode, so `Uninstall.exe /S` opened the app and never returned.

## 0.2.9

### Changed
- Fewer false positives from missing security headers ([#5](https://github.com/Aryma-f4/gulpsuite/issues/5)). Severities now follow Burp rather than stricter scanners: a missing Strict-Transport-Security header is Low, and missing Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy and Permissions-Policy headers are informational. HSTS is reported only on HTTPS pages, since browsers ignore it over HTTP, and X-Frame-Options is not reported when the Content-Security-Policy sets `frame-ancestors`.
- Cookie flags (`Secure`, `HttpOnly`, `SameSite`) are read from the cookie's attributes. A cookie whose name or value contains one of those words no longer hides a missing flag.
- A manual **Do passive scan** reports host-wide issues once per site, like Live audit, instead of once per page.

### Fixed
- Reflected XSS behind a search form is found ([#3](https://github.com/Aryma-f4/gulpsuite/issues/3)). The scanner submitted every form as POST, so a form using GET, or a form with no `method` (which HTML submits as GET), never reached the page that reflects its input. GET forms are now submitted in the query string with their other fields. The scanner also reads `<textarea>` and `<select>` fields and unquoted attribute values, and no longer reads `data-name` as `name`.
- Silent Windows installs honour the target folder. `setup.exe /S /D=<folder>`, the convention deployment tools use, accepted `/S` but ignored `/D=`, so the app was installed silently into the default folder. Running `Uninstall.exe` directly now removes the folder it was run from instead of the default one.
- The status bar memory readout works on Windows. It showed nothing there; it now reports the working set, as Task Manager does.
- The built-in browser starts on Ubuntu 23.10 and later ([#5](https://github.com/Aryma-f4/gulpsuite/issues/5)). These systems restrict the unprivileged user namespaces that Chromium's sandbox needs (`kernel.apparmor_restrict_unprivileged_userns=1`), so the bundled browser exited at startup. The `.deb` package, and the setup installer when run as root, now add an AppArmor profile that lets the bundled Chromium start with its sandbox on. If the bundled browser still cannot start, Gulpsuite tries an installed Chrome or Chromium and otherwise explains how to fix it. It never turns the browser sandbox off.
- The built-in browser loads pages on Windows when Gulpsuite is installed in its default per-user folder. Chromium runs its network service in a restricted Windows sandbox (an AppContainer) that can read the browser's files only where Windows grants app packages access. `C:\Program Files` does; `%LOCALAPPDATA%\Programs`, where Gulpsuite installs, does not. The network service then failed to start and pages loaded empty with `net::ERR_ABORTED`. Gulpsuite now grants the sandbox read access to the bundled browser folder, as Chrome's own installer does. The sandbox stays on.
- Live audit no longer crashes Gulpsuite on responses that contain multibyte UTF-8 text ([#4](https://github.com/Aryma-f4/gulpsuite/issues/4), [GHSA-v3c9-62f2-jr83](https://github.com/Aryma-f4/gulpsuite/security/advisories/GHSA-v3c9-62f2-jr83)). Any server browsed through the proxy could crash the app this way. Four passive checks (meta generator version, DOM-based XSS, sensitive values in the body, and filesystem paths) cut the response at byte offsets around a match, and the CDN package detector stepped one byte past a marker. When an offset landed inside a character such as `é`, the slice panicked and the app exited. These checks now cut on character boundaries and still report the same findings.

## 0.2.8

### Scanner
- **Real scan tiers.** Lightweight, Fast, Balanced and Deep now change the attack strength (Low, Medium, High, Insane), the report threshold, which insertion points are tested, and the audited-page and insertion-point caps. Previously they changed only crawl depth and page count. See [Scan tiers and rules](docs/vulnerability-classes.md).
- **Insertion points:** query, form and JSON, plus header and path at the higher tiers.
- **Confirmed time-based detection.** A delay is reported only after a baseline, a slow request, a fast zero-delay control and a second slow request. A server that is merely slow is not reported.
- **Confirmed true/false detection.** Boolean findings require a stable repeat. A page whose body changes on every request is not reported.
- **Database-named SQL injection.** Error-based findings are named MySQL, PostgreSQL, MSSQL, Oracle or SQLite when the error identifies the database.
- **MongoDB NoSQL injection** variants: JSON-body `$ne`/`$eq` operator and `$where`-based checks, in addition to error detection. They exercise endpoints that parse the value as JSON.
- **Context-aware reflected XSS** payloads (attribute, `<script>`, URL contexts) run from the Lightweight tier.
- **Persistent (stored) XSS** runs at the Deep tier only. A unique marker is injected and crawled pages are fetched again. Only the active (executable) payload form is reported, so safely escaped storage is not flagged.
- **Scan rules table and saved configurations.** Enable or disable rules, set a scan-wide threshold, and save Custom configurations to disk. This replaces the vulnerability class picker.
- Balanced maps to High strength, which runs a subset of the time-based and true/false templates. The full payload set runs at the Deep (Insane) tier.

### Dashboard
- **Audit items** shows each audited address with rules run out of total, requests, network errors, issues and status, updated live. Selecting an address lists each rule's requests and outcome.
- **Pause** stops all scan traffic, crawl and audit. A paused scan sends nothing.

### Known limitations
- Cookie insertion points are not yet supported.
- The full time-based and true/false payload set runs only at the Deep (Insane) tier. Balanced (High strength) runs a subset.
- A Custom configuration edits strength and threshold only. The other tier settings are carried over from the tier and are not yet editable.

## 0.2.7

### Scanner
- Choose which active vulnerability classes a scan runs ([#3](https://github.com/Aryma-f4/gulpsuite/issues/3)). Under **Enable active vulnerability checks**, open **Vulnerability classes to scan** and select from 12 built-in classes, such as SQL injection, reflected XSS, SSRF, and XXE. All classes are selected by default. If none are selected, the active phase sends no injection payloads. The next release replaces this picker with a rules table; see [Scan tiers and rules](docs/vulnerability-classes.md).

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
