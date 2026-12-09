# Crash reporter — design

Ships in v0.3.0, on the same branch as logged-in scans and the JavaScript crawl.

## Intent

When Gulpsuite crashes, the user sees **"Gulpsuite just crashed"** and chooses whether to report it on GitHub. A report becomes a GitHub issue with the crash details, so crashes stop disappearing silently. Today a crash just closes the app; there is no panic hook and no log file.

## Goals

- Every Rust panic is caught and written to a crash report file.
- A pop-up offers **Report on GitHub** or **Don't report**. Nothing leaves the machine unless the user picks Report.
- Choosing Report produces a GitHub issue under the user's own GitHub account, pre-filled with the crash.
- A crash the hook cannot catch (abort, segfault, killed process) is still noticed at the next launch.

## Non-goals

- Automatic background upload, telemetry, or analytics.
- Our own server.
- Symbolicating native crash dumps.

## Anti-goals (a failure even if it works)

- A GitHub token, or any other secret, shipped inside the app.
- Client data sent to a public issue without the user seeing it. Gulpsuite is a pentest tool, and crash text can hold target hosts, cookies and response bytes. The v0.2.9 UTF-8 panic, for example, printed response text.
- A crash pop-up that itself crashes, or that loops on every launch.

## Approaches

1. **Pre-filled issue page (chosen).**
   - Gulpsuite opens `github.com/<repo>/issues/new` with the title and body filled in.
   - The user, signed in to their own GitHub, clicks **Submit new issue**.
   - No secret in the app, no server, no OAuth registration. The cost is one extra click.
   - Chosen because it is the only way to create the issue without a credential in the binary or infrastructure to run.
2. **GitHub sign-in inside Gulpsuite (device flow), then the app calls the issues API.** Fully automatic after the first sign-in. It needs an OAuth app registered on GitHub and a token stored on the user's machine, and it is more code to secure. Not chosen.
3. **Own relay server holding a bot token.** One click and no GitHub account needed, but you host it, protect it from spam, and client crash data passes through it. Not chosen.

## Design

**Capture: new module `engine/src/crash.rs`.**
- `crash::install()` is called first thing in `main` of `gulpsuite.rs`. It chains a panic hook in front of the default one.
- The hook writes `crashes/crash-<UTC timestamp>.txt` under `platform_paths::data_dir()` with:
  - Gulpsuite version;
  - OS and architecture;
  - thread name;
  - panic message, redacted and truncated to 1,000 characters;
  - file and line;
  - a forced backtrace (`std::backtrace::Backtrace::force_capture`), limited to frames.
- The hook never panics. Every step is best effort, and it cannot recurse into itself: a re-entrancy flag ends the hook if it panics again.

**Redaction, applied to the panic message before it is written:**
- URLs become `scheme://<host redacted>/…`.
- Values of `Cookie`, `Set-Cookie`, `Authorization` and `Proxy-Authorization` become `<redacted>`.
- Long hex or base64 runs (24 characters or more) and email addresses become `<redacted>`.
- Backtrace frames are code locations only, and are kept.

**When the pop-up appears:**
- **Panic on the main (UI) thread:** the app is dying. The hook starts `current_exe --crash-report <file>`, detached, which opens a small crash-only window right away. Then the default hook runs and the process exits.
- **Panic on a background thread** (Tokio tasks, the proxy): the app keeps running. The report is written and the running app shows the same dialog in-app, at most once per launch, so a panic loop cannot flood the screen.
- **Unclean exit without a panic:**
  - A `running` marker in `crashes/` is created at start and removed on clean exit (`on_exit`).
  - If it is still there at the next start, the dialog says "Gulpsuite closed unexpectedly last time".
  - The report then has only the version, OS and the time of the previous launch.
- **Reports from earlier crashes** that were never shown or answered are offered once at the next launch.

**The dialog** (same widget in the crash-only window and in-app):

```
Gulpsuite just crashed
We're sorry. You can send this report to the Gulpsuite issue tracker on GitHub.
Check it first: edit anything you don't want public.
┌──────────────────────────────────────────────┐
│ <editable report text, monospace>            │
└──────────────────────────────────────────────┘
[Report on GitHub]   [Don't report]   Open crash folder
```

**Report on GitHub:**
- Opens `https://github.com/Aryma-f4/gulpsuite/issues/new?title=…&body=…`. The repo slug is the same one the updater uses.
- The title is `Crash: <first line of panic message, 80 chars>`.
- The body is the edited report, URL-encoded. The whole URL is capped at 7,500 characters, cutting the body from the backtrace's tail, with a note saying the full report is in the attached file.
- The full edited report is also copied to the clipboard and written back to the file.
- The report file is renamed `.reported`.

**Don't report:** the file is renamed `.dismissed`, never offered again.

**Housekeeping:** at most 20 report files are kept; the oldest are deleted first.

**Docs and release notes:**
- A short "Crash reports" section in the README.
- An Added entry in CHANGELOG 0.3.0.
- A SECURITY.md note: the reporter never sends anything by itself, and reports are redacted and shown first.

## Testing

**Unit:**
- Redaction: URL, the four headers, tokens, email.
- Truncation and URL-length capping.
- Title building.
- Report file round-trip.
- Crash-folder scan (pending / `.reported` / `.dismissed`, keep 20).
- The stale `running` marker becomes an "unexpected exit" report.

**UI (kittest):**
- The dialog shows the report.
- **Don't report** dismisses it.
- **Report on GitHub** produces the expected URL, through an injectable URL opener so no browser opens.

**End to end:** a debug-only env var (`GULPSUITE_TEST_PANIC`, compiled out of release builds) panics the app on start. The test checks the crash file is written and that the crash-report process is spawned with that file. The spawn goes through an injectable launcher, so CI does not open windows.

## Left to the builder

- The exact redaction regexes.
- Dialog sizing and layout details within the sketch.
- Timestamp format.
