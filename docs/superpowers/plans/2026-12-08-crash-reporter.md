# Crash Reporter Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** When Gulpsuite crashes, write a redacted crash report and show "Gulpsuite just crashed" with **Report on GitHub** (a pre-filled issue page under the user's own account) or **Don't report**.

**Architecture:**
- A new `engine/src/crash.rs` owns everything that is not UI:
  - the panic hook;
  - report formatting and redaction;
  - the crash folder: pending, reported and dismissed reports, pruning, and the `running` marker;
  - building the issue URL.
- A new `engine/src/ui/crash_dialog.rs` holds one egui dialog. It is used in two places:
  - inside the running app, for background-thread panics and for reports left from an earlier launch;
  - in a crash-only window that `gulpsuite --crash-report <file>` opens after a main-thread panic.

**Tech Stack:** Rust 2021, eframe/egui 0.33, egui_kittest 0.33.3, the `url` crate (already a dependency) for encoding, `time` (already a dependency) for timestamps, std only otherwise. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-08-crash-reporter-design.md`

## Global Constraints

- Nothing is sent anywhere automatically. The only network action is opening the GitHub new-issue page in the user's browser, after they click **Report on GitHub**.
- No GitHub token, API key or other secret in the code.
- MIT only. Do not copy or translate code from other projects. Never name other open-source security suites in UI, docs or code.
- Repository slug: `crate::updater::DEFAULT_REPO` (`"Aryma-f4/gulpsuite"`).
- Crash folder: `platform_paths::data_dir()?.join("crashes")`.
- Report files:
  - pending: `crash-<YYYYMMDDTHHMMSSZ>.txt`, in UTC; on a name clash, append `-2`, `-3`, …;
  - outcomes: renamed to `.reported` or `.dismissed`;
  - at most 20 report files of any outcome are kept, deleting the oldest by file name.
- Panic message: redacted, then truncated to 1,000 characters (chars, not bytes, so a multibyte character is never cut).
- Redaction replaces each of these with `<redacted>`:
  - a URL's host and everything after it: `https://a.b/c?d` → `https://<redacted>`;
  - the value of `Cookie`, `Set-Cookie`, `Authorization` and `Proxy-Authorization` headers (case-insensitive, up to the end of the line);
  - runs of 24 or more hex or base64 characters;
  - email addresses.
- Issue URL: `https://github.com/Aryma-f4/gulpsuite/issues/new?title=<enc>&body=<enc>`.
  - Title: `Crash: ` plus the first line of the report's message, at most 80 chars.
  - The whole URL is at most 7,500 characters. When it would be longer, the body is cut from its end, and this line is appended: `\n\n(Report truncated. The full report is on your clipboard and in the crash folder.)`
- Dialog copy, verbatim:
  - Panic title: `Gulpsuite just crashed`.
  - Unclean-exit title: `Gulpsuite closed unexpectedly last time`.
  - Text: `You can send this report to the Gulpsuite issue tracker on GitHub. Check it first and edit anything you don't want public.`
  - Buttons: `Report on GitHub`, `Don't report`, `Open crash folder`.
- The panic hook never panics and never re-enters itself. Every step in it is best effort.
- Closing a dialog without choosing counts as **Don't report**, so no report is offered twice.
- Debug-only test hooks (`#[cfg(debug_assertions)]`, absent from release builds):
  - env `GULPSUITE_TEST_PANIC`: panic at startup;
  - env `GULPSUITE_CRASH_LAUNCH_RECORD=<file>`: instead of spawning the crash window, write the argument it would get to `<file>`.

## Review Focus

- **A panic message holding response bytes with multibyte UTF-8**, like the v0.2.9 crash: redaction and truncation must not panic inside the hook. Tested in Task 1 (`truncate_never_splits_a_character`, `hook_survives_multibyte_message`).
- **A panic loop on a background thread:** the app shows the dialog at most once per launch, and the folder never holds more than 20 reports. Tested in Tasks 1 and 2.
- **A stale `running` marker after a hard kill:** exactly one "closed unexpectedly" report, and none after a clean exit. Tested in Task 1.
- **Very long backtraces:** the issue URL stays at or under 7,500 characters and still decodes. Tested in Task 1.
- **The crash window process panics too:** it must not spawn another crash window (no fork loop). Tested in Task 2 (`crash_window_mode_never_spawns_another_window`).

---

### Task 1: Crash core (`engine/src/crash.rs`)

**Files:**
- Create: `engine/src/crash.rs` (module and unit tests)
- Modify: `engine/src/lib.rs` (add `pub mod crash;`)

**Interfaces — Produces:**

```rust
pub const MAX_REPORTS: usize = 20;
pub const MAX_ISSUE_URL: usize = 7_500;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrashKind { Panic, UnexpectedExit }

#[derive(Clone, Debug)]
pub struct CrashReport { pub path: std::path::PathBuf, pub kind: CrashKind, pub text: String }

pub enum Outcome { Reported, Dismissed }

pub fn crash_dir() -> Option<std::path::PathBuf>;            // data_dir()/crashes, None if data_dir fails
pub fn redact(text: &str) -> String;
pub fn truncate_chars(text: &str, max: usize) -> String;
pub fn format_panic_report(version: &str, os: &str, arch: &str, thread: &str,
                           location: &str, message: &str, backtrace: &str) -> String;
pub fn format_unexpected_exit_report(version: &str, os: &str, arch: &str, previous_launch: &str) -> String;
pub fn write_report(dir: &std::path::Path, text: &str, now: time::OffsetDateTime) -> std::io::Result<std::path::PathBuf>; // creates dir, prunes to MAX_REPORTS
pub fn read_report(path: &std::path::Path) -> std::io::Result<CrashReport>;   // kind from the text's first line
pub fn pending_reports(dir: &std::path::Path) -> Vec<std::path::PathBuf>;     // *.txt only, oldest first
pub fn mark(path: &std::path::Path, outcome: Outcome) -> std::io::Result<std::path::PathBuf>;
pub fn save_edited(path: &std::path::Path, text: &str) -> std::io::Result<()>;
pub fn start_session(dir: &std::path::Path, now: time::OffsetDateTime) -> Option<std::path::PathBuf>; // stale marker → unexpected-exit report path; then writes marker
pub fn end_session(dir: &std::path::Path);                    // removes marker
pub fn issue_title(report_text: &str) -> String;
pub fn issue_url(repo: &str, report_text: &str) -> String;
pub fn install(dir: std::path::PathBuf, spawn_crash_window: bool); // panic hook
pub fn take_background_reports() -> Vec<std::path::PathBuf>;   // drained by the app each frame
```

**Report text format** (first line decides `CrashKind`):

```
Gulpsuite crash report
Version: 0.3.0
OS: macos aarch64
Thread: main
Location: src/ui/app.rs:120:9

Message:
<redacted, truncated message>

Backtrace:
<frames>
```

An unclean exit starts with `Gulpsuite closed unexpectedly` and has the lines `Version:`, `OS:` and `Previous launch: <RFC 3339>`. The marker file is `crashes/running`, and its content is the launch time in RFC 3339.

**What `install` does:**
- It chains the previous hook, which it gets with `std::panic::take_hook`.
- It guards against re-entry with a thread-local or static `AtomicBool`.
- It builds the report from:
  - `PanicHookInfo` (payload `&str` / `String`, else `"<non-string panic payload>"`);
  - `std::thread::current().name()`, using `"<unnamed>"` when there is none;
  - `std::backtrace::Backtrace::force_capture()`.
- It writes the report with `write_report`. Then:
  - When the thread name is `"main"` and `spawn_crash_window` is true, it spawns `std::env::current_exe()` with `--crash-report <path>`, detached with stdio null. In debug builds, if `GULPSUITE_CRASH_LAUNCH_RECORD` is set, it writes `<path>` to that file instead of spawning.
  - Otherwise it pushes the path to a static `Mutex<Vec<PathBuf>>`, using `try_lock` and dropping the path on contention.
- Finally it calls the previous hook.

- [ ] **Step 1: Write the failing tests** (in `#[cfg(test)] mod tests` of `crash.rs`; use a unique dir under `std::env::temp_dir()` per test)

```rust
#[test] fn redacts_url_host_and_path() {
    assert_eq!(redact("GET https://client.example/a?b=1 failed"), "GET https://<redacted> failed");
}
#[test] fn redacts_sensitive_header_values() {
    let r = redact("cookie: sid=abc; x=1\nAuthorization: Bearer xyz\nHost: h");
    assert!(r.contains("cookie: <redacted>") && r.contains("Authorization: <redacted>") && r.contains("Host: h"));
}
#[test] fn redacts_long_tokens_and_emails() {
    let r = redact("t=0123456789abcdef0123456789abcdef by a.b@c.io");
    assert!(!r.contains("0123456789abcdef") && !r.contains("a.b@c.io"));
}
#[test] fn keeps_short_words() { assert_eq!(redact("index out of range 7"), "index out of range 7"); }
#[test] fn truncate_never_splits_a_character() {
    assert_eq!(truncate_chars(&"é".repeat(1500), 1000).chars().count(), 1000);
}
#[test] fn write_prunes_to_twenty() { /* write 25 reports (distinct now) → 20 files remain, the 5 oldest gone */ }
#[test] fn pending_excludes_reported_and_dismissed() { /* 3 written, mark 1 Reported, 1 Dismissed → pending == [the third] */ }
#[test] fn stale_marker_yields_one_unexpected_exit_report() {
    // start_session → None; (no end_session) start_session again → Some(path) whose text starts "Gulpsuite closed unexpectedly";
    // end_session then start_session → None
}
#[test] fn issue_url_is_capped_and_decodes() {
    let text = format_panic_report("0.3.0","macos","aarch64","main","a.rs:1:1","boom", &"frame\n".repeat(5000));
    let url = issue_url("Aryma-f4/gulpsuite", &text);
    assert!(url.len() <= MAX_ISSUE_URL && url.starts_with("https://github.com/Aryma-f4/gulpsuite/issues/new?title=Crash%3A+boom"));
    let parsed = url::Url::parse(&url).unwrap();
    let body = parsed.query_pairs().find(|(k,_)| k=="body").unwrap().1.into_owned();
    assert!(body.ends_with("(Report truncated. The full report is on your clipboard and in the crash folder.)"));
}
#[test] fn short_report_is_not_truncated() { /* small text → body equals text, no truncation note */ }
#[test] fn hook_survives_multibyte_message() {
    // format_panic_report with message = redact(truncate_chars(&"é€😀".repeat(2000), 1000)) does not panic and is valid UTF-8
}
#[test] fn read_report_detects_kind() { /* panic text → Panic; unexpected-exit text → UnexpectedExit */ }
```

- [ ] **Step 2: Run them to see them fail.** `cd engine && cargo test --lib crash::` — expect a compile failure (module missing).
- [ ] **Step 3: Implement `crash.rs`** per the interfaces above. Build redaction from the `regex` crate (already a dependency), compiling each pattern once with `std::sync::OnceLock`. Format timestamps with `time` (`OffsetDateTime::now_utc()` at call sites).
- [ ] **Step 4: Run the tests.** `cd engine && cargo test --lib crash::` — all pass. Then `cargo build --tests` with no new warnings.
- [ ] **Step 5: Commit.** `feat(crash): record redacted crash reports and build the GitHub issue link`

---

### Task 2: The dialog, the crash window and wiring it into the app

**Files:**
- Create: `engine/src/ui/crash_dialog.rs`
- Modify:
  - `engine/src/ui/mod.rs` (add `pub mod crash_dialog;`)
  - `engine/src/ui/app.rs` (App field, startup check, per-frame drain, `on_exit`)
  - `engine/src/bin/gulpsuite.rs` (`crash::install`, `--crash-report` mode, debug `GULPSUITE_TEST_PANIC`)
- Test: `engine/tests/crash_dialog.rs` (kittest)

**Interfaces:**
- Consumes everything from Task 1.
- Produces:

```rust
// ui/crash_dialog.rs
pub enum CrashAction { Report { url: String, text: String }, Dismiss, OpenFolder }
pub struct CrashDialog { pub report: crate::crash::CrashReport, pub text: String }
impl CrashDialog {
    pub fn new(report: crate::crash::CrashReport) -> Self;        // text = report.text
    pub fn title(&self) -> &'static str;                           // per CrashKind, Global Constraints copy
    /// Draws the dialog contents into `ui`; returns the clicked action.
    pub fn ui(&mut self, ui: &mut eframe::egui::Ui) -> Option<CrashAction>;
}
/// Performs an action: Report → save_edited, ctx.copy_text(text), ctx.open_url(new_tab(url)), mark Reported;
/// Dismiss → mark Dismissed; OpenFolder → open the crash folder (same per-OS opener the updater uses), dialog stays.
/// Returns true when the dialog should close.
pub fn apply(ctx: &eframe::egui::Context, report: &crate::crash::CrashReport, action: CrashAction) -> bool;
/// The `--crash-report <file>` window app.
pub struct CrashWindowApp { /* dialog */ }
impl CrashWindowApp { pub fn new(path: &std::path::Path) -> std::io::Result<Self>; }
impl eframe::App for CrashWindowApp { /* CentralPanel with dialog.ui; on action → apply; close viewport when apply returns true; on_exit without an action → mark Dismissed */ }

// ui/app.rs — App
pub crash_queue: std::collections::VecDeque<crate::ui::crash_dialog::CrashDialog>,
pub crash_background_shown: bool, // background panics: dialog at most once per launch
```

**Behaviour:**
- **Startup (`App::new` only, not `with_context`, so tests and harnesses stay clean):**
  - With `crash::crash_dir()`, call `start_session(dir, now)`. An unclean-exit report it returns is queued first.
  - Then every `pending_reports(dir)` is queued, oldest first.
- **Each frame in `update`:**
  - Drain `crash::take_background_reports()`. While `!crash_background_shown`, queue the first and set the flag; drop the rest, since they stay on disk.
  - Show the front of `crash_queue` in a centered, non-collapsible `egui::Window` titled with `dialog.title()`. When `apply` returns true, pop it.
  - Closing the window via its ✕ counts as Dismiss.
- **`on_exit`:** call `crash::end_session(dir)` after `stop_scan_on_exit`.
- **`gulpsuite.rs` `main`:**
  - If the arguments are `--crash-report <file>`, call `crash::install(dir, false)`. With `false`, a crash in the crash window never spawns another window. Then run `CrashWindowApp`: title `Gulpsuite`, inner size 560×460, app icon.
  - Otherwise call `crash::install(dir, true)`. In `#[cfg(debug_assertions)]` builds, if `GULPSUITE_TEST_PANIC` is set, `panic!("test panic at https://client.example/secret?token=0123456789abcdef0123456789")`. Then start the app as today.
  - When `crash_dir()` is None, skip install and run normally.

- [ ] **Step 1: Write the failing tests** in `engine/tests/crash_dialog.rs`. Use reports written to a temp dir with `crash::write_report`, and `Harness::builder().build_ui` around `dialog.ui(ui)`.

```rust
#[test] fn dialog_shows_title_text_and_buttons() {
    // query_by_label("Gulpsuite just crashed") is drawn by the caller; here assert the body text,
    // the report text in the editor, and buttons "Report on GitHub", "Don't report", "Open crash folder"
}
#[test] fn report_button_returns_url_with_edited_text() {
    // edit text to "edited", click "Report on GitHub" → CrashAction::Report{url,text}; text=="edited";
    // url starts with "https://github.com/Aryma-f4/gulpsuite/issues/new?title="
}
#[test] fn dont_report_returns_dismiss_and_apply_marks_file() {
    // click "Don't report" → Dismiss; apply(&ctx, &report, Dismiss) == true; file now *.dismissed; pending_reports empty
}
#[test] fn unexpected_exit_dialog_uses_its_title() { /* CrashKind::UnexpectedExit → title() == "Gulpsuite closed unexpectedly last time" */ }
#[test] fn crash_window_mode_never_spawns_another_window() {
    // Run CARGO_BIN_EXE_gulpsuite with --crash-report <missing file>, GULPSUITE_TEST_PANIC unset,
    // GULPSUITE_CRASH_LAUNCH_RECORD=<rec>, and data-dir env pointed at a temp dir. It must exit nonzero
    // or zero but never write <rec>. CrashWindowApp::new fails on a missing file → main returns an error before any window.
}
```

In the `engine/src/ui/app.rs` tests module, or `tests/ui_parity.rs` using its harness:

```rust
#[test] fn background_panic_shows_dialog_once_per_launch() {
    // push two reports via a test-only `crash::push_background_report_for_test(path)` (cfg(test) or doc(hidden) pub);
    // run frames → exactly one window titled "Gulpsuite just crashed"; dismiss → no second window
}
```

- [ ] **Step 2: Run them to see them fail.** `cd engine && cargo test --test crash_dialog` — expect a compile failure.
- [ ] **Step 3: Implement** `crash_dialog.rs`, the App wiring and the `gulpsuite.rs` changes as specified. The report editor is a monospace `TextEdit::multiline` filling the available width, about 14 rows, scrollable.
- [ ] **Step 4: Run the tests.**
  - `cargo test --test crash_dialog`;
  - `cargo test --test ui_parity`, where existing snapshots must not change, since `with_context` does not touch the crash folder;
  - `cargo test --lib`.
  All pass.
- [ ] **Step 5: Commit.** `feat(crash): ask to report a crash on GitHub, in the app or a crash window`

---

### Task 3: End-to-end check and docs

**Files:**
- Create: `engine/tests/crash_e2e.rs`
- Modify: `README.md`, `CHANGELOG.md` (the `## 0.3.0` → `### Added` list), `SECURITY.md`

**Interfaces:** consumes the binary from Task 2.

- [ ] **Step 1: Write the failing test** `engine/tests/crash_e2e.rs`, which needs a debug build:

```rust
#[test] fn a_startup_panic_writes_a_redacted_report_and_asks_for_the_crash_window() {
    // temp data dir: set HOME (macOS), XDG_DATA_HOME (Linux), LOCALAPPDATA (Windows) to it.
    // Run env!("CARGO_BIN_EXE_gulpsuite") with GULPSUITE_TEST_PANIC=1 and GULPSUITE_CRASH_LAUNCH_RECORD=<rec>.
    // Expect: process exits unsuccessfully; exactly one crashes/crash-*.txt; its text starts with
    // "Gulpsuite crash report", contains "Thread: main", contains "https://<redacted>",
    // and contains neither "client.example" nor "0123456789abcdef"; <rec> holds that report's path.
}
```

- [ ] **Step 2: Run it to see it fail.** `cd engine && cargo test --test crash_e2e`.
- [ ] **Step 3: Make it pass.** Fix whatever Task 2 left unwired. Do not weaken the assertions.
- [ ] **Step 4: Docs.**
  - **CHANGELOG** `## 0.3.0` → `### Added`, a new entry:
    - `**Crash reporter.**`
    - When Gulpsuite crashes it saves a crash report and asks whether to report it.
    - **Report on GitHub** opens a new issue on the Gulpsuite tracker, filled in with the report, for you to submit with your own GitHub account. The full report is also copied to the clipboard.
    - Nothing is sent unless you choose to.
    - Addresses, cookies, authorization headers, long tokens and email addresses in the crash message are replaced with `<redacted>`, and you can edit the report before it goes anywhere.
    - A crash that cannot be caught as it happens is reported the next time Gulpsuite starts.
  - **README** What's New v0.3.0: one bullet with the same meaning, in one sentence.
  - **SECURITY.md:** a short "Crash reports" paragraph saying:
    - reports are stored locally in the crash folder (give the path for each OS);
    - they are never sent automatically;
    - redaction is best effort, so check the report before you submit it.
- [ ] **Step 5: Verify.** `cd engine && cargo test` passes in full, and `cargo build --release` builds. Then check the release build has no test hooks: `strings target/release/gulpsuite | grep -c GULPSUITE_TEST_PANIC` prints `0`.
- [ ] **Step 6: Commit.** `test(crash): a startup panic is recorded and redacted; document crash reports`
