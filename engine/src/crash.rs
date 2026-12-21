//! Crash reporting core: a panic hook that writes redacted reports into a per-user crash
//! folder, detection of unclean exits, and the pre-filled GitHub new-issue link.
//!
//! Nothing here sends data anywhere. The user reviews a report and decides whether to open
//! the issue page in their browser.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use regex::Regex;
use time::{OffsetDateTime, UtcOffset};

#[cfg(unix)]
mod signals;

/// At most this many report files (of any outcome) are kept.
pub const MAX_REPORTS: usize = 20;
/// Upper bound for the whole issue URL, in characters.
pub const MAX_ISSUE_URL: usize = 7_500;

const MAX_MESSAGE_CHARS: usize = 1_000;
const MAX_TITLE_CHARS: usize = 80;
const MARKER_PREFIX: &str = "running-";
const PANIC_HEADER: &str = "Gulpsuite crash report";
const EXIT_HEADER: &str = "Gulpsuite closed unexpectedly";
const ENDED_BY: &str = "Ended by: ";
const TRUNCATION_NOTE: &str =
    "\n\n(Report truncated. The full report is on your clipboard and in the crash folder.)";
const REDACTED: &str = "<redacted>";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrashKind {
    Panic,
    UnexpectedExit,
}

#[derive(Clone, Debug)]
pub struct CrashReport {
    pub path: PathBuf,
    pub kind: CrashKind,
    pub text: String,
}

pub enum Outcome {
    Reported,
    Dismissed,
}

/// `data_dir()/crashes`, or `None` when the per-user data directory is unavailable.
pub fn crash_dir() -> Option<PathBuf> {
    crate::platform_paths::data_dir()
        .ok()
        .map(|dir| dir.join("crashes"))
}

fn regex(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("static crash redaction pattern"))
}

/// Last labels that mark a dotted word as a file name rather than a host name.
const FILE_EXTENSIONS: &[&str] = &[
    "rs", "toml", "lock", "md", "txt", "json", "yaml", "yml", "so", "dylib", "dll", "exe", "pdb",
    "log", "js", "html", "css", "png", "svg", "gulp", "db", "sqlite", "pem", "crt", "csv", "xml",
];

/// A quoted value keeps its quotes around `<redacted>`; anything else becomes `<redacted>`.
fn redacted_value(value: &str) -> String {
    if value.starts_with('"') {
        format!("\"{REDACTED}\"")
    } else {
        REDACTED.to_string()
    }
}

/// Best-effort redaction of what a crash message may carry from the traffic being tested.
/// Each of these becomes `<redacted>`:
/// - the values of the `Cookie`, `Set-Cookie`, `Authorization`, `Proxy-Authorization`, `Host`,
///   `Origin`, `Referer`, `X-Api-Key`, `X-Auth-Token` and `X-CSRF-Token` headers, wherever the
///   name appears: at a line start, mid-line, after an escaped `\r\n`, or quoted as in a header
///   map's debug output;
/// - the values of secret-named fields such as `password=`, `access_token=`, `apiKey=`,
///   `session_id=` or `password: "…"`;
/// - a URL's host and everything after it;
/// - email addresses, IPv4 and IPv6 addresses, and dotted host names (a name whose last label
///   looks like a file extension, such as `app.rs`, is kept);
/// - runs of 24 or more hex/base64 characters.
///
/// Rust source paths such as `engine/src/ui/app.rs:120:9` and crate paths survive.
pub fn redact(text: &str) -> String {
    static HEADER: OnceLock<Regex> = OnceLock::new();
    static FIELD: OnceLock<Regex> = OnceLock::new();
    static URL: OnceLock<Regex> = OnceLock::new();
    static EMAIL: OnceLock<Regex> = OnceLock::new();
    static IPV6: OnceLock<Regex> = OnceLock::new();
    static IPV4: OnceLock<Regex> = OnceLock::new();
    static HOST: OnceLock<Regex> = OnceLock::new();
    static TOKEN: OnceLock<Regex> = OnceLock::new();

    // A header name counts after a line start, a non-name character or an escaped `\r`/`\n`.
    // The value runs to the end of the line, a closing quote or the next backslash escape; a
    // value cannot start with `:`, so `host::` in a crate path is not a header.
    let out = regex(
        &HEADER,
        r#"(?im)(^|[^A-Za-z0-9_-]|\\[rn])((?:proxy-authorization|authorization|set-cookie|cookie|host|origin|referer|x-api-key|x-auth-token|x-csrf-token)"?[ \t]*:[ \t]*)("(?:[^"\\]|\\.)*"?|[^:\s"\\][^\r\n"\\]*)"#,
    )
    .replace_all(text, |caps: &regex::Captures| {
        format!("{}{}{}", &caps[1], &caps[2], redacted_value(&caps[3]))
    })
    .into_owned();
    // Secret-named fields: the secret word is the whole name or a `_`/`-`/camelCase part of it,
    // so `access_token`, `apiKey` and `session_id` match but `inside` and `author` do not.
    let out = regex(
        &FIELD,
        r#"(?i)(^|[^A-Za-z0-9_-]|\\[rn])((?:[A-Za-z0-9]+[_-]?)*?(?:password|passwd|passphrase|pwd|token|secret|api[_-]?key|session|sessid|sid|auth|csrf|xsrf|jwt|bearer|credentials?|private[_-]?key)(?:[_-]?id|[_-]?key)?(?:[_-][A-Za-z0-9]+)*"?[ \t]*[=:][ \t]*)("(?:[^"\\]|\\.)*"?|[^:\s&;,"'\\)}\]][^\s&;,"'\\)}\]]*)"#,
    )
    .replace_all(&out, |caps: &regex::Captures| {
        format!("{}{}{}", &caps[1], &caps[2], redacted_value(&caps[3]))
    })
    .into_owned();
    let out = regex(&URL, r"(?i)\b([a-z][a-z0-9+.-]*://)\S+")
        .replace_all(&out, "${1}<redacted>")
        .into_owned();
    let out = regex(&EMAIL, r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
        .replace_all(&out, REDACTED)
        .into_owned();
    // IPv6 candidates are runs of hex digits and colons; one is redacted only when it parses as
    // an address, holds a digit and is not followed by a word character, so `de::Visitor`,
    // `3:` frame numbers and `10:11:12` times survive.
    let out = regex(
        &IPV6,
        r"(^|[^0-9A-Za-z_:.])([0-9A-Fa-f:]*:[0-9A-Fa-f:]*)([0-9A-Za-z_.]?)",
    )
    .replace_all(&out, |caps: &regex::Captures| {
        let candidate = &caps[2];
        let is_address = caps[3].is_empty()
            && candidate.chars().any(|c| c.is_ascii_digit())
            && candidate.parse::<std::net::Ipv6Addr>().is_ok();
        if is_address {
            format!("{}{REDACTED}", &caps[1])
        } else {
            caps[0].to_string()
        }
    })
    .into_owned();
    let out = regex(&IPV4, r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
        .replace_all(&out, REDACTED)
        .into_owned();
    // Dotted host names. Not after `/`, `\`, `.`, `@` or a word character (path components and
    // file names), not `self.field`, not a call (`x.len(`), and not a file name (`app.rs`).
    let out = regex(
        &HOST,
        r"(?i)(^|[^A-Za-z0-9_.\-/\\@])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}))([A-Za-z0-9_\-(]?)",
    )
    .replace_all(&out, |caps: &regex::Captures| {
        let name = &caps[2];
        let last = caps[3].to_ascii_lowercase();
        let keep = !caps[4].is_empty()
            || FILE_EXTENSIONS.contains(&last.as_str())
            || name.to_ascii_lowercase().starts_with("self.");
        if keep {
            caps[0].to_string()
        } else {
            format!("{}{REDACTED}", &caps[1])
        }
    })
    .into_owned();
    // Runs of 24+ hex/base64 characters. `/` is part of the base64 alphabet but also separates
    // path segments. A run containing `/` is redacted whole when it looks like base64 (has a
    // digit, an uppercase and a lowercase letter); otherwise each `/`-separated segment is
    // judged on its own and redacted when it has 24+ characters. Paths made of short segments,
    // such as `engine/src/ui/panels/intruder`, survive.
    regex(&TOKEN, r"[A-Za-z0-9+/]{24,}={0,2}")
        .replace_all(&out, |caps: &regex::Captures| {
            let run = &caps[0];
            let base64_like = run.chars().any(|c| c.is_ascii_digit())
                && run.chars().any(|c| c.is_ascii_uppercase())
                && run.chars().any(|c| c.is_ascii_lowercase());
            if base64_like {
                return REDACTED.to_string();
            }
            run.split('/')
                .map(|seg| if seg.chars().count() >= 24 { REDACTED } else { seg })
                .collect::<Vec<_>>()
                .join("/")
        })
        .into_owned()
}

/// Keeps at most `max` characters, never cutting inside a character.
pub fn truncate_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

pub fn format_panic_report(
    version: &str,
    os: &str,
    arch: &str,
    thread: &str,
    location: &str,
    message: &str,
    backtrace: &str,
) -> String {
    format!(
        "{PANIC_HEADER}\nVersion: {version}\nOS: {os} {arch}\nThread: {thread}\nLocation: {location}\n\nMessage:\n{message}\n\nBacktrace:\n{backtrace}\n"
    )
}

pub fn format_unexpected_exit_report(
    version: &str,
    os: &str,
    arch: &str,
    previous_launch: &str,
    ended_by: &str,
) -> String {
    format!(
        "{EXIT_HEADER}\nVersion: {version}\nOS: {os} {arch}\nPrevious launch: {previous_launch}\n{ENDED_BY}{ended_by}\n"
    )
}

/// What the running marker of a crashed run says ended it: the signal its handler noted, if any.
fn ended_by(marker: &str) -> &'static str {
    match marker.lines().find_map(|line| line.strip_prefix("signal ")) {
        Some("SIGSEGV") => "SIGSEGV (invalid memory access)",
        Some("SIGBUS") => "SIGBUS (invalid memory access)",
        Some("SIGILL") => "SIGILL (invalid instruction)",
        Some("SIGFPE") => "SIGFPE (arithmetic error)",
        Some("SIGABRT") => "SIGABRT (aborted)",
        _ => "unknown (for example force-quit, out of memory or a power loss)",
    }
}

/// Pure report builder used by the panic hook: redacts and truncates the message, redacts the
/// backtrace, and formats the result.
pub fn build_panic_report(
    version: &str,
    os: &str,
    arch: &str,
    thread: &str,
    location: &str,
    message: &str,
    backtrace: &str,
) -> String {
    // Redact first so a secret straddling the limit is never left as a fragment.
    let message = truncate_chars(&redact(message), MAX_MESSAGE_CHARS);
    format_panic_report(
        version,
        os,
        arch,
        thread,
        location,
        &message,
        &redact(backtrace),
    )
}

fn utc(now: OffsetDateTime) -> OffsetDateTime {
    now.to_offset(UtcOffset::UTC)
}

fn rfc3339(now: OffsetDateTime) -> String {
    let t = utc(now);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

fn file_stamp(now: OffsetDateTime) -> String {
    let t = utc(now);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

fn is_report_file(path: &Path, extensions: &[&str]) -> bool {
    let name_ok = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("crash-"));
    let ext_ok = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| extensions.contains(&e));
    name_ok && ext_ok
}

fn report_files(dir: &Path, extensions: &[&str]) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| is_report_file(path, extensions))
                .collect()
        })
        .unwrap_or_default();
    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    files
}

fn prune(dir: &Path) {
    let files = report_files(dir, &["txt", "reported", "dismissed"]);
    let excess = files.len().saturating_sub(MAX_REPORTS);
    for old in files.into_iter().take(excess) {
        let _ = fs::remove_file(old);
    }
}

/// Writes `crash-<UTC stamp>.txt` into `dir` (created if needed) and prunes old reports.
pub fn write_report(dir: &Path, text: &str, now: OffsetDateTime) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let stamp = file_stamp(now);
    let mut attempt = 1u32;
    let path = loop {
        let name = if attempt == 1 {
            format!("crash-{stamp}.txt")
        } else {
            format!("crash-{stamp}-{attempt}.txt")
        };
        let candidate = dir.join(name);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut file) => {
                io::Write::write_all(&mut file, text.as_bytes())?;
                break candidate;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => attempt += 1,
            Err(err) => return Err(err),
        }
    };
    prune(dir);
    Ok(path)
}

fn report_from_text(path: &Path, text: String) -> CrashReport {
    let kind = if text.starts_with(EXIT_HEADER) {
        CrashKind::UnexpectedExit
    } else {
        CrashKind::Panic
    };
    CrashReport {
        path: path.to_path_buf(),
        kind,
        text,
    }
}

pub fn read_report(path: &Path) -> io::Result<CrashReport> {
    Ok(report_from_text(path, fs::read_to_string(path)?))
}

/// An exclusive lock on a pending report, held while a dialog offers it, so no other Gulpsuite
/// process offers the same report at the same time. Dropping the claim releases it; release it
/// before saving, renaming or deleting the report (Windows refuses those on a locked file).
pub struct ReportClaim {
    _file: Option<fs::File>,
}

/// Reads and claims the report at `path`. `None` when another process holds its claim or it
/// cannot be read. Where the file system has no lock support it is read unclaimed.
pub fn claim_report(path: &Path) -> Option<(CrashReport, ReportClaim)> {
    let mut file = fs::OpenOptions::new().read(true).open(path).ok()?;
    match file.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => return None,
        Err(fs::TryLockError::Error(_)) => {
            return Some((read_report(path).ok()?, ReportClaim { _file: None }));
        }
    }
    let mut text = String::new();
    io::Read::read_to_string(&mut file, &mut text).ok()?;
    Some((
        report_from_text(path, text),
        ReportClaim { _file: Some(file) },
    ))
}

/// What makes two panic reports the same crash: their `Location:` and their message. `None` for
/// unexpected-exit reports, which are each their own event, and for text without those parts.
pub fn duplicate_key(report: &CrashReport) -> Option<String> {
    if report.kind != CrashKind::Panic {
        return None;
    }
    let location = report.text.lines().find_map(|l| l.strip_prefix("Location: "))?;
    let message = report
        .text
        .split_once("\nMessage:\n")?
        .1
        .split_once("\n\nBacktrace:")?
        .0;
    Some(format!("{location}\n{message}"))
}

/// True only for a pending `crash-*.txt` file directly inside `dir`, the only kind of file the
/// `--crash-report` window may open (and later rename). Symbolic links are resolved first.
pub fn is_pending_report_in(dir: &Path, path: &Path) -> bool {
    let (Ok(dir), Ok(path)) = (dir.canonicalize(), path.canonicalize()) else {
        return false;
    };
    path.parent() == Some(dir.as_path()) && path.is_file() && is_report_file(&path, &["txt"])
}

/// Reports that still await a decision (`crash-*.txt`), oldest first.
pub fn pending_reports(dir: &Path) -> Vec<PathBuf> {
    report_files(dir, &["txt"])
}

/// Renames a pending report to `.reported` or `.dismissed`.
pub fn mark(path: &Path, outcome: Outcome) -> io::Result<PathBuf> {
    let ext = match outcome {
        Outcome::Reported => "reported",
        Outcome::Dismissed => "dismissed",
    };
    let target = path.with_extension(ext);
    fs::rename(path, &target)?;
    Ok(target)
}

/// Stores the user's edits to a pending report.
pub fn save_edited(path: &Path, text: &str) -> io::Result<()> {
    fs::write(path, text)
}

/// This process's session in one crash folder: its `running-<pid>` marker, held open with an
/// exclusive lock until the session ends. The OS releases the lock when the process dies in any
/// way, so a marker whose lock can be taken belongs to an instance that did not exit cleanly.
struct Session {
    dir: PathBuf,
    marker: PathBuf,
    _lock: fs::File,
}

static SESSIONS: Mutex<Vec<Session>> = Mutex::new(Vec::new());

fn sessions() -> std::sync::MutexGuard<'static, Vec<Session>> {
    SESSIONS.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn markers(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| {
                    path.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with(MARKER_PREFIX))
                })
                .collect()
        })
        .unwrap_or_default();
    found.sort();
    found
}

/// Reads a marker whose lock is free, i.e. one left by an instance that is gone. `None` when
/// another live instance holds it or it cannot be checked.
fn read_stale_marker(marker: &Path) -> Option<String> {
    let mut file = fs::OpenOptions::new().read(true).write(true).open(marker).ok()?;
    file.try_lock().ok()?;
    let mut launched = String::new();
    let _ = io::Read::read_to_string(&mut file, &mut launched);
    Some(launched)
}

fn write_unexpected_exit_report(dir: &Path, marker: &str, now: OffsetDateTime) -> Option<PathBuf> {
    let launched = marker.lines().next().unwrap_or("").trim();
    let launched = if launched.is_empty() { "unknown" } else { launched };
    let text = format_unexpected_exit_report(
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        &redact(launched),
        ended_by(marker),
    );
    write_report(dir, &text, now).ok()
}

/// Begins this process's session in `dir`. Every `running-*` marker whose lock is free was left
/// by an instance that did not exit cleanly: each gets one unexpected-exit report, whose paths
/// are returned, and is deleted. Markers still locked belong to live instances and are left
/// alone. Then this process writes and locks its own `running-<pid>` marker. Calling it again
/// for the same folder while the session is open reports nothing new.
pub fn start_session(dir: &Path, now: OffsetDateTime) -> Vec<PathBuf> {
    let _ = fs::create_dir_all(dir);
    let mut sessions = sessions();
    let mut reports = Vec::new();
    for marker in markers(dir) {
        if let Some(launched) = read_stale_marker(&marker) {
            reports.extend(write_unexpected_exit_report(dir, &launched, now));
            let _ = fs::remove_file(&marker);
        }
    }
    if !sessions.iter().any(|s| s.dir == dir) {
        let marker = dir.join(format!("{MARKER_PREFIX}{}", std::process::id()));
        let opened = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&marker);
        if let Ok(mut file) = opened {
            // Without lock support (some network file systems) the marker still records the
            // launch; it is then never taken for stale, so no false report is shown.
            let _ = file.try_lock();
            let _ = io::Write::write_all(&mut file, rfc3339(now).as_bytes());
            #[cfg(unix)]
            signals::set_marker(std::os::fd::AsRawFd::as_raw_fd(&file));
            sessions.push(Session {
                dir: dir.to_path_buf(),
                marker,
                _lock: file,
            });
        }
    }
    reports
}

/// Ends this process's session in `dir` cleanly: releases and deletes its own marker only.
pub fn end_session(dir: &Path) {
    let session = {
        let mut sessions = sessions();
        let index = sessions.iter().position(|s| s.dir == dir);
        index.map(|i| sessions.remove(i))
    };
    if let Some(session) = session {
        // Before the file is closed: its number may be reused at once.
        #[cfg(unix)]
        signals::set_marker(-1);
        let marker = session.marker.clone();
        drop(session);
        let _ = fs::remove_file(marker);
    }
}

/// Ends every session of this process cleanly.
#[cfg(unix)]
fn end_all_sessions() {
    let dirs: Vec<PathBuf> = sessions().iter().map(|s| s.dir.clone()).collect();
    for dir in dirs {
        end_session(&dir);
    }
}

/// Handles the signals that end the app on Linux and macOS: one that asks it to stop (Ctrl+C, a
/// closed terminal, `kill`, a logout) ends the session, so it is not reported as a crash, and one
/// that means it crashed is named in the next start's report. Does nothing on Windows.
pub fn watch_signals() {
    #[cfg(unix)]
    signals::watch();
}

/// Sets how a stop signal closes the app. Called on another thread; the app is ended if it has
/// not closed a few seconds later, or at a second signal. Without it the app is ended at once.
pub fn on_stop_signal(close: impl Fn() + Send + 'static) {
    #[cfg(unix)]
    signals::set_close(Box::new(close));
    #[cfg(not(unix))]
    let _ = close;
}

fn message_line(report_text: &str) -> Option<&str> {
    let mut lines = report_text.lines();
    lines.find(|line| *line == "Message:")?;
    lines.map(str::trim).find(|line| !line.is_empty())
}

pub fn issue_title(report_text: &str) -> String {
    let subject = match message_line(report_text) {
        Some(line) => line,
        None => report_text
            .lines()
            .next()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .unwrap_or("Gulpsuite crash"),
    };
    // An unexpected exit has no message; the signal tells one such report from another.
    let signal = report_text
        .lines()
        .find_map(|line| line.strip_prefix(ENDED_BY))
        .and_then(|cause| cause.split(' ').next())
        .filter(|cause| subject == EXIT_HEADER && cause.starts_with("SIG"))
        .map(|signal| format!(" ({signal})"))
        .unwrap_or_default();
    truncate_chars(&format!("Crash: {subject}{signal}"), MAX_TITLE_CHARS)
}

fn build_issue_url(repo: &str, title: &str, body: &str) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("title", title)
        .append_pair("body", body)
        .finish();
    format!("https://github.com/{repo}/issues/new?{query}")
}

/// Pre-filled new-issue URL, at most [`MAX_ISSUE_URL`] characters. An over-long body is cut
/// from its end and followed by a note.
pub fn issue_url(repo: &str, report_text: &str) -> String {
    let title = issue_title(report_text);
    let full = build_issue_url(repo, &title, report_text);
    if full.len() <= MAX_ISSUE_URL {
        return full;
    }
    let chars: Vec<char> = report_text.chars().collect();
    let candidate = |keep: usize| {
        let mut body: String = chars[..keep].iter().collect();
        body.push_str(TRUNCATION_NOTE);
        build_issue_url(repo, &title, &body)
    };
    // The encoded length grows monotonically with `keep`, so binary search the largest fit.
    let (mut lo, mut hi) = (0usize, chars.len());
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if candidate(mid).len() <= MAX_ISSUE_URL {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    candidate(lo)
}

/// Background-thread panics that get a report file in one process. A panic loop on a worker
/// thread would otherwise write a report per panic, churn the folder and prune older reports.
pub const MAX_BACKGROUND_REPORTS: usize = 3;

thread_local! {
    /// Set while this thread runs the hook. std already aborts a panic raised inside a panic
    /// hook, so this only keeps the hook from running for its own thread twice; other threads'
    /// panics, such as a main-thread panic during a worker's panic loop, are still reported.
    static IN_HOOK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
static BACKGROUND_WRITES: AtomicUsize = AtomicUsize::new(0);
static CRASH_WINDOW_LAUNCHED: AtomicBool = AtomicBool::new(false);
static BACKGROUND_REPORTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Takes one of `max` slots from `counter`; false once they are all taken.
fn take_slot(counter: &AtomicUsize, max: usize) -> bool {
    counter
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| (n < max).then_some(n + 1))
        .is_ok()
}

/// True only the first time it is called for `flag`.
fn first_time(flag: &AtomicBool) -> bool {
    !flag.swap(true, Ordering::SeqCst)
}

fn push_background(path: PathBuf) {
    if let Ok(mut queue) = BACKGROUND_REPORTS.try_lock() {
        queue.push(path);
    }
}

#[doc(hidden)]
pub fn push_background_report_for_test(path: PathBuf) {
    if let Ok(mut queue) = BACKGROUND_REPORTS.lock() {
        queue.push(path);
    }
}

/// Reports written by panics on non-main threads since the last call.
pub fn take_background_reports() -> Vec<PathBuf> {
    BACKGROUND_REPORTS
        .lock()
        .map(|mut queue| std::mem::take(&mut *queue))
        .unwrap_or_default()
}

/// The executable the crash window runs from: the AppImage itself when set, because
/// `current_exe()` points into the AppImage's mount, which goes away with the dying process.
fn crash_window_exe(
    appimage: Option<std::ffi::OsString>,
    current: Option<PathBuf>,
) -> Option<PathBuf> {
    appimage
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .or(current)
}

fn crash_window_command(exe: &Path, report: &Path) -> std::process::Command {
    let mut command = std::process::Command::new(exe);
    command
        .arg("--crash-report")
        .arg(report)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // The test panic hook would otherwise end the crash window as well, so manual QA with
    // `GULPSUITE_TEST_PANIC=1 cargo run` would never see it.
    #[cfg(debug_assertions)]
    command.env_remove("GULPSUITE_TEST_PANIC");
    command
}

/// Opens the crash window for `path`, at most once per process: a second panic while the main
/// thread unwinds (a panicking `Drop`) writes its report but opens no second window.
fn launch_crash_window(path: &Path) {
    if !first_time(&CRASH_WINDOW_LAUNCHED) {
        return;
    }
    #[cfg(debug_assertions)]
    if let Some(record) = std::env::var_os("GULPSUITE_CRASH_LAUNCH_RECORD") {
        let _ = fs::write(record, path.to_string_lossy().as_bytes());
        return;
    }
    let exe = crash_window_exe(std::env::var_os("APPIMAGE"), std::env::current_exe().ok());
    if let Some(exe) = exe {
        let _ = crash_window_command(&exe, path).spawn();
    }
}

/// Writes a panic report. A main-thread panic ends the process, so the running marker is removed
/// too; otherwise the next launch would offer a second "closed unexpectedly" report for it.
fn record_panic(
    dir: &Path,
    text: &str,
    now: OffsetDateTime,
    main_thread: bool,
) -> io::Result<PathBuf> {
    let path = write_report(dir, text, now)?;
    if main_thread {
        end_session(dir);
    }
    Ok(path)
}

fn handle_panic(info: &std::panic::PanicHookInfo<'_>, dir: &Path, spawn_crash_window: bool) {
    let current = std::thread::current();
    let thread = current.name().unwrap_or("<unnamed>");
    let is_main = thread == "main";
    // Past the cap a background panic is left to the default hook's stderr line: no file, no
    // backtrace symbolization, no pruning of older reports.
    if !is_main && !take_slot(&BACKGROUND_WRITES, MAX_BACKGROUND_REPORTS) {
        return;
    }
    let payload = info.payload();
    let message = payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "<non-string panic payload>".to_string());
    let location = info
        .location()
        .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
        .unwrap_or_else(|| "<unknown>".to_string());
    let backtrace = std::backtrace::Backtrace::force_capture().to_string();
    let text = build_panic_report(
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        thread,
        &location,
        &message,
        &backtrace,
    );
    let Ok(path) = record_panic(dir, &text, OffsetDateTime::now_utc(), is_main) else {
        return;
    };
    if is_main && spawn_crash_window {
        launch_crash_window(&path);
    } else {
        push_background(path);
    }
}

/// Installs the panic hook, chaining the previous one. Every step is best effort. The hook does
/// not panic (a panic inside a panic hook makes std abort the process), and a thread never
/// re-enters it.
pub fn install(dir: PathBuf, spawn_crash_window: bool) {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // `try_with` fails only while this thread's locals are being destroyed; skip then.
        let entered = IN_HOOK.try_with(|busy| !busy.replace(true)).unwrap_or(false);
        if entered {
            handle_panic(info, &dir, spawn_crash_window);
            let _ = IN_HOOK.try_with(|busy| busy.set(false));
        }
        previous(info);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gulpsuite-crash-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn t0() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap()
    }

    #[test]
    fn redacts_url_host_and_path() {
        assert_eq!(
            redact("GET https://client.example/a?b=1 failed"),
            "GET https://<redacted> failed"
        );
    }

    #[test]
    fn redacts_sensitive_header_values() {
        let r = redact("cookie: sid=abc; x=1\nAuthorization: Bearer xyz\nHost: h");
        assert_eq!(r, "cookie: <redacted>\nAuthorization: <redacted>\nHost: <redacted>");
    }

    #[test]
    fn redacts_every_listed_header_at_line_start() {
        for name in [
            "Cookie",
            "Set-Cookie",
            "Authorization",
            "Proxy-Authorization",
            "Host",
            "Origin",
            "Referer",
            "X-Api-Key",
            "X-Auth-Token",
            "X-CSRF-Token",
        ] {
            let r = redact(&format!("{name}: secret-value; more=1\nnext line"));
            assert_eq!(r, format!("{name}: <redacted>\nnext line"), "{name}");
        }
    }

    #[test]
    fn redacts_header_map_debug_output() {
        let r = redact(
            r#"headers: {"host": "portal.acme-bank.internal", "cookie": "sid=abc123; role=admin", "set-cookie": "a=b", "proxy-authorization": "Basic Zm9vOmJhcg=="}"#,
        );
        assert_eq!(
            r,
            r#"headers: {"host": "<redacted>", "cookie": "<redacted>", "set-cookie": "<redacted>", "proxy-authorization": "<redacted>"}"#
        );
    }

    #[test]
    fn redacts_headers_in_an_escaped_request() {
        let r = redact(
            r#"bad request "GET / HTTP/1.1\r\nHost: portal.acme\r\nCookie: sid=abc123\r\nAuthorization: Basic dXNlcjpwYXNz\r\nAccept: */*\r\n""#,
        );
        assert_eq!(
            r,
            r#"bad request "GET / HTTP/1.1\r\nHost: <redacted>\r\nCookie: <redacted>\r\nAuthorization: <redacted>\r\nAccept: */*\r\n""#
        );
    }

    #[test]
    fn redacts_headers_mid_line() {
        assert_eq!(
            redact("sent cookie: sid=abc123 then failed"),
            "sent cookie: <redacted>"
        );
        assert_eq!(
            redact("request (authorization: Bearer abc) rejected\nnext"),
            "request (authorization: <redacted>\nnext"
        );
    }

    #[test]
    fn redacts_ip_addresses_and_host_names() {
        assert_eq!(
            redact("connect 10.20.30.40:8443 refused for portal.acme-bank.internal"),
            "connect <redacted>:8443 refused for <redacted>"
        );
        assert_eq!(redact("bind [::1]:8080 failed"), "bind [<redacted>]:8080 failed");
        assert_eq!(
            redact("no route to 2001:db8::8a2e:370:7334 or fe80::1%en0"),
            "no route to <redacted> or <redacted>%en0"
        );
        assert_eq!(
            redact("upstream API.Example.COM timed out"),
            "upstream <redacted> timed out"
        );
    }

    #[test]
    fn redacts_secret_named_fields() {
        assert_eq!(
            redact("body user=bob&password=Summer2024!&remember=1"),
            "body user=bob&password=<redacted>&remember=1"
        );
        assert_eq!(
            redact("q?access_token=abc&apiKey=k1 session_id=s1; csrf=c1"),
            "q?access_token=<redacted>&apiKey=<redacted> session_id=<redacted>; csrf=<redacted>"
        );
        assert_eq!(
            redact(r#"Login { user: "bob", password: "hunter2", token: "t" }"#),
            r#"Login { user: "bob", password: "<redacted>", token: "<redacted>" }"#
        );
    }

    #[test]
    fn token_rule_starts_at_twenty_four_characters() {
        let short = "0123456789abcdef0123456";
        assert_eq!(short.len(), 23);
        assert_eq!(redact(&format!("t {short} end")), format!("t {short} end"));
        assert_eq!(redact(&format!("t {short}7 end")), "t <redacted> end");
    }

    #[test]
    fn code_paths_and_crate_paths_survive() {
        for text in [
            "engine/src/ui/app.rs:120:9",
            "   3: <serde::de::impls::StringVisitor as serde::de::Visitor>::visit_str",
            "  12: <hyper::proto::h1::role::Server as hyper::proto::h1::Http1Transaction>::parse",
            "             at /Users/me/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hyper-1.5.0/src/proto/h1/role.rs:123:5",
            "   7: gulpsuite::proxy::session::run::{{closure}}",
            "assertion failed: idx < self.items.len()",
            "called `Option::unwrap()` on a `None` value",
            "2026-12-08T10:11:12Z",
            "   9: std::sys::backtrace::__rust_begin_short_backtrace",
            "  10: BaseThreadInitThunk\n  11: kernel32.dll",
            "index out of bounds: the len is 3 but the index is 7",
            "Gulpsuite v0.3.0 failed after 1.5s",
            "  13: 0x1003a4b2c - core::panicking::panic_fmt",
        ] {
            assert_eq!(redact(text), text);
        }
    }

    #[test]
    fn redacts_long_tokens_and_emails() {
        let r = redact("t=0123456789abcdef0123456789abcdef by a.b@c.io");
        assert!(!r.contains("0123456789abcdef") && !r.contains("a.b@c.io"));
    }

    #[test]
    fn keeps_short_words() {
        assert_eq!(redact("index out of range 7"), "index out of range 7");
    }

    #[test]
    fn truncate_never_splits_a_character() {
        assert_eq!(truncate_chars(&"é".repeat(1500), 1000).chars().count(), 1000);
    }

    #[test]
    fn write_prunes_to_twenty() {
        let dir = temp_dir("prune");
        let mut paths = Vec::new();
        for i in 0..25 {
            paths.push(write_report(&dir, "x", t0() + Duration::seconds(i)).unwrap());
        }
        assert_eq!(report_files(&dir, &["txt"]).len(), MAX_REPORTS);
        assert!(paths[..5].iter().all(|p| !p.exists()));
        assert!(paths[5..].iter().all(|p| p.exists()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn same_second_reports_get_suffixes() {
        let dir = temp_dir("clash");
        let a = write_report(&dir, "a", t0()).unwrap();
        let b = write_report(&dir, "b", t0()).unwrap();
        assert_ne!(a, b);
        assert!(b.to_string_lossy().ends_with("-2.txt"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_excludes_reported_and_dismissed() {
        let dir = temp_dir("pending");
        let a = write_report(&dir, "a", t0()).unwrap();
        let b = write_report(&dir, "b", t0() + Duration::seconds(1)).unwrap();
        let c = write_report(&dir, "c", t0() + Duration::seconds(2)).unwrap();
        mark(&a, Outcome::Reported).unwrap();
        mark(&b, Outcome::Dismissed).unwrap();
        assert_eq!(pending_reports(&dir), vec![c]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn marker_is_not_a_report_and_survives_pruning() {
        let dir = temp_dir("marker");
        assert!(start_session(&dir, t0()).is_empty());
        for i in 0..25 {
            write_report(&dir, "x", t0() + Duration::seconds(i)).unwrap();
        }
        assert!(own_marker(&dir).exists());
        end_session(&dir);
        assert!(pending_reports(&dir).iter().all(|p| p.extension().unwrap() == "txt"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Retries for up to 1 s. A lock just released can stay held for a few milliseconds by a child
    /// process another test is spawning: between fork and exec the child shares this process's
    /// open files.
    fn retry<T>(mut attempt: impl FnMut() -> Option<T>) -> T {
        for _ in 0..100 {
            if let Some(value) = attempt() {
                return value;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("still locked after 1 s");
    }

    fn own_marker(dir: &Path) -> PathBuf {
        dir.join(format!("running-{}", std::process::id()))
    }

    /// A marker left by an instance that was killed: present, but nobody holds its lock.
    fn stale_marker(dir: &Path, pid: u32, launched: &str) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let marker = dir.join(format!("running-{pid}"));
        fs::write(&marker, launched).unwrap();
        marker
    }

    #[test]
    fn stale_marker_yields_one_unexpected_exit_report() {
        let dir = temp_dir("session");
        let marker = stale_marker(&dir, 4_000_000_001, "2023-11-14T22:13:20Z");
        let reports = start_session(&dir, t0() + Duration::seconds(5));
        assert_eq!(reports.len(), 1, "{reports:?}");
        let report = read_report(&reports[0]).unwrap();
        assert!(report.text.starts_with("Gulpsuite closed unexpectedly"));
        assert!(report.text.contains("Previous launch: 2023-11-14T22:13:20Z"));
        assert_eq!(report.kind, CrashKind::UnexpectedExit);
        assert!(!marker.exists(), "a reported stale marker is deleted");
        assert!(own_marker(&dir).exists());
        end_session(&dir);
        assert!(!own_marker(&dir).exists());
        assert!(start_session(&dir, t0() + Duration::seconds(10)).is_empty());
        end_session(&dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn each_stale_marker_gets_its_own_report() {
        let dir = temp_dir("stale-two");
        stale_marker(&dir, 4_000_000_002, "2023-11-14T22:13:20Z");
        stale_marker(&dir, 4_000_000_003, "2023-11-14T22:13:21Z");
        let reports = start_session(&dir, t0() + Duration::seconds(5));
        assert_eq!(reports.len(), 2, "{reports:?}");
        end_session(&dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_live_instance_marker_is_left_alone() {
        let dir = temp_dir("live");
        let marker = stale_marker(&dir, 4_000_000_004, "2023-11-14T22:13:20Z");
        // Another running instance holds the lock on its marker.
        let held = fs::OpenOptions::new().read(true).write(true).open(&marker).unwrap();
        held.try_lock().unwrap();
        assert!(start_session(&dir, t0()).is_empty());
        assert!(marker.exists(), "a live instance keeps its marker");
        // That instance quits cleanly: our session's end removes only our own marker.
        end_session(&dir);
        assert!(marker.exists());
        assert!(!own_marker(&dir).exists());
        // Once it is killed, its lock is released and the next start reports it.
        drop(held);
        assert_eq!(retry(|| Some(start_session(&dir, t0())).filter(|r| !r.is_empty())).len(), 1);
        end_session(&dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_second_start_in_the_same_process_reports_nothing() {
        let dir = temp_dir("restart");
        assert!(start_session(&dir, t0()).is_empty());
        assert!(start_session(&dir, t0()).is_empty());
        assert!(own_marker(&dir).exists());
        end_session(&dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue_url_is_capped_and_decodes() {
        let text = format_panic_report(
            "0.3.0",
            "macos",
            "aarch64",
            "main",
            "a.rs:1:1",
            "boom",
            &"frame\n".repeat(5000),
        );
        let url = issue_url("Aryma-f4/gulpsuite", &text);
        assert!(
            url.len() <= MAX_ISSUE_URL
                && url.starts_with(
                    "https://github.com/Aryma-f4/gulpsuite/issues/new?title=Crash%3A+boom"
                )
        );
        let parsed = url::Url::parse(&url).unwrap();
        let body = parsed
            .query_pairs()
            .find(|(k, _)| k == "body")
            .unwrap()
            .1
            .into_owned();
        assert!(body.ends_with(
            "(Report truncated. The full report is on your clipboard and in the crash folder.)"
        ));
    }

    #[test]
    fn multibyte_report_url_is_capped() {
        let text = format_panic_report("0.3.0", "m", "a", "main", "a.rs:1:1", "boom", &"é€😀".repeat(3000));
        assert!(issue_url("Aryma-f4/gulpsuite", &text).len() <= MAX_ISSUE_URL);
    }

    #[test]
    fn short_report_is_not_truncated() {
        let text = format_panic_report("0.3.0", "macos", "aarch64", "main", "a.rs:1:1", "boom", "f");
        let url = issue_url("Aryma-f4/gulpsuite", &text);
        let parsed = url::Url::parse(&url).unwrap();
        let body = parsed
            .query_pairs()
            .find(|(k, _)| k == "body")
            .unwrap()
            .1
            .into_owned();
        assert_eq!(body, text);
    }

    #[test]
    fn hook_survives_multibyte_message() {
        let message = truncate_chars(&redact(&"é€😀".repeat(2000)), 1000);
        let text = format_panic_report("0.3.0", "macos", "aarch64", "main", "a.rs:1:1", &message, "f");
        assert!(std::str::from_utf8(text.as_bytes()).is_ok());
        let built = build_panic_report("0.3.0", "macos", "aarch64", "t", "a.rs:1:1", &"é€😀".repeat(2000), "f");
        assert!(built.contains("Message:\n"));
    }

    #[test]
    fn message_is_redacted_before_truncation() {
        let raw = format!("{}SECRET0123456789abcdefghijklmnopqrstuvwx tail", "a ".repeat(495));
        let built = build_panic_report("0.3.0", "m", "a", "t", "a.rs:1:1", &raw, "f");
        let msg = built
            .split("Message:\n")
            .nth(1)
            .unwrap()
            .split("\n\nBacktrace:")
            .next()
            .unwrap();
        assert!(!msg.contains("SECRET"), "{msg}");
        assert!(msg.chars().count() <= MAX_MESSAGE_CHARS);
        let email = format!("{}x.y@example.org", "a ".repeat(497));
        let built = build_panic_report("0.3.0", "m", "a", "t", "a.rs:1:1", &email, "f");
        assert!(!built.contains("x.y@") && !built.contains("example"));
    }

    #[test]
    fn paths_in_location_and_backtrace_survive() {
        let frame = "   3: gulpsuite::ui::app::update\n             at engine/src/ui/panels/intruder.rs:120:9\n   4: x\n             at /Users/dsi/projects/reverse/gulpsuite/engine/src/crash.rs:42:5";
        let loc = "engine/src/ui/panels/intruder.rs:120:9";
        let built = build_panic_report("0.3.0", "m", "a", "t", loc, "boom", frame);
        assert!(built.contains(&format!("Location: {loc}\n")));
        assert!(built.contains(frame));
        assert_eq!(
            redact("k=QWxhZGRpbjpvcGVuIHNlc2FtZQ/QWxhZGRpbjpvcGVuIHNlc2FtZQ9=="),
            "k=<redacted>"
        );
    }

    #[test]
    fn hex_segment_in_slashed_run_is_redacted() {
        assert_eq!(
            redact("GET /v1/tokens/0123456789abcdef0123456789abcdef ok"),
            "GET /v1/tokens/<redacted> ok"
        );
        assert_eq!(redact("/rustc/0123456789abcdef0123456789abcdef0123/library/x.rs"), "/rustc/<redacted>/library/x.rs");
        assert_eq!(redact("k=abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz"), "k=<redacted>/<redacted>");
    }

    #[test]
    fn main_thread_panic_removes_running_marker() {
        let dir = temp_dir("mainpanic");
        assert!(start_session(&dir, t0()).is_empty());
        record_panic(&dir, "r", t0(), false).unwrap();
        assert!(own_marker(&dir).exists());
        record_panic(&dir, "r", t0(), true).unwrap();
        assert!(!own_marker(&dir).exists());
        assert!(start_session(&dir, t0()).is_empty());
        end_session(&dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_report_detects_kind() {
        let dir = temp_dir("kind");
        let panic_text = format_panic_report("0.3.0", "macos", "aarch64", "main", "a.rs:1:1", "boom", "f");
        let exit_text = format_unexpected_exit_report("0.3.0", "macos", "aarch64", "2026-01-01T00:00:00Z", "unknown");
        let a = write_report(&dir, &panic_text, t0()).unwrap();
        let b = write_report(&dir, &exit_text, t0() + Duration::seconds(1)).unwrap();
        assert_eq!(read_report(&a).unwrap().kind, CrashKind::Panic);
        assert_eq!(read_report(&b).unwrap().kind, CrashKind::UnexpectedExit);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_edited_replaces_text() {
        let dir = temp_dir("edit");
        let a = write_report(&dir, "old", t0()).unwrap();
        save_edited(&a, "new").unwrap();
        assert_eq!(read_report(&a).unwrap().text, "new");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn background_slots_stop_at_the_cap_across_threads() {
        let counter = std::sync::Arc::new(AtomicUsize::new(0));
        let granted: usize = (0..50)
            .map(|_| {
                let counter = counter.clone();
                std::thread::spawn(move || take_slot(&counter, MAX_BACKGROUND_REPORTS))
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| usize::from(t.join().unwrap()))
            .sum();
        assert_eq!(granted, MAX_BACKGROUND_REPORTS);
    }

    #[test]
    fn crash_window_opens_once() {
        let flag = AtomicBool::new(false);
        assert!(first_time(&flag));
        assert!(!first_time(&flag));
        assert!(!first_time(&flag));
    }

    #[test]
    fn crash_window_runs_from_the_appimage_when_set() {
        let current = Some(PathBuf::from("/tmp/.mount_gulpXYZ/usr/bin/gulpsuite"));
        assert_eq!(
            crash_window_exe(Some("/home/u/Gulpsuite.AppImage".into()), current.clone()),
            Some(PathBuf::from("/home/u/Gulpsuite.AppImage"))
        );
        assert_eq!(crash_window_exe(None, current.clone()), current);
        assert_eq!(crash_window_exe(Some("".into()), current.clone()), current);
    }

    #[test]
    fn crash_window_command_drops_the_test_panic_variable() {
        let command = crash_window_command(Path::new("gulpsuite"), Path::new("crash-x.txt"));
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args, ["--crash-report", "crash-x.txt"]);
        let removed = command
            .get_envs()
            .any(|(key, value)| key == "GULPSUITE_TEST_PANIC" && value.is_none());
        assert!(removed);
    }

    #[test]
    fn a_claimed_report_cannot_be_claimed_again_until_released() {
        let dir = temp_dir("claim");
        let path = write_report(&dir, "a", t0()).unwrap();
        let (report, claim) = claim_report(&path).expect("free report");
        assert_eq!(report.text, "a");
        assert!(claim_report(&path).is_none(), "held by the first claim");
        drop(claim);
        retry(|| claim_report(&path));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_key_is_location_and_message() {
        let a = report_from_text(
            Path::new("a"),
            format_panic_report("0.3.0", "m", "a", "w1", "x.rs:1:1", "boom", "f1"),
        );
        let b = report_from_text(
            Path::new("b"),
            format_panic_report("0.3.0", "m", "a", "w2", "x.rs:1:1", "boom", "f2"),
        );
        let c = report_from_text(
            Path::new("c"),
            format_panic_report("0.3.0", "m", "a", "w1", "x.rs:1:1", "other", "f1"),
        );
        let exit = report_from_text(
            Path::new("d"),
            format_unexpected_exit_report("0.3.0", "m", "a", "2026-01-01T00:00:00Z", "unknown"),
        );
        assert!(duplicate_key(&a).is_some());
        assert_eq!(duplicate_key(&a), duplicate_key(&b));
        assert_ne!(duplicate_key(&a), duplicate_key(&c));
        assert_eq!(duplicate_key(&exit), None);
    }

    #[test]
    fn only_pending_reports_in_the_crash_folder_are_accepted() {
        let dir = temp_dir("accept");
        let report = write_report(&dir, "a", t0()).unwrap();
        assert!(is_pending_report_in(&dir, &report));
        let marked = mark(&write_report(&dir, "b", t0()).unwrap(), Outcome::Dismissed).unwrap();
        assert!(!is_pending_report_in(&dir, &marked));
        let notes = dir.join("notes.txt");
        fs::write(&notes, "x").unwrap();
        assert!(!is_pending_report_in(&dir, &notes));
        let outside = temp_dir("accept-outside");
        fs::create_dir_all(&outside).unwrap();
        let stray = outside.join("crash-20260101T000000Z.txt");
        fs::write(&stray, "x").unwrap();
        assert!(!is_pending_report_in(&dir, &stray));
        assert!(!is_pending_report_in(&dir, &dir.join("crash-missing.txt")));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }
}
