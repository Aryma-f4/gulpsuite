//! End-to-end crash reporter tests: each runs the real `gulpsuite` binary with a debug-only
//! test panic.
//!
//! Debug builds only. `GULPSUITE_TEST_PANIC` and `GULPSUITE_CRASH_LAUNCH_RECORD` are compiled out
//! of release builds, so under `--release` the binary would open its real window and these tests
//! would hang instead of failing.
#![cfg(debug_assertions)]

use std::path::{Path, PathBuf};
use std::process::Output;

use gulpsuite::crash;
use time::OffsetDateTime;

struct Run {
    root: PathBuf,
    crashes: PathBuf,
    record: PathBuf,
    output: Output,
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Runs `gulpsuite` with `GULPSUITE_TEST_PANIC=<mode>` and a private data folder.
fn run(tag: &str, mode: &str) -> Run {
    let root: PathBuf = std::env::temp_dir().join(format!(
        "gulpsuite-crash-e2e-{tag}-{}-{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let crashes = gulpsuite::platform_paths::data_dir_for(
        std::env::consts::OS,
        root.to_str(),
        root.to_str(),
    )
    .unwrap()
    .join("crashes");
    let record = root.join("launch-record.txt");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_gulpsuite"))
        .env("HOME", &root)
        .env("XDG_DATA_HOME", &root)
        .env("LOCALAPPDATA", &root)
        .env("GULPSUITE_TEST_PANIC", mode)
        .env("GULPSUITE_CRASH_LAUNCH_RECORD", &record)
        .output()
        .expect("run gulpsuite");
    Run {
        root,
        crashes,
        record,
        output,
    }
}

fn reports(crashes: &Path) -> Vec<(PathBuf, String)> {
    crash::pending_reports(crashes)
        .into_iter()
        .map(|p| {
            let text = std::fs::read_to_string(&p).unwrap();
            (p, text)
        })
        .collect()
}

#[test]
fn a_startup_panic_writes_a_redacted_report_and_asks_for_the_crash_window() {
    let run = run("startup", "1");
    assert!(!run.output.status.success(), "the test panic must end the process");

    let reports = reports(&run.crashes);
    assert_eq!(reports.len(), 1, "exactly one report: {reports:?}");
    let (path, text) = &reports[0];
    assert!(text.starts_with("Gulpsuite crash report"), "{text}");
    assert!(text.contains("Thread: main"), "{text}");
    assert!(text.contains("https://<redacted>"), "{text}");
    assert!(!text.contains("client.example"), "{text}");
    assert!(!text.contains("0123456789abcdef"), "{text}");

    let launched = std::fs::read_to_string(&run.record).expect("launch record written");
    assert_eq!(PathBuf::from(launched.trim()), *path);
}

#[test]
fn a_background_panic_loop_writes_at_most_three_reports_and_the_main_panic_still_one() {
    let run = run("loop", "background");
    assert!(!run.output.status.success(), "the test panic must end the process");

    let reports = reports(&run.crashes);
    let background: Vec<_> = reports
        .iter()
        .filter(|(_, text)| text.contains("Thread: test-worker"))
        .collect();
    let main: Vec<_> = reports
        .iter()
        .filter(|(_, text)| text.contains("Thread: main"))
        .collect();
    assert_eq!(
        background.len(),
        crash::MAX_BACKGROUND_REPORTS,
        "50 worker panics, capped: {reports:?}"
    );
    assert_eq!(main.len(), 1, "{reports:?}");
    let launched = std::fs::read_to_string(&run.record).expect("launch record written");
    assert_eq!(PathBuf::from(launched.trim()), main[0].0);

    // The next launch offers one dialog per distinct crash, not one per file.
    let queue = gulpsuite::ui::crash_dialog::startup_queue(&run.crashes, OffsetDateTime::now_utc());
    crash::end_session(&run.crashes);
    assert_eq!(queue.len(), 2, "one worker panic and the main panic");
    let dismissed = std::fs::read_dir(&run.crashes)
        .unwrap()
        .filter(|e| e.as_ref().unwrap().path().extension().is_some_and(|x| x == "dismissed"))
        .count();
    assert_eq!(dismissed, crash::MAX_BACKGROUND_REPORTS - 1);
}

#[test]
fn a_panic_while_unwinding_opens_no_second_crash_window() {
    let run = run("drop", "drop");
    assert!(!run.output.status.success(), "the process must end");

    let reports = reports(&run.crashes);
    // The panicking drop, and std's own "panic in a destructor during cleanup", are recorded too.
    assert!(reports.len() >= 2, "every panic is recorded: {reports:?}");
    let first = reports
        .iter()
        .find(|(_, text)| text.contains("test panic at https://<redacted>"))
        .expect("the first panic's report");
    let launched = std::fs::read_to_string(&run.record).expect("launch record written");
    assert_eq!(
        PathBuf::from(launched.trim()),
        first.0,
        "only the first panic opens the crash window"
    );
}
