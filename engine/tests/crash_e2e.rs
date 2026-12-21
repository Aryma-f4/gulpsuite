//! End-to-end crash reporter tests: each runs the real app with a debug-only test panic, once as
//! the `gulpsuite` binary and once as the copy of `gulpsuite-setup` that the Windows setup
//! installs as `gulpsuite.exe`.
//!
//! Debug builds only. `GULPSUITE_TEST_PANIC` and `GULPSUITE_CRASH_LAUNCH_RECORD` are compiled out
//! of release builds, so under `--release` the binary would open its real window and these tests
//! would hang instead of failing.
#![cfg(debug_assertions)]

use std::ffi::OsStr;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use gulpsuite::crash;
use time::OffsetDateTime;

/// The programs users start as Gulpsuite.
#[derive(Clone, Copy, Debug)]
enum Program {
    App,
    InstalledSetup,
}

const PROGRAMS: [Program; 2] = [Program::App, Program::InstalledSetup];

impl Program {
    /// The program to run. The setup tells from its file name whether it is the installed app, so
    /// it is copied into `root` under the installed name.
    fn path(self, root: &Path) -> PathBuf {
        match self {
            Program::App => PathBuf::from(env!("CARGO_BIN_EXE_gulpsuite")),
            Program::InstalledSetup => {
                let installed = root.join(format!("gulpsuite{}", std::env::consts::EXE_SUFFIX));
                std::fs::copy(env!("CARGO_BIN_EXE_gulpsuite-setup"), &installed).unwrap();
                installed
            }
        }
    }
}

/// A private data folder, removed when the test ends.
struct Home {
    root: PathBuf,
    crashes: PathBuf,
    record: PathBuf,
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Home {
    fn new(tag: &str) -> Home {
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
        Home { root, crashes, record }
    }

    /// Runs `program` with `GULPSUITE_TEST_PANIC=<mode>`. One that opens its window instead of
    /// ending is stopped after 30 s.
    fn run(&self, program: Program, mode: &str, args: &[&OsStr]) -> Output {
        let mut child = Command::new(program.path(&self.root))
            .args(args)
            .env("HOME", &self.root)
            .env("XDG_DATA_HOME", &self.root)
            .env("LOCALAPPDATA", &self.root)
            .env("GULPSUITE_TEST_PANIC", mode)
            .env("GULPSUITE_CRASH_LAUNCH_RECORD", &self.record)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run gulpsuite");
        // Read on a thread of its own: 50 panics could fill the pipe and block the program.
        let mut pipe = child.stderr.take().unwrap();
        let reader = std::thread::spawn(move || {
            let mut text = Vec::new();
            let _ = pipe.read_to_end(&mut text);
            text
        });
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{program:?} did not end: it opened its window");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        Output { status, stdout: Vec::new(), stderr: reader.join().unwrap() }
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
    for program in PROGRAMS {
        let home = Home::new("startup");
        let output = home.run(program, "1", &[]);
        assert!(!output.status.success(), "{program:?}: the test panic must end the process");

        let reports = reports(&home.crashes);
        assert_eq!(reports.len(), 1, "{program:?}: exactly one report: {reports:?}");
        let (path, text) = &reports[0];
        assert!(text.starts_with("Gulpsuite crash report"), "{text}");
        assert!(text.contains("Thread: main"), "{text}");
        assert!(text.contains("https://<redacted>"), "{text}");
        assert!(!text.contains("client.example"), "{text}");
        assert!(!text.contains("0123456789abcdef"), "{text}");

        let launched = std::fs::read_to_string(&home.record).expect("launch record written");
        assert_eq!(PathBuf::from(launched.trim()), *path);
    }
}

#[test]
fn a_background_panic_loop_writes_at_most_three_reports_and_the_main_panic_still_one() {
    for program in PROGRAMS {
        let home = Home::new("loop");
        let output = home.run(program, "background", &[]);
        assert!(!output.status.success(), "{program:?}: the test panic must end the process");

        let reports = reports(&home.crashes);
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
            "{program:?}: 50 worker panics, capped: {reports:?}"
        );
        assert_eq!(main.len(), 1, "{program:?}: {reports:?}");
        let launched = std::fs::read_to_string(&home.record).expect("launch record written");
        assert_eq!(PathBuf::from(launched.trim()), main[0].0);

        // The next launch offers one dialog per distinct crash, not one per file.
        let queue = gulpsuite::ui::crash_dialog::startup_queue(&home.crashes, OffsetDateTime::now_utc());
        crash::end_session(&home.crashes);
        assert_eq!(queue.len(), 2, "one worker panic and the main panic");
        let dismissed = std::fs::read_dir(&home.crashes)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().path().extension().is_some_and(|x| x == "dismissed"))
            .count();
        assert_eq!(dismissed, crash::MAX_BACKGROUND_REPORTS - 1);
    }
}

#[test]
fn a_panic_while_unwinding_opens_no_second_crash_window() {
    for program in PROGRAMS {
        let home = Home::new("drop");
        let output = home.run(program, "drop", &[]);
        assert!(!output.status.success(), "{program:?}: the process must end");

        let reports = reports(&home.crashes);
        // The panicking drop, and std's own "panic in a destructor during cleanup", are recorded too.
        assert!(reports.len() >= 2, "{program:?}: every panic is recorded: {reports:?}");
        let first = reports
            .iter()
            .find(|(_, text)| text.contains("test panic at https://<redacted>"))
            .expect("the first panic's report");
        let launched = std::fs::read_to_string(&home.record).expect("launch record written");
        assert_eq!(
            PathBuf::from(launched.trim()),
            first.0,
            "only the first panic opens the crash window"
        );
    }
}

#[test]
fn a_panic_in_the_crash_window_is_saved_but_opens_no_other_crash_window() {
    for program in PROGRAMS {
        let home = Home::new("window");
        let pending = crash::write_report(
            &home.crashes,
            "Gulpsuite crash report\n\nMessage:\nearlier\n",
            OffsetDateTime::now_utc() - Duration::from_secs(60),
        )
        .unwrap();
        let output = home.run(program, "1", &["--crash-report".as_ref(), pending.as_os_str()]);
        assert!(!output.status.success(), "{program:?}: the test panic must end the process");

        let reports = reports(&home.crashes);
        assert_eq!(reports.len(), 2, "{program:?}: the earlier one and the window's: {reports:?}");
        assert!(reports.iter().any(|(_, text)| text.contains("Thread: main")), "{reports:?}");
        assert!(!home.record.exists(), "{program:?}: a crash window opened another one");
    }
}

#[test]
fn the_crash_window_opens_nothing_but_a_pending_report() {
    for program in PROGRAMS {
        let home = Home::new("other-file");
        let other = home.root.join("notes.txt");
        std::fs::write(&other, "mine").unwrap();
        let output = home.run(program, "1", &["--crash-report".as_ref(), other.as_os_str()]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{program:?}: {stderr}");
        assert!(stderr.contains("only opens a pending"), "{program:?}: {stderr}");
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "mine");
    }
}
