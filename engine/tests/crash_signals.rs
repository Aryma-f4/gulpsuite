//! How a run ends decides whether the next start reports a crash (issue #9). Each test starts a
//! child process (this test binary again, running `child`) that opens a crash session without a
//! window, ends it in one particular way, and then looks at what the next start would report.
#![cfg(unix)]

use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use gulpsuite::crash;
use time::OffsetDateTime;

/// Not a test of its own: the process the tests below start and end.
#[test]
#[ignore = "started by the other tests"]
fn child() {
    let Some(dir) = std::env::var_os("CRASH_SIGNALS_DIR").map(PathBuf::from) else { return };
    let mode = std::env::var("CRASH_SIGNALS_MODE").unwrap_or_default();
    // A shell starts background jobs with SIGINT ignored, which the app would rightly keep.
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        unsafe { libc::signal(signal, libc::SIG_DFL) };
    }
    if mode == "nohup" {
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
    }
    crash::watch_signals();
    let _ = crash::start_session(&dir, OffsetDateTime::now_utc());
    match mode.as_str() {
        "closes" => crash::on_stop_signal(|| std::process::exit(0)),
        "stuck" => crash::on_stop_signal(|| {}),
        "segfault" => unsafe { std::ptr::null_mut::<u8>().write_volatile(1) },
        "abort" => std::process::abort(),
        "overflow" => {
            std::hint::black_box(overflow(1));
        }
        _ => {}
    }
    std::fs::write(dir.join("ready"), "").unwrap();
    std::thread::sleep(Duration::from_secs(30));
}

#[allow(unconditional_recursion)]
fn overflow(depth: u64) -> u64 {
    let block = std::hint::black_box([depth; 512]);
    overflow(depth + 1) + block[7]
}

struct Run {
    dir: PathBuf,
    child: Option<Child>,
}

impl Drop for Run {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Run {
    fn start(tag: &str, mode: &str) -> Run {
        let dir = std::env::temp_dir().join(format!("gulpsuite-signals-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "child", "--nocapture", "--test-threads=1"])
            .env("CRASH_SIGNALS_DIR", &dir)
            .env("CRASH_SIGNALS_MODE", mode)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Run { dir, child: Some(child) }
    }

    fn ready(self) -> Run {
        let deadline = Instant::now() + Duration::from_secs(15);
        while !self.dir.join("ready").exists() {
            assert!(Instant::now() < deadline, "the child never opened its session");
            std::thread::sleep(Duration::from_millis(10));
        }
        self
    }

    fn signal(&self, signal: i32) {
        let pid = self.child.as_ref().unwrap().id() as i32;
        assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
    }

    /// Waits for the child to end, at most 15 s.
    fn wait(&mut self) -> Output {
        let mut child = self.child.take().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the child did not end");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        child.wait_with_output().unwrap()
    }

    /// The texts of the reports the next start would offer.
    fn next_start(&self) -> Vec<String> {
        let reports = crash::start_session(&self.dir, OffsetDateTime::now_utc());
        crash::end_session(&self.dir);
        reports.iter().map(|path| std::fs::read_to_string(path).unwrap()).collect()
    }
}

#[test]
fn being_told_to_stop_is_not_reported_as_a_crash() {
    for (tag, signal) in [("term", libc::SIGTERM), ("int", libc::SIGINT), ("hup", libc::SIGHUP)] {
        let mut run = Run::start(tag, "").ready();
        run.signal(signal);
        assert_eq!(run.wait().status.signal(), Some(signal), "{tag}: the signal still ends the app");
        assert_eq!(run.next_start(), Vec::<String>::new(), "{tag} was reported as a crash");
    }
}

#[test]
fn a_stop_signal_lets_the_app_close_itself() {
    let mut run = Run::start("closes", "closes").ready();
    run.signal(libc::SIGTERM);
    assert_eq!(run.wait().status.code(), Some(0), "the app closes on its own");
    assert_eq!(run.next_start(), Vec::<String>::new());
}

#[test]
fn a_second_stop_signal_ends_an_app_that_does_not_close() {
    let mut run = Run::start("stuck", "stuck").ready();
    let started = Instant::now();
    run.signal(libc::SIGINT);
    std::thread::sleep(Duration::from_millis(300));
    assert!(run.child.as_mut().unwrap().try_wait().unwrap().is_none(), "it gets time to close");
    run.signal(libc::SIGINT);
    assert_eq!(run.wait().status.signal(), Some(libc::SIGINT));
    assert!(started.elapsed() < Duration::from_secs(4), "a second Ctrl+C must not wait");
    assert_eq!(run.next_start(), Vec::<String>::new());
}

#[test]
fn an_app_that_ignores_a_stop_signal_is_ended_after_a_while() {
    let mut run = Run::start("deadline", "stuck").ready();
    run.signal(libc::SIGTERM);
    assert_eq!(run.wait().status.signal(), Some(libc::SIGTERM));
    assert_eq!(run.next_start(), Vec::<String>::new());
}

#[test]
fn nohup_keeps_the_app_running_when_the_terminal_closes() {
    let mut run = Run::start("nohup", "nohup").ready();
    run.signal(libc::SIGHUP);
    std::thread::sleep(Duration::from_millis(300));
    assert!(run.child.as_mut().unwrap().try_wait().unwrap().is_none(), "nohup was undone");
    run.signal(libc::SIGTERM);
    assert_eq!(run.wait().status.signal(), Some(libc::SIGTERM));
}

#[test]
fn a_crash_report_names_the_signal_that_ended_the_app() {
    for (mode, names) in [("segfault", &["SIGSEGV", "SIGBUS"][..]), ("abort", &["SIGABRT"][..])] {
        let mut run = Run::start(mode, mode);
        assert!(run.wait().status.signal().is_some(), "{mode} must still end the app");
        let reports = run.next_start();
        assert_eq!(reports.len(), 1, "{mode}");
        let named = names.iter().find(|name| reports[0].contains(&format!("\nEnded by: {name} (")));
        let name = named.unwrap_or_else(|| panic!("{mode}: no cause in {}", reports[0]));
        assert_eq!(
            crash::issue_title(&reports[0]),
            format!("Crash: Gulpsuite closed unexpectedly ({name})")
        );
        assert!(reports[0].contains("\nPrevious launch: 20"), "{}", reports[0]);
    }
}

#[test]
fn a_stack_overflow_keeps_rusts_own_message() {
    let mut run = Run::start("overflow", "overflow");
    let output = run.wait();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("has overflowed its stack"), "{stderr}");
    let reports = run.next_start();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].contains("\nEnded by: SIG"), "{}", reports[0]);
}

#[test]
fn a_killed_app_is_reported_with_an_unknown_cause() {
    let mut run = Run::start("kill", "").ready();
    run.signal(libc::SIGKILL);
    run.wait();
    let reports = run.next_start();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].contains("\nEnded by: unknown ("), "{}", reports[0]);
    assert_eq!(crash::issue_title(&reports[0]), "Crash: Gulpsuite closed unexpectedly");
}
