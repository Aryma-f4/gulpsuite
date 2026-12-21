use std::path::{Path, PathBuf};

use eframe::egui::Vec2;
use egui_kittest::{kittest::Queryable, Harness};
use gulpsuite::crash::{self, CrashKind};
use gulpsuite::ui::app::App;
use gulpsuite::ui::crash_dialog::{apply, CrashAction, CrashDialog};
use time::OffsetDateTime;

const BODY: &str = "You can send this report to the Gulpsuite issue tracker on GitHub. Check it first and edit anything you don't want public.";

/// Tests that run `App::update` take this: it drains the process-wide background report queue, so
/// two of them in parallel would take each other's reports.
static APP_UPDATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn app_update_lock() -> std::sync::MutexGuard<'static, ()> {
    APP_UPDATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "gulpsuite-crash-dialog-{tag}-{}-{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn panic_report_text() -> String {
    crash::format_panic_report(
        "0.2.6",
        "macos",
        "aarch64",
        "main",
        "src/ui/app.rs:1:1",
        "index out of bounds",
        "frame 0",
    )
}

fn write(dir: &Path, text: &str) -> PathBuf {
    crash::write_report(dir, text, OffsetDateTime::now_utc()).unwrap()
}

type DialogState = (CrashDialog, Option<CrashAction>);

fn dialog_harness(report: crash::CrashReport) -> Harness<'static, DialogState> {
    Harness::builder()
        .with_size(Vec2::new(560.0, 460.0))
        .build_ui_state(
            |ui, state: &mut DialogState| {
                if let Some(action) = state.0.ui(ui) {
                    state.1 = Some(action);
                }
            },
            (CrashDialog::new(report), None),
        )
}

#[test]
fn dialog_shows_title_text_and_buttons() {
    let dir = temp_dir("buttons");
    let path = write(&dir, &panic_report_text());
    let report = crash::read_report(&path).unwrap();
    let mut h = dialog_harness(report);
    h.run();
    assert_eq!(h.state().0.title(), "Gulpsuite just crashed");
    assert!(h.query_by_label(BODY).is_some(), "body text");
    let editor = h
        .get_all_by_role(eframe::egui::accesskit::Role::MultilineTextInput)
        .next()
        .expect("report editor");
    assert_eq!(
        editor.value().as_deref(),
        Some(panic_report_text().as_str())
    );
    assert!(h.query_by_label("Report on GitHub").is_some());
    assert!(h.query_by_label("Don't report").is_some());
    assert!(h.query_by_label("Open crash folder").is_some());
}

#[test]
fn report_button_returns_url_with_edited_text() {
    let dir = temp_dir("report");
    let path = write(&dir, &panic_report_text());
    let mut h = dialog_harness(crash::read_report(&path).unwrap());
    h.run();
    h.state_mut().0.text = "edited".into();
    h.run();
    h.get_by_label("Report on GitHub").click();
    h.run();
    match h.state().1.clone() {
        Some(CrashAction::Report { url, text }) => {
            assert_eq!(text, "edited");
            assert!(
                url.starts_with("https://github.com/Aryma-f4/gulpsuite/issues/new?title="),
                "{url}"
            );
            assert!(url.contains("body=edited"), "{url}");
        }
        other => panic!("expected Report, got {other:?}"),
    }
}

#[test]
fn dont_report_returns_dismiss_and_apply_marks_file() {
    let dir = temp_dir("dismiss");
    let path = write(&dir, &panic_report_text());
    let report = crash::read_report(&path).unwrap();
    let mut h = dialog_harness(report.clone());
    h.run();
    h.get_by_label("Don't report").click();
    h.run();
    let action = h.state().1.clone().expect("an action");
    assert_eq!(action, CrashAction::Dismiss);
    assert!(apply(&h.ctx, &report, action));
    assert!(!path.exists());
    assert!(path.with_extension("dismissed").exists());
    assert!(crash::pending_reports(&dir).is_empty());
}

#[test]
fn unexpected_exit_dialog_uses_its_title() {
    let dir = temp_dir("exit");
    let text =
        crash::format_unexpected_exit_report("0.2.6", "macos", "aarch64", "2026-12-08T00:00:00Z", "unknown");
    let report = crash::read_report(&write(&dir, &text)).unwrap();
    assert_eq!(report.kind, CrashKind::UnexpectedExit);
    let dialog = CrashDialog::new(report);
    assert_eq!(dialog.title(), "Gulpsuite closed unexpectedly last time");
    assert_eq!(dialog.text, text);
}

/// Debug builds only: it relies on `GULPSUITE_TEST_PANIC`, which release builds compile out, so
/// under `--release` the crash window would open for real and the test would hang.
#[cfg(debug_assertions)]
#[test]
fn crash_window_mode_never_spawns_another_window() {
    let data_root = temp_dir("window-mode");
    let crashes = gulpsuite::platform_paths::data_dir_for(
        std::env::consts::OS,
        data_root.to_str(),
        data_root.to_str(),
    )
    .unwrap()
    .join("crashes");
    let input = write(&crashes, &panic_report_text());
    let record = data_root.join("launch-record.txt");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_gulpsuite"))
        .arg("--crash-report")
        .arg(&input)
        .env("HOME", &data_root)
        .env("XDG_DATA_HOME", &data_root)
        .env("LOCALAPPDATA", &data_root)
        .env("GULPSUITE_TEST_PANIC", "1")
        .env("GULPSUITE_CRASH_LAUNCH_RECORD", &record)
        .output()
        .expect("run gulpsuite");

    assert!(
        !output.status.success(),
        "the test panic must end the process"
    );
    let pending = crash::pending_reports(&crashes);
    assert_eq!(pending.len(), 2, "a new report is written: {pending:?}");
    let new_report = pending.iter().find(|p| **p != input).unwrap();
    let text = std::fs::read_to_string(new_report).unwrap();
    assert!(text.contains("test panic at https://<redacted>"), "{text}");
    assert!(
        !record.exists(),
        "the crash window must never launch another window"
    );
}

#[test]
fn background_panic_shows_dialog_once_per_launch() {
    let _serial = app_update_lock();
    let dir = temp_dir("background");
    let first = write(&dir, &panic_report_text());
    let second = write(&dir, &panic_report_text());
    let mut h = Harness::builder()
        .with_size(Vec2::new(1360.0, 820.0))
        .build_eframe(|cc| App::with_context(&cc.egui_ctx));
    h.run();
    crash::push_background_report_for_test(first.clone());
    crash::push_background_report_for_test(second.clone());
    h.run();
    assert_eq!(h.query_all_by_label("Gulpsuite just crashed").count(), 1);
    assert_eq!(h.state().crash_queue.len(), 1);
    assert!(h.state().crash_background_shown);

    h.get_by_label("Don't report").click();
    h.run();
    assert!(h.query_by_label("Gulpsuite just crashed").is_none());
    assert!(h.state().crash_queue.is_empty());
    assert!(first.with_extension("dismissed").exists());
    // The second report was not offered this launch, but stays on disk for the next one.
    assert!(second.exists());

    crash::push_background_report_for_test(second.clone());
    h.run();
    assert!(h.query_by_label("Gulpsuite just crashed").is_none());
    assert!(h.state().crash_queue.is_empty());
}

#[test]
fn startup_offers_unclean_exit_first_then_pending_reports_once_each() {
    let dir = temp_dir("startup");
    // A previous instance that was killed left its marker behind, unlocked.
    std::fs::write(dir.join("running-4000000010"), "2026-12-08T00:00:00Z").unwrap();
    let now = OffsetDateTime::now_utc();
    let older =
        crash::write_report(&dir, &panic_report_text(), now - time::Duration::minutes(2)).unwrap();
    let other = panic_report_text().replace("index out of bounds", "attempt to divide by zero");
    let newer = crash::write_report(&dir, &other, now - time::Duration::minutes(1)).unwrap();
    let queue = gulpsuite::ui::crash_dialog::startup_queue(&dir, now);
    crash::end_session(&dir);
    let kinds: Vec<_> = queue.iter().map(|d| d.report.kind.clone()).collect();
    assert_eq!(
        kinds,
        vec![
            CrashKind::UnexpectedExit,
            CrashKind::Panic,
            CrashKind::Panic
        ]
    );
    assert_eq!(queue[1].report.path, older);
    assert_eq!(queue[2].report.path, newer);
}

#[test]
fn relaunch_cleanup_ends_the_crash_session() {
    let dir = temp_dir("relaunch");
    let now = OffsetDateTime::now_utc();
    let mut app = App::with_context(&eframe::egui::Context::default());
    app.attach_crash_session(dir.clone(), now);
    let own = dir.join(format!("running-{}", std::process::id()));
    assert!(own.exists(), "the session marker is written");
    // What "Relaunch Gulpsuite" runs once the new instance is spawned, before this one exits.
    app.prepare_relaunch();
    assert!(!own.exists(), "the marker is gone, so the next launch reports nothing");
    let leftover: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("running-"))
        .collect();
    assert!(leftover.is_empty(), "{leftover:?}");
}

#[test]
fn startup_offers_one_dialog_per_distinct_panic() {
    let dir = temp_dir("collapse");
    let now = OffsetDateTime::now_utc();
    let mut same = Vec::new();
    for minutes in [5, 4, 3] {
        same.push(
            crash::write_report(&dir, &panic_report_text(), now - time::Duration::minutes(minutes))
                .unwrap(),
        );
    }
    let other = panic_report_text().replace("index out of bounds", "attempt to divide by zero");
    let distinct = crash::write_report(&dir, &other, now - time::Duration::minutes(1)).unwrap();
    let queue = gulpsuite::ui::crash_dialog::startup_queue(&dir, now);
    crash::end_session(&dir);
    let offered: Vec<_> = queue.iter().map(|d| d.report.path.clone()).collect();
    assert_eq!(offered, vec![same[2].clone(), distinct], "the newest of the repeats is kept");
    assert!(same[0].with_extension("dismissed").exists());
    assert!(same[1].with_extension("dismissed").exists());
}

#[test]
fn a_report_open_in_another_window_is_not_offered() {
    let dir = temp_dir("claimed");
    let now = OffsetDateTime::now_utc();
    let path = write(&dir, &panic_report_text());
    // Another Gulpsuite process (the crash window, or a second instance) is showing it.
    let (_, claim) = crash::claim_report(&path).unwrap();
    let queue = gulpsuite::ui::crash_dialog::startup_queue(&dir, now);
    assert!(queue.is_empty());
    assert!(path.exists(), "left pending for whoever shows it");
    drop(claim);
    // A lock just released can stay held for a few milliseconds by a child process another test
    // is spawning: between fork and exec the child shares this process's open files.
    let mut queue = gulpsuite::ui::crash_dialog::startup_queue(&dir, now);
    for _ in 0..100 {
        if !queue.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
        queue = gulpsuite::ui::crash_dialog::startup_queue(&dir, now);
    }
    crash::end_session(&dir);
    assert_eq!(queue.len(), 1);
    // While this queue offers it, it is claimed in turn.
    assert!(crash::claim_report(&path).is_none());
}

#[test]
fn quitting_marks_a_shown_dialog_dismissed() {
    let _serial = app_update_lock();
    let dir = temp_dir("quit");
    let now = OffsetDateTime::now_utc();
    let shown = crash::write_report(&dir, &panic_report_text(), now - time::Duration::minutes(2))
        .unwrap();
    let other = panic_report_text().replace("index out of bounds", "attempt to divide by zero");
    let waiting = crash::write_report(&dir, &other, now - time::Duration::minutes(1)).unwrap();
    let session_dir = dir.clone();
    let mut h = Harness::builder()
        .with_size(Vec2::new(1360.0, 820.0))
        .build_eframe(move |cc| {
            let mut app = App::with_context(&cc.egui_ctx);
            app.attach_crash_session(session_dir.clone(), now);
            app
        });
    h.run();
    assert_eq!(h.query_all_by_label("Gulpsuite just crashed").count(), 1);
    eframe::App::on_exit(h.state_mut(), None);
    assert!(shown.with_extension("dismissed").exists(), "the shown dialog is answered");
    assert!(waiting.exists(), "a report never shown is offered next time");
    assert!(!dir.join(format!("running-{}", std::process::id())).exists());
}

/// Debug builds only, like `crash_window_mode_never_spawns_another_window`: if the check were
/// missing, a release build would open the window and hang.
#[cfg(debug_assertions)]
#[test]
fn crash_window_rejects_anything_but_a_pending_report_in_the_crash_folder() {
    let data_root = temp_dir("reject");
    let crashes = gulpsuite::platform_paths::data_dir_for(
        std::env::consts::OS,
        data_root.to_str(),
        data_root.to_str(),
    )
    .unwrap()
    .join("crashes");
    std::fs::create_dir_all(&crashes).unwrap();
    let outside = data_root.join("crash-20260101T000000Z.txt");
    let wrong_name = crashes.join("notes.txt");
    let marked = crashes.join("crash-20260101T000000Z.dismissed");
    for file in [&outside, &wrong_name, &marked] {
        std::fs::write(file, "keep me").unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_gulpsuite"))
            .arg("--crash-report")
            .arg(file)
            .env("HOME", &data_root)
            .env("XDG_DATA_HOME", &data_root)
            .env("LOCALAPPDATA", &data_root)
            // Were the check missing, this test panic would end the window process instead.
            .env("GULPSUITE_TEST_PANIC", "1")
            .output()
            .expect("run gulpsuite");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{file:?}: {stderr}");
        assert!(stderr.contains("--crash-report only opens"), "{stderr}");
        assert_eq!(std::fs::read_to_string(file).unwrap(), "keep me");
        assert!(crash::pending_reports(&crashes).is_empty(), "no panic report written");
    }
    let names: Vec<_> = std::fs::read_dir(&crashes)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 2, "nothing renamed or added: {names:?}");
}
