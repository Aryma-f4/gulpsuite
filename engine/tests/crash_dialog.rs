use std::path::{Path, PathBuf};

use eframe::egui::Vec2;
use egui_kittest::{kittest::Queryable, Harness};
use gulpsuite::crash::{self, CrashKind};
use gulpsuite::ui::app::App;
use gulpsuite::ui::crash_dialog::{apply, CrashAction, CrashDialog};
use time::OffsetDateTime;

const BODY: &str = "You can send this report to the Gulpsuite issue tracker on GitHub. Check it first and edit anything you don't want public.";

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
        crash::format_unexpected_exit_report("0.2.6", "macos", "aarch64", "2026-12-08T00:00:00Z");
    let report = crash::read_report(&write(&dir, &text)).unwrap();
    assert_eq!(report.kind, CrashKind::UnexpectedExit);
    let dialog = CrashDialog::new(report);
    assert_eq!(dialog.title(), "Gulpsuite closed unexpectedly last time");
    assert_eq!(dialog.text, text);
}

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
