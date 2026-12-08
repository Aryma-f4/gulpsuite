//! Gulpsuite: the app itself.
//!
//! The proxy runs on Tokio threads inside this process and is driven directly by the UI, so there
//! is no subprocess and no wire protocol between them.
//!
//! `gulpsuite --crash-report <file>` instead opens the small window that offers to report a
//! crash of the main window; the panic hook launches it.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

use gulpsuite::crash;
use gulpsuite::ui::app::App;
use gulpsuite::ui::crash_dialog::CrashWindowApp;

fn main() -> eframe::Result<()> {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if let [flag, file] = args.as_slice() {
        if flag == "--crash-report" {
            return run_crash_window(PathBuf::from(file));
        }
    }

    if let Some(dir) = crash::crash_dir() {
        crash::install(dir, true);
    }
    test_panic();

    let title = format!(
        "Gulpsuite v{} — Temporary Project",
        env!("CARGO_PKG_VERSION")
    );
    let options = eframe::NativeOptions {
        multisampling: 4,
        viewport: eframe::egui::ViewportBuilder::default()
            .with_app_id("gulpsuite")
            .with_inner_size([1360.0, 820.0])
            .with_min_inner_size([860.0, 540.0])
            .with_title(title.clone())
            .with_icon(gulpsuite::app_icon()),
        ..Default::default()
    };
    eframe::run_native(&title, options, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}

fn run_crash_window(report: PathBuf) -> eframe::Result<()> {
    // `false`: a crash in this window never launches another one.
    if let Some(dir) = crash::crash_dir() {
        crash::install(dir, false);
    }
    test_panic();

    let app =
        CrashWindowApp::new(&report).map_err(|err| eframe::Error::AppCreation(Box::new(err)))?;
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_app_id("gulpsuite")
            .with_inner_size([560.0, 460.0])
            .with_title("Gulpsuite")
            .with_icon(gulpsuite::app_icon()),
        ..Default::default()
    };
    eframe::run_native("Gulpsuite", options, Box::new(|_cc| Ok(Box::new(app))))
}

/// Debug builds only: `GULPSUITE_TEST_PANIC` makes startup panic, to exercise the crash reporter.
fn test_panic() {
    #[cfg(debug_assertions)]
    if std::env::var_os("GULPSUITE_TEST_PANIC").is_some() {
        panic!("test panic at https://client.example/secret?token=0123456789abcdef0123456789");
    }
}
