//! The crash dialog: shows a recorded crash report, lets the user edit it, and opens a
//! pre-filled GitHub issue only when they click **Report on GitHub**. Nothing is sent
//! automatically.

use std::collections::VecDeque;
use std::path::Path;

use eframe::egui;
use time::OffsetDateTime;

use crate::crash::{self, CrashKind, CrashReport, Outcome};

const PANIC_TITLE: &str = "Gulpsuite just crashed";
const EXIT_TITLE: &str = "Gulpsuite closed unexpectedly last time";
const BODY: &str = "You can send this report to the Gulpsuite issue tracker on GitHub. Check it first and edit anything you don't want public.";
const EDITOR_ROWS: usize = 14;
const DIALOG_WIDTH: f32 = 560.0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrashAction {
    Report { url: String, text: String },
    Dismiss,
    OpenFolder,
}

pub struct CrashDialog {
    pub report: CrashReport,
    pub text: String,
}

impl CrashDialog {
    pub fn new(report: CrashReport) -> Self {
        let text = report.text.clone();
        Self { report, text }
    }

    pub fn title(&self) -> &'static str {
        match self.report.kind {
            CrashKind::Panic => PANIC_TITLE,
            CrashKind::UnexpectedExit => EXIT_TITLE,
        }
    }

    /// Draws the dialog contents into `ui`; returns the clicked action.
    pub fn ui(&mut self, ui: &mut egui::Ui) -> Option<CrashAction> {
        let mut action = None;
        ui.label(BODY);
        ui.add_space(6.0);
        let width = ui.available_width();
        let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
        egui::ScrollArea::vertical()
            .id_salt(("crash-report-editor", &self.report.path))
            .max_height(row_height * EDITOR_ROWS as f32 + 8.0)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.text)
                        .font(egui::TextStyle::Monospace)
                        .desired_rows(EDITOR_ROWS)
                        .desired_width(width),
                );
            });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Report on GitHub").clicked() {
                action = Some(CrashAction::Report {
                    url: crash::issue_url(crate::updater::DEFAULT_REPO, &self.text),
                    text: self.text.clone(),
                });
            }
            if ui.button("Don't report").clicked() {
                action = Some(CrashAction::Dismiss);
            }
            if ui.button("Open crash folder").clicked() {
                action = Some(CrashAction::OpenFolder);
            }
        });
        action
    }
}

/// Performs an action. Report saves the edits, copies them to the clipboard, opens the issue
/// page and marks the report as reported; Dismiss marks it as dismissed; OpenFolder opens the
/// crash folder and keeps the dialog. Returns true when the dialog should close.
pub fn apply(ctx: &egui::Context, report: &CrashReport, action: CrashAction) -> bool {
    match action {
        CrashAction::Report { url, text } => {
            let _ = crash::save_edited(&report.path, &text);
            ctx.copy_text(text);
            ctx.open_url(egui::OpenUrl::new_tab(url));
            let _ = crash::mark(&report.path, Outcome::Reported);
            true
        }
        CrashAction::Dismiss => {
            let _ = crash::mark(&report.path, Outcome::Dismissed);
            true
        }
        CrashAction::OpenFolder => {
            if let Some(folder) = report.path.parent() {
                open_folder(folder);
            }
            false
        }
    }
}

/// Opens `folder` in the system file manager, best effort.
fn open_folder(folder: &Path) {
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else if cfg!(target_os = "windows") {
        "explorer"
    } else {
        "xdg-open"
    };
    let _ = std::process::Command::new(opener).arg(folder).spawn();
}

/// Starts a session in `dir` and returns every report to offer: an unclean-exit report from the
/// previous run first, then each pending report, oldest first.
pub fn startup_queue(dir: &Path, now: OffsetDateTime) -> VecDeque<CrashDialog> {
    let unclean = crash::start_session(dir, now);
    let paths = unclean.iter().cloned().chain(
        crash::pending_reports(dir)
            .into_iter()
            .filter(|p| Some(p) != unclean.as_ref()),
    );
    paths
        .filter_map(|path| crash::read_report(&path).ok())
        .map(CrashDialog::new)
        .collect()
}

/// Queues the first background-thread report of this launch; later ones stay on disk and are
/// offered at the next start.
pub fn drain_background(queue: &mut VecDeque<CrashDialog>, shown: &mut bool) {
    for path in crash::take_background_reports() {
        if *shown {
            continue;
        }
        if let Ok(report) = crash::read_report(&path) {
            queue.push_back(CrashDialog::new(report));
            *shown = true;
        }
    }
}

/// Shows the front of `queue` in a centered window and pops it once it is answered. Closing the
/// window counts as Don't report.
pub fn show_front(ctx: &egui::Context, queue: &mut VecDeque<CrashDialog>) {
    let Some(dialog) = queue.front_mut() else {
        return;
    };
    let mut open = true;
    let mut action = None;
    egui::Window::new(dialog.title())
        .id(egui::Id::new(("crash-dialog", &dialog.report.path)))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .default_width(DIALOG_WIDTH)
        .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
        .show(ctx, |ui| action = dialog.ui(ui));
    let action = match action {
        Some(action) => action,
        None if !open => CrashAction::Dismiss,
        None => return,
    };
    if apply(ctx, &dialog.report, action) {
        queue.pop_front();
    }
}

/// The `--crash-report <file>` window, shown after the main window crashed.
pub struct CrashWindowApp {
    dialog: CrashDialog,
    answered: bool,
}

impl CrashWindowApp {
    pub fn new(path: &Path) -> std::io::Result<Self> {
        Ok(Self {
            dialog: CrashDialog::new(crash::read_report(path)?),
            answered: false,
        })
    }
}

impl eframe::App for CrashWindowApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let mut action = None;
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading(self.dialog.title());
            ui.add_space(6.0);
            action = self.dialog.ui(ui);
        });
        if let Some(action) = action {
            if apply(ctx, &self.dialog.report, action) {
                self.answered = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    /// Closing the window without choosing counts as Don't report.
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if !self.answered {
            let _ = crash::mark(&self.dialog.report.path, Outcome::Dismissed);
        }
    }
}
