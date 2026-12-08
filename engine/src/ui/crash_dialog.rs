//! The crash dialog: shows a recorded crash report, lets the user edit it, and opens a
//! pre-filled GitHub issue only when they click **Report on GitHub**. Nothing is sent
//! automatically.

use std::collections::{HashMap, VecDeque};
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
    /// Set once the dialog has been on screen; a shown dialog left unanswered at quit counts as
    /// Don't report.
    pub shown: bool,
    /// Keeps other Gulpsuite processes from offering the same report while this dialog does.
    claim: Option<crash::ReportClaim>,
}

impl CrashDialog {
    pub fn new(report: CrashReport) -> Self {
        let text = report.text.clone();
        Self {
            report,
            text,
            shown: false,
            claim: None,
        }
    }

    /// Reads and claims the report at `path`. `None` when another Gulpsuite process is offering
    /// it already, or it cannot be read.
    pub fn claimed(path: &Path) -> Option<Self> {
        let (report, claim) = crash::claim_report(path)?;
        Some(Self {
            claim: Some(claim),
            ..Self::new(report)
        })
    }

    /// Performs `action` (see [`apply`]), releasing the claim first when the dialog closes, so
    /// the report file can be rewritten and renamed. Returns true when the dialog should close.
    pub fn answer(&mut self, ctx: &egui::Context, action: CrashAction) -> bool {
        if action != CrashAction::OpenFolder {
            self.claim = None;
        }
        apply(ctx, &self.report, action)
    }

    /// Marks the report as dismissed, as Don't report does.
    fn dismiss(mut self) {
        self.claim = None;
        let _ = crash::mark(&self.report.path, Outcome::Dismissed);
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

/// Starts a session in `dir` and returns every report to offer: the unclean-exit reports for
/// instances that did not close cleanly first, then each pending report, oldest first. A report
/// another Gulpsuite process is offering is skipped. Repeats of one panic (same location and
/// message, as a panic loop leaves) are offered once, as the newest; the others are marked
/// dismissed.
pub fn startup_queue(dir: &Path, now: OffsetDateTime) -> VecDeque<CrashDialog> {
    let unclean = crash::start_session(dir, now);
    let pending = crash::pending_reports(dir)
        .into_iter()
        .filter(|p| !unclean.contains(p));
    let dialogs: Vec<CrashDialog> = unclean
        .iter()
        .cloned()
        .chain(pending)
        .filter_map(|path| CrashDialog::claimed(&path))
        .collect();
    collapse_repeats(dialogs)
}

fn collapse_repeats(dialogs: Vec<CrashDialog>) -> VecDeque<CrashDialog> {
    let keys: Vec<Option<String>> = dialogs
        .iter()
        .map(|d| crash::duplicate_key(&d.report))
        .collect();
    let mut newest: HashMap<&str, usize> = HashMap::new();
    for (index, key) in keys.iter().enumerate() {
        if let Some(key) = key {
            newest.insert(key, index);
        }
    }
    let mut queue = VecDeque::new();
    for (index, dialog) in dialogs.into_iter().enumerate() {
        match &keys[index] {
            Some(key) if newest[key.as_str()] != index => dialog.dismiss(),
            _ => queue.push_back(dialog),
        }
    }
    queue
}

/// Queues the first background-thread report of this launch; later ones stay on disk and are
/// offered at the next start.
pub fn drain_background(queue: &mut VecDeque<CrashDialog>, shown: &mut bool) {
    for path in crash::take_background_reports() {
        if *shown {
            continue;
        }
        if let Some(dialog) = CrashDialog::claimed(&path) {
            queue.push_back(dialog);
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
    dialog.shown = true;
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
    if dialog.answer(ctx, action) {
        queue.pop_front();
    }
}

/// At quit: a dialog the user saw but did not answer counts as Don't report, so it is not
/// offered again. Dialogs never shown stay pending for the next launch.
pub fn dismiss_shown(queue: &mut VecDeque<CrashDialog>) {
    if queue.front().is_some_and(|dialog| dialog.shown) {
        if let Some(dialog) = queue.pop_front() {
            dialog.dismiss();
        }
    }
}

/// The `--crash-report <file>` window, shown after the main window crashed.
pub struct CrashWindowApp {
    dialog: CrashDialog,
    answered: bool,
}

impl CrashWindowApp {
    /// Claims the report for as long as the window is open, so a Gulpsuite started meanwhile
    /// does not offer it too. Fails when another process already offers it.
    pub fn new(path: &Path) -> std::io::Result<Self> {
        let dialog = CrashDialog::claimed(path).ok_or_else(|| {
            std::io::Error::other("the crash report is already open in another Gulpsuite window")
        })?;
        Ok(Self {
            dialog,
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
            if self.dialog.answer(ctx, action) {
                self.answered = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    /// Closing the window without choosing counts as Don't report.
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if !self.answered {
            self.answered = true;
            self.dialog.claim = None;
            let _ = crash::mark(&self.dialog.report.path, Outcome::Dismissed);
        }
    }
}
