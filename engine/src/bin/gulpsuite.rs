//! Gulpsuite: the app itself.
//!
//! The proxy runs on Tokio threads inside this process and is driven directly by the UI, so there
//! is no subprocess and no wire protocol between them.
//!
//! `gulpsuite --crash-report <file>` instead opens the small window that offers to report a
//! crash of the main window; the panic hook launches it.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() -> eframe::Result<()> {
    gulpsuite::startup::run()
}
