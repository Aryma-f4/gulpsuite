//! Self-contained cross-platform Setup Wizard & Application binary (`gulpsuite-setup`).
//!
//! Dual-mode executable:
//! - When invoked as `*-setup*` or with `--setup` / `--yes`: runs the 4-step Graphical Setup Wizard
//!   (or headless CLI installer) and installs itself as `gulpsuite.exe` / `Gulpsuite.app` / `gulpsuite`
//!   plus `Uninstall.exe`, desktop/start-menu shortcuts, and publisher metadata (`Aryma-f4`).
//! - When invoked as the installed `gulpsuite.exe` / `gulpsuite` / `Gulpsuite`: launches the main
//!   `Gulpsuite` security suite directly.
//! - When invoked as `Uninstall.exe` or with `--uninstall`: removes the installation cleanly.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]


use gulpsuite::installer::{
    default_install_dir, detect_source_root, perform_install, perform_uninstall, SetupWizard,
};
use gulpsuite::ui::app::App;

fn main() -> eframe::Result<()> {
    let exe_name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();

    let parsed = gulpsuite::installer::parse_setup_args(std::env::args().skip(1));
    let yes = parsed.yes;
    let uninstall = parsed.uninstall || exe_name.contains("uninstall");
    let force_setup = parsed.force_setup;
    let prefix = parsed.prefix.clone();
    let source_root = parsed.source.clone().unwrap_or_else(detect_source_root);

    // If launched as the installed `gulpsuite.exe` / `gulpsuite` / `Gulpsuite` binary, run the main app!
    let is_setup_exe = exe_name.contains("setup") || exe_name.contains("install");
    if !is_setup_exe && !uninstall && !yes && !force_setup && prefix.is_none() {
        let title = format!("Gulpsuite v{} — Temporary Project", env!("CARGO_PKG_VERSION"));
        let options = eframe::NativeOptions {
            multisampling: 4,
            viewport: eframe::egui::ViewportBuilder::default()
                .with_inner_size([1280.0, 800.0])
                .with_min_inner_size([760.0, 480.0])
                .with_resizable(true)
                .with_title(title.clone())
                .with_icon(gulpsuite::app_icon()),
            ..Default::default()
        };
        return eframe::run_native(
            &title,
            options,
            Box::new(|cc| Ok(Box::new(App::new(cc)))),
        );
    }

    let platform = gulpsuite::browser::platform();
    // A directly run `Uninstall.exe` removes its own installation, not the default folder.
    let own_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(std::path::Path::to_path_buf));
    let dest = gulpsuite::installer::setup_destination(
        &gulpsuite::installer::SetupArgs { uninstall, ..parsed },
        own_dir.as_deref(),
        default_install_dir(platform),
    );

    if uninstall {
        if let Err(err) = perform_uninstall(&dest, platform) {
            eprintln!("Uninstall failed: {err}");
            std::process::exit(1);
        }
        println!("Uninstalled Gulpsuite from {}", dest.display());
        return Ok(());
    }

    if yes {
        match perform_install(
            &source_root,
            &dest,
            platform,
            env!("CARGO_PKG_VERSION"),
            true,
            true,
            |msg, pct| println!("[{:>3.0}%] {msg}", pct * 100.0),
        ) {
            Ok(installed) => {
                println!(
                    "Installed Gulpsuite (Publisher: Aryma-f4) to {}",
                    installed.display()
                );
                return Ok(());
            }
            Err(err) => {
                eprintln!("Setup failed: {err}");
                std::process::exit(1);
            }
        }
    }

    let mut wizard = SetupWizard::default();
    wizard.source_root = source_root;
    wizard.destination = dest.to_string_lossy().into_owned();

    let setup_title = format!(
        "Gulpsuite v{} Setup — Publisher: Aryma-f4",
        env!("CARGO_PKG_VERSION")
    );
    let options = eframe::NativeOptions {
        multisampling: 4,
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([720.0, 460.0])
            .with_min_inner_size([400.0, 300.0])
            .with_resizable(true)
            .with_title(setup_title.clone())
            .with_icon(gulpsuite::app_icon()),
        ..Default::default()
    };
    eframe::run_native(
        &setup_title,
        options,
        Box::new(|cc| {
            gulpsuite::ui::app::install_fonts(&cc.egui_ctx);
            Ok(Box::new(wizard))
        }),
    )
}
