//! Native cross-platform Setup Wizard (macOS, Linux, Windows) — Publisher: Aryma-f4.
//!
//! Mirrors the four install4j wizard screens:
//!   1. `WelcomeScreen`
//!   2. `InstallationDirectoryScreen`
//!   3. `InstallationScreen`
//!   4. `FinishedScreen`
//!
//! Works both with a staged Chromium bundle and as a 100% standalone single-file setup executable
//! (`Gulpsuite-*-windows-x64-setup.exe`, `gulpsuite-setup`).

use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};

use eframe::egui::{self, Color32, Context, RichText, Stroke, Ui, Vec2};

use crate::ui::theme::Theme;

pub const PUBLISHER: &str = "Aryma-f4";
pub const REPO_URL: &str = "https://github.com/Aryma-f4/gulpsuite";
pub const ATTACHED_BUNDLE_MAGIC: &[u8; 16] = b"GULPCHROMIUMZIP1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupStep {
    Welcome,
    Directory,
    Installing,
    Finished,
}

impl SetupStep {
    pub const ALL: [SetupStep; 4] = [
        SetupStep::Welcome,
        SetupStep::Directory,
        SetupStep::Installing,
        SetupStep::Finished,
    ];

    pub fn label(self) -> &'static str {
        match self {
            SetupStep::Welcome => "1. Welcome",
            SetupStep::Directory => "2. Select Destination",
            SetupStep::Installing => "3. Installing",
            SetupStep::Finished => "4. Finished",
        }
    }
}

#[derive(Clone, Debug)]
pub enum InstallProgress {
    Log(String, f32),
    Done(Result<PathBuf, String>),
}

pub struct SetupWizard {
    pub theme: Theme,
    pub step: SetupStep,
    pub platform: String,
    pub version: String,
    pub destination: String,
    pub include_chromium: bool,
    pub create_shortcut: bool,
    pub launch_on_finish: bool,
    pub progress: f32,
    pub logs: Vec<String>,
    pub installed_path: Option<PathBuf>,
    pub error: Option<String>,
    pub source_root: PathBuf,
    rx: Option<Receiver<InstallProgress>>,
}

impl Default for SetupWizard {
    fn default() -> Self {
        let platform = crate::browser::platform().to_string();
        let destination = default_install_dir(&platform)
            .to_string_lossy()
            .into_owned();
        Self {
            theme: Theme::load(false),
            step: SetupStep::Welcome,
            platform,
            version: env!("CARGO_PKG_VERSION").to_string(),
            destination,
            include_chromium: true,
            create_shortcut: true,
            launch_on_finish: true,
            progress: 0.0,
            logs: Vec::new(),
            installed_path: None,
            error: None,
            source_root: detect_source_root(),
            rx: None,
        }
    }
}

/// Command-line options of the setup wizard and of its `Uninstall.exe` copy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetupArgs {
    pub prefix: Option<PathBuf>,
    pub source: Option<PathBuf>,
    pub yes: bool,
    pub uninstall: bool,
    pub force_setup: bool,
}

/// Parses the setup's arguments: the native `--install --yes --prefix <dir>` flags, and the NSIS
/// silent-install convention `/S /D=<dir>` that deployment tools use.
pub fn parse_setup_args<I: IntoIterator<Item = String>>(args: I) -> SetupArgs {
    let mut parsed = SetupArgs::default();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--prefix" => parsed.prefix = args.next().map(PathBuf::from),
            "--source" => parsed.source = args.next().map(PathBuf::from),
            "--yes" | "-y" | "/S" => parsed.yes = true,
            "--uninstall" => parsed.uninstall = true,
            "--setup" | "--install" => parsed.force_setup = true,
            _ if arg.starts_with("--prefix=") => {
                parsed.prefix = Some(PathBuf::from(&arg["--prefix=".len()..]));
            }
            // NSIS: `/D=` is always last and never quoted, so a folder with spaces arrives split
            // into several arguments. It takes the rest of the command line.
            _ if arg.starts_with("/D=") => {
                let mut dir = arg["/D=".len()..].to_string();
                for rest in args.by_ref() {
                    dir.push(' ');
                    dir.push_str(&rest);
                }
                parsed.prefix = Some(PathBuf::from(dir));
            }
            _ => {}
        }
    }
    parsed
}

/// Where setup acts: an explicit folder always wins. Without one, an uninstaller removes the
/// folder it was run from (it lives inside the installation), and an install uses `default`.
pub fn setup_destination(args: &SetupArgs, exe_dir: Option<&Path>, default: PathBuf) -> PathBuf {
    if let Some(prefix) = &args.prefix {
        return prefix.clone();
    }
    match (args.uninstall, exe_dir) {
        (true, Some(own)) => own.to_path_buf(),
        _ => default,
    }
}

pub fn default_install_dir(platform: &str) -> PathBuf {
    if platform.starts_with("macos-") {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/Applications"))
            .join("Applications")
    } else if platform == "linux-x64" {
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".local/opt/gulpsuite"))
            .unwrap_or_else(|| PathBuf::from("/opt/gulpsuite"))
    } else {
        std::env::var_os("LOCALAPPDATA")
            .map(|d| PathBuf::from(d).join("Programs").join("Gulpsuite"))
            .unwrap_or_else(|| PathBuf::from("C:/Users/Public/Gulpsuite"))
    }
}

pub fn detect_source_root() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        let mut cursor = exe.parent();
        for _ in 0..5 {
            let Some(dir) = cursor else { break };
            if dir.join(".build/browser-stage/resources/chromium-manifest.json").is_file()
                || dir.join("Resources/chromium-manifest.json").is_file()
                || dir.join("resources/chromium-manifest.json").is_file()
                || dir.join("engine/Cargo.toml").is_file()
            {
                return dir.to_path_buf();
            }
            cursor = dir.parent();
        }
        if let Some(parent) = exe.parent() {
            return parent.to_path_buf();
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn find_payload_binary(source_root: &Path, platform: &str) -> Result<PathBuf, String> {
    let self_exe = std::env::current_exe().ok();
    choose_payload_binary(source_root, platform, self_exe.as_deref())
}

fn choose_payload_binary(
    source_root: &Path,
    platform: &str,
    self_exe: Option<&Path>,
) -> Result<PathBuf, String> {
    // A self-extracting setup is the complete, dual-mode payload (app, setup and uninstaller in
    // one binary). Never swap in a `gulpsuite.exe` found near it.
    if let Some(self_exe) = self_exe.filter(|exe| has_attached_bundle(exe)) {
        return Ok(self_exe.to_path_buf());
    }
    let exe_name = if platform == "windows-x64" {
        "gulpsuite.exe"
    } else {
        "gulpsuite"
    };
    let candidates = [
        source_root.join(exe_name),
        source_root.join("engine/target/release").join(exe_name),
        source_root.join("MacOS/Gulpsuite"),
        source_root.join("Contents/MacOS/Gulpsuite"),
    ];
    for candidate in candidates {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    // Self-contained fallback: `gulpsuite-setup` is a dual-mode executable that launches `App`
    // directly when installed as `gulpsuite.exe` / `gulpsuite` / `Gulpsuite`!
    if let Some(self_exe) = self_exe.filter(|exe| exe.is_file()) {
        return Ok(self_exe.to_path_buf());
    }
    Err(format!(
        "Gulpsuite binary not found under {}",
        source_root.display()
    ))
}

/// Whether `path` ends with the `[u64 zip_len_le][ATTACHED_BUNDLE_MAGIC]` trailer that
/// `packaging/package.py` appends to a self-extracting setup.
fn has_attached_bundle(path: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let total_len = file.metadata().map(|meta| meta.len()).unwrap_or(0);
    let mut trailer = [0u8; 24];
    if total_len <= 24
        || file.seek(SeekFrom::End(-24)).is_err()
        || file.read_exact(&mut trailer).is_err()
        || &trailer[8..24] != ATTACHED_BUNDLE_MAGIC
    {
        return false;
    }
    let zip_len = u64::from_le_bytes(trailer[0..8].try_into().unwrap());
    zip_len > 0 && zip_len + 24 < total_len
}

fn find_payload_resources(source_root: &Path) -> Option<PathBuf> {
    let candidates = [
        source_root.join(".build/browser-stage/resources"),
        source_root.join("Resources"),
        source_root.join("Contents/Resources"),
        source_root.join("resources"),
    ];
    candidates
        .into_iter()
        .find(|dir| dir.join("chromium-manifest.json").is_file())
}

fn copy_tree_preserving_links(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in std::fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let file_type = entry.file_type().map_err(|e| e.to_string())?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if file_type.is_symlink() {
            let target = std::fs::read_link(&from).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                let _ = std::fs::remove_file(&to);
                std::os::unix::fs::symlink(&target, &to).map_err(|e| e.to_string())?;
            }
            #[cfg(not(unix))]
            {
                let _ = target;
                std::fs::copy(&from, &to).map_err(|e| e.to_string())?;
            }
        } else if file_type.is_dir() {
            copy_tree_preserving_links(&from, &to)?;
        } else {
            std::fs::copy(&from, &to).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Renames an existing file at `target` to `<name>.old` so a new file can be written there.
///
/// Windows will not open a running executable for writing, but it does allow renaming it. An
/// in-app update runs the setup while `gulpsuite.exe` is still open, so overwriting in place
/// fails; renaming first lets the new binary take the name. A leftover `.old` from the previous
/// update is removed first; if that one is itself still running the error is ignored.
pub fn move_aside(target: &Path) {
    if !target.exists() {
        return;
    }
    let mut old_name = target.as_os_str().to_owned();
    old_name.push(".old");
    let old = PathBuf::from(old_name);
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::rename(target, &old);
}

/// Deletes the `.old` copy `move_aside` left once the new binary is in place. On macOS a stray
/// Mach-O in `Contents/MacOS` would break the bundle's code signature; on Windows the delete fails
/// while the old exe is still running and the next update's `move_aside` clears it instead.
pub fn discard_aside(target: &Path) {
    let mut old_name = target.as_os_str().to_owned();
    old_name.push(".old");
    let _ = std::fs::remove_file(PathBuf::from(old_name));
}

/// The command Windows runs for "Uninstall" in Apps & Features. It is a command line, so both
/// paths are quoted (spaces), and it names its own folder: without `--prefix` the uninstaller
/// would clean the default folder instead of the one the user chose.
pub fn uninstall_command(uninstaller: &Path, install_dir: &Path) -> String {
    format!(
        "\"{}\" --uninstall --prefix \"{}\"",
        uninstaller.display(),
        install_dir.display()
    )
}

/// The full path of a Windows system tool. Starting `tar`, `reg` or `wscript` by bare name would
/// search the setup's own folder (usually Downloads) first, so a planted copy there would run; the
/// System32 `tar` is also the bsdtar that can read the attached zip, unlike GNU tar from Git.
pub fn system_tool(system_root: Option<&std::ffi::OsStr>, name: &str) -> PathBuf {
    PathBuf::from(system_root.unwrap_or(std::ffi::OsStr::new(r"C:\Windows")))
        .join("System32")
        .join(format!("{name}.exe"))
}

/// The program to start for a Windows system tool on this machine.
fn windows_tool(name: &str) -> PathBuf {
    if cfg!(target_os = "windows") {
        system_tool(std::env::var_os("SystemRoot").as_deref(), name)
    } else {
        PathBuf::from(name)
    }
}

/// Checks if `binary_path` carries an attached `[zip_bytes][u64 zip_len_le][b"GULPCHROMIUMZIP1"]`
/// self-extracting Chromium bundle trailer.
/// - Always writes the clean executable prefix (`0..exe_len`) to `target_bin`.
/// - When `include_chromium` is true and an attached bundle is present, extracts it into `dest_resources`
///   and returns `Ok(true)`.
pub fn install_binary_and_extract_attached_bundle(
    binary_path: &Path,
    target_bin: &Path,
    dest_resources: &Path,
    include_chromium: bool,
) -> Result<bool, String> {
    move_aside(target_bin);
    use std::io::{Read, Seek, SeekFrom, Write};

    let mut file = std::fs::File::open(binary_path).map_err(|e| e.to_string())?;
    let total_len = file.metadata().map_err(|e| e.to_string())?.len();
    if total_len > 24 {
        file.seek(SeekFrom::End(-24)).map_err(|e| e.to_string())?;
        let mut trailer = [0u8; 24];
        if file.read_exact(&mut trailer).is_ok() && &trailer[8..24] == ATTACHED_BUNDLE_MAGIC {
            let zip_len = u64::from_le_bytes(trailer[0..8].try_into().unwrap());
            if zip_len > 0 && zip_len + 24 < total_len {
                let exe_len = total_len - 24 - zip_len;
                file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
                {
                    let mut out_bin =
                        std::fs::File::create(target_bin).map_err(|e| e.to_string())?;
                    let mut take_exe = (&mut file).take(exe_len);
                    std::io::copy(&mut take_exe, &mut out_bin).map_err(|e| e.to_string())?;
                    out_bin.flush().map_err(|e| e.to_string())?;
                }
                if !include_chromium {
                    return Ok(false);
                }
                std::fs::create_dir_all(dest_resources).map_err(|e| e.to_string())?;
                let tmp_zip = dest_resources.join(".gulpsuite-chromium-bundle.zip");
                file.seek(SeekFrom::Start(exe_len))
                    .map_err(|e| e.to_string())?;
                {
                    let mut out_zip =
                        std::fs::File::create(&tmp_zip).map_err(|e| e.to_string())?;
                    let mut take_zip = (&mut file).take(zip_len);
                    std::io::copy(&mut take_zip, &mut out_zip).map_err(|e| e.to_string())?;
                    out_zip.flush().map_err(|e| e.to_string())?;
                }
                let zip_str = tmp_zip.to_string_lossy().into_owned();
                let dst_str = dest_resources.to_string_lossy().into_owned();
                run_windows_hidden(windows_tool("tar"), &["-xf", &zip_str, "-C", &dst_str]);
                if !dest_resources.join("chromium-manifest.json").is_file() {
                    #[cfg(not(target_os = "windows"))]
                    {
                        let _ = std::process::Command::new("unzip")
                            .args(["-q", "-o", &zip_str, "-d", &dst_str])
                            .status();
                    }
                }
                let _ = std::fs::remove_file(&tmp_zip);
                return Ok(dest_resources.join("chromium-manifest.json").is_file());
            }
        }
    }

    std::fs::copy(binary_path, target_bin).map_err(|e| e.to_string())?;
    Ok(false)
}

/// Performs the installation into `destination` for `platform`.
pub fn perform_install(
    source_root: &Path,
    destination: &Path,
    platform: &str,
    version: &str,
    include_chromium: bool,
    create_shortcut: bool,
    mut on_progress: impl FnMut(&str, f32),
) -> Result<PathBuf, String> {
    on_progress("Locating Gulpsuite payload binary…", 0.15);
    let binary = find_payload_binary(source_root, platform)?;
    let resources = if include_chromium {
        find_payload_resources(source_root)
    } else {
        None
    };

    if platform.starts_with("macos-") {
        let app_dir = if destination
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.ends_with(".app"))
        {
            destination.to_path_buf()
        } else {
            destination.join("Gulpsuite.app")
        };
        on_progress(&format!("Creating bundle {}…", app_dir.display()), 0.35);
        let contents = app_dir.join("Contents");
        let macos = contents.join("MacOS");
        let res_dir = contents.join("Resources");
        std::fs::create_dir_all(&macos).map_err(|e| e.to_string())?;
        let target_bin = macos.join("Gulpsuite");
        on_progress("Installing Gulpsuite & attached Chromium runtime…", 0.55);
        let extracted_attached = install_binary_and_extract_attached_bundle(
            &binary,
            &target_bin,
            &res_dir,
            include_chromium,
        )?;
        discard_aside(&target_bin);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target_bin, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
        }
        if !extracted_attached {
            if let Some(res) = resources {
                on_progress("Installing bundled Chromium browser…", 0.65);
                copy_tree_preserving_links(&res, &res_dir)?;
            }
        }
        let _ = std::fs::create_dir_all(&res_dir);
        let _ = std::fs::write(
            res_dir.join("Gulpsuite.icns"),
            include_bytes!("../../packaging/macos/Gulpsuite.icns"),
        );
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\"><dict>\n\
             <key>CFBundleName</key><string>Gulpsuite</string>\n\
             <key>CFBundleDisplayName</key><string>Gulpsuite</string>\n\
             <key>CFBundleExecutable</key><string>Gulpsuite</string>\n\
             <key>CFBundleIconFile</key><string>Gulpsuite</string>\n\
             <key>CFBundleIdentifier</key><string>net.gulpsuite.app</string>\n\
             <key>CFBundlePackageType</key><string>APPL</string>\n\
             <key>CFBundleShortVersionString</key><string>{version}</string>\n\
             <key>CFBundleVersion</key><string>{version}</string>\n\
             <key>NSHumanReadableCopyright</key><string>Copyright (c) {PUBLISHER}</string>\n\
             <key>LSMinimumSystemVersion</key><string>11.0</string>\n\
             <key>NSHighResolutionCapable</key><true/>\n\
             </dict></plist>\n"
        );
        std::fs::write(contents.join("Info.plist"), plist).map_err(|e| e.to_string())?;
        std::fs::write(contents.join("PkgInfo"), b"APPL????").map_err(|e| e.to_string())?;
        on_progress("Signing application bundle…", 0.90);
        let _ = std::process::Command::new("codesign")
            .args(["--force", "--deep", "--sign", "-"])
            .arg(&app_dir)
            .output();
        on_progress("Installation complete.", 1.0);
        Ok(app_dir)
    } else {
        on_progress(&format!("Creating directory {}…", destination.display()), 0.35);
        std::fs::create_dir_all(destination).map_err(|e| e.to_string())?;
        let exe_name = if platform == "windows-x64" {
            "gulpsuite.exe"
        } else {
            "gulpsuite"
        };
        let target_bin = destination.join(exe_name);
        let res_dir = destination.join("resources");
        on_progress("Installing Gulpsuite & attached Chromium browser…", 0.55);
        let extracted_attached = install_binary_and_extract_attached_bundle(
            &binary,
            &target_bin,
            &res_dir,
            include_chromium,
        )?;
        discard_aside(&target_bin);
        if platform == "windows-x64" {
            let uninst_bin = destination.join("Uninstall.exe");
            let _ = std::fs::copy(&target_bin, &uninst_bin);
            let _ = std::fs::write(
                destination.join("gulpsuite.ico"),
                include_bytes!("../../packaging/windows/gulpsuite.ico"),
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target_bin, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
        }
        if !extracted_attached {
            if let Some(res) = resources {
                on_progress("Installing bundled Chromium browser…", 0.65);
                copy_tree_preserving_links(&res, &res_dir)?;
            }
        }
        if create_shortcut && platform == "linux-x64" {
            on_progress("Creating desktop entry and launcher symlink…", 0.90);
            if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
                let bin_dir = home.join(".local/bin");
                let app_dir = home.join(".local/share/applications");
                let _ = std::fs::create_dir_all(&bin_dir);
                let _ = std::fs::create_dir_all(&app_dir);
                #[cfg(unix)]
                {
                    let link = bin_dir.join("gulpsuite");
                    let _ = std::fs::remove_file(&link);
                    let _ = std::os::unix::fs::symlink(&target_bin, &link);
                }
                let desktop = format!(
                    "[Desktop Entry]\nType=Application\nName=Gulpsuite\n\
                     Comment=Web Security Testing Suite by {PUBLISHER}\n\
                     Exec={}\nTerminal=false\nCategories=Development;Network;Security;\nStartupNotify=true\n",
                    target_bin.display()
                );
                let _ = std::fs::write(app_dir.join("gulpsuite.desktop"), desktop);
            }
        } else if platform == "windows-x64" {
            on_progress("Registering publisher Aryma-f4 & creating Windows shortcuts…", 0.90);
            register_windows_installation(destination, &target_bin, version, create_shortcut);
        }
        on_progress("Installation complete.", 1.0);
        Ok(destination.to_path_buf())
    }
}

fn run_windows_hidden(program: impl AsRef<std::ffi::OsStr>, args: &[&str]) {
    let mut cmd = std::process::Command::new(program);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let _ = cmd.status();
}

fn register_windows_installation(
    destination: &Path,
    target_bin: &Path,
    version: &str,
    create_shortcut: bool,
) {
    let inst_dir = destination.to_string_lossy();
    let exe_path = target_bin.to_string_lossy();
    let ico_path = destination.join("gulpsuite.ico");
    let ico_str = if ico_path.is_file() {
        ico_path.to_string_lossy().into_owned()
    } else {
        exe_path.clone().into_owned()
    };
    let uninst_path = destination.join("Uninstall.exe");
    let uninst_str = uninstall_command(&uninst_path, destination);

    let reg_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Gulpsuite";
    for (name, val) in [
        ("DisplayName", "Gulpsuite"),
        ("DisplayVersion", version),
        ("Publisher", PUBLISHER),
        ("DisplayIcon", ico_str.as_str()),
        ("InstallLocation", &inst_dir),
        ("UninstallString", &uninst_str),
        ("URLInfoAbout", REPO_URL),
    ] {
        run_windows_hidden(
            windows_tool("reg"),
            &["add", reg_key, "/v", name, "/t", "REG_SZ", "/d", val, "/f"],
        );
    }
    for (name, val) in [
        ("NoModify", "1"),
        ("NoRepair", "1"),
        ("EstimatedSize", "28000"),
    ] {
        run_windows_hidden(
            windows_tool("reg"),
            &[
                "add",
                reg_key,
                "/v",
                name,
                "/t",
                "REG_DWORD",
                "/d",
                val,
                "/f",
            ],
        );
    }

    if create_shortcut {
        let vbs_path = std::env::temp_dir().join("gulpsuite_shortcuts.vbs");
        let exe_escaped = exe_path.replace('"', "\"\"");
        let dir_escaped = inst_dir.replace('"', "\"\"");
        let ico_escaped = ico_str.replace('"', "\"\"");
        let vbs = format!(
            "On Error Resume Next\r\n\
             Set ws = CreateObject(\"WScript.Shell\")\r\n\
             Set fso = CreateObject(\"Scripting.FileSystemObject\")\r\n\
             smDir = ws.ExpandEnvironmentStrings(\"%APPDATA%\") & \"\\Microsoft\\Windows\\Start Menu\\Programs\\Gulpsuite\"\r\n\
             If Not fso.FolderExists(smDir) Then fso.CreateFolder(smDir)\r\n\
             Set s1 = ws.CreateShortcut(smDir & \"\\Gulpsuite.lnk\")\r\n\
             s1.TargetPath = \"{exe_escaped}\"\r\n\
             s1.WorkingDirectory = \"{dir_escaped}\"\r\n\
             s1.IconLocation = \"{ico_escaped}\"\r\n\
             s1.Description = \"Gulpsuite by {PUBLISHER}\"\r\n\
             s1.Save\r\n\
             desk = ws.SpecialFolders(\"Desktop\")\r\n\
             Set s2 = ws.CreateShortcut(desk & \"\\Gulpsuite.lnk\")\r\n\
             s2.TargetPath = \"{exe_escaped}\"\r\n\
             s2.WorkingDirectory = \"{dir_escaped}\"\r\n\
             s2.IconLocation = \"{ico_escaped}\"\r\n\
             s2.Description = \"Gulpsuite by {PUBLISHER}\"\r\n\
             s2.Save\r\n"
        );
        if std::fs::write(&vbs_path, vbs).is_ok() {
            let vbs_str = vbs_path.to_string_lossy();
            run_windows_hidden(windows_tool("wscript"), &["//B", "//NoLogo", &vbs_str]);
            let _ = std::fs::remove_file(&vbs_path);
        }
    }
}

/// Removes installed application files while preserving user browser profiles and project data.
pub fn perform_uninstall(destination: &Path, platform: &str) -> Result<(), String> {
    if platform.starts_with("macos-") {
        let app_dir = if destination
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.ends_with(".app"))
        {
            destination.to_path_buf()
        } else {
            destination.join("Gulpsuite.app")
        };
        if app_dir.is_dir() {
            std::fs::remove_dir_all(&app_dir).map_err(|e| e.to_string())?;
        }
    } else {
        for rel in [
            "resources/chromium",
            "resources/chromium-manifest.json",
            "gulpsuite",
            "gulpsuite.exe",
            "Uninstall.exe",
        ] {
            let p = destination.join(rel);
            if p.is_dir() {
                let _ = std::fs::remove_dir_all(&p);
            } else if p.is_file() {
                let _ = std::fs::remove_file(&p);
            }
        }
        let _ = std::fs::remove_dir(destination.join("resources"));
        let _ = std::fs::remove_dir(destination);
        if platform == "windows-x64" {
            run_windows_hidden(
                windows_tool("reg"),
                &[
                    "delete",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Gulpsuite",
                    "/f",
                ],
            );
        }
    }
    Ok(())
}

impl SetupWizard {
    pub fn start_install(&mut self, ctx: Context) {
        self.step = SetupStep::Installing;
        self.progress = 0.05;
        self.logs.clear();
        self.error = None;
        let source_root = self.source_root.clone();
        let destination = PathBuf::from(self.destination.trim());
        let platform = self.platform.clone();
        let version = self.version.clone();
        let include_chromium = self.include_chromium;
        let create_shortcut = self.create_shortcut;
        let (tx, rx) = channel();
        self.rx = Some(rx);
        std::thread::spawn(move || {
            let res = perform_install(
                &source_root,
                &destination,
                &platform,
                &version,
                include_chromium,
                create_shortcut,
                |msg, pct| {
                    let _ = tx.send(InstallProgress::Log(msg.to_string(), pct));
                    ctx.request_repaint();
                },
            );
            let _ = tx.send(InstallProgress::Done(res));
            ctx.request_repaint();
        });
    }

    pub fn poll(&mut self) {
        let Some(rx) = &self.rx else { return };
        while let Ok(msg) = rx.try_recv() {
            match msg {
                InstallProgress::Log(line, pct) => {
                    self.logs.push(line);
                    self.progress = pct;
                }
                InstallProgress::Done(Ok(path)) => {
                    self.progress = 1.0;
                    self.installed_path = Some(path);
                    self.step = SetupStep::Finished;
                    self.rx = None;
                    return;
                }
                InstallProgress::Done(Err(err)) => {
                    self.error = Some(err);
                    self.step = SetupStep::Finished;
                    self.rx = None;
                    return;
                }
            }
        }
    }

    pub fn draw(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        self.draw_panels(&ctx);
    }

    pub fn draw_panels(&mut self, ctx: &Context) {
        self.poll();
        if self.step == SetupStep::Installing {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        }
        let theme = self.theme.clone();
        let win_w = ctx.content_rect().width().max(360.0);
        let compact_mode = win_w < 580.0;

        // 1. Pinned Bottom Navigation Footer (`< Back`, `Next >`, `Install`, `Finish`, `Cancel`)
        egui::TopBottomPanel::bottom("setup-wizard-footer")
            .exact_height(52.0)
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(0xF6, 0xF8, 0xFA))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0xD5, 0xD9, 0xE0)))
                    .inner_margin(egui::Margin::symmetric(16, 10)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if !compact_mode {
                        ui.label(
                            RichText::new(format!(
                                "Gulpsuite v{} · Publisher: {PUBLISHER}",
                                self.version
                            ))
                            .size(11.5)
                            .color(Color32::from_rgb(0x57, 0x60, 0x6A)),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        match self.step {
                            SetupStep::Welcome => {
                                if ui.button("Cancel").clicked() {
                                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                                if crate::ui::app::primary_button(ui, &theme, "Next >").clicked() {
                                    self.step = SetupStep::Directory;
                                }
                            }
                            SetupStep::Directory => {
                                if ui.button("Cancel").clicked() {
                                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                                if crate::ui::app::primary_button(ui, &theme, "Install").clicked() {
                                    let ctx = ui.ctx().clone();
                                    self.start_install(ctx);
                                }
                                if ui.button("< Back").clicked() {
                                    self.step = SetupStep::Welcome;
                                }
                            }
                            SetupStep::Installing => {}
                            SetupStep::Finished => {
                                if self.error.is_some() {
                                    if ui.button("Close").clicked() {
                                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                                    }
                                    if ui.button("< Back").clicked() {
                                        self.step = SetupStep::Directory;
                                    }
                                } else if crate::ui::app::primary_button(ui, &theme, "Finish")
                                    .clicked()
                                {
                                    if self.launch_on_finish {
                                        if let Some(path) = &self.installed_path {
                                            let bin = if path
                                                .join("Contents/MacOS/Gulpsuite")
                                                .is_file()
                                            {
                                                path.join("Contents/MacOS/Gulpsuite")
                                            } else if path.join("gulpsuite.exe").is_file() {
                                                path.join("gulpsuite.exe")
                                            } else {
                                                path.join("gulpsuite")
                                            };
                                            let _ = std::process::Command::new(bin).spawn();
                                        }
                                    }
                                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            }
                        }
                    });
                });
            });

        // 2. Responsive Step Navigation:
        //    - Compact top step bar when window width < 580px
        //    - Proportional left sidebar when window width >= 580px
        if compact_mode {
            egui::TopBottomPanel::top("setup-wizard-compact-top")
                .frame(
                    egui::Frame::new()
                        .fill(Color32::from_rgb(0xEB, 0xEE, 0xF2))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0xD5, 0xD9, 0xE0)))
                        .inner_margin(egui::Margin::symmetric(12, 8)),
                )
                .show(ctx, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        for step in SetupStep::ALL {
                            let active = self.step == step;
                            let color = if active {
                                Color32::from_rgb(0xE0, 0x53, 0x20)
                            } else {
                                Color32::from_rgb(0x57, 0x60, 0x6A)
                            };
                            ui.label(
                                RichText::new(step.label())
                                    .size(11.5)
                                    .strong()
                                    .color(color),
                            );
                        }
                    });
                });
        } else {
            let side_w = (win_w * 0.27).clamp(168.0, 215.0);
            egui::SidePanel::left("setup-wizard-sidebar")
                .exact_width(side_w)
                .resizable(false)
                .frame(
                    egui::Frame::new()
                        .fill(Color32::from_rgb(0xEB, 0xEE, 0xF2))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0xD5, 0xD9, 0xE0)))
                        .inner_margin(egui::Margin::symmetric(16, 20)),
                )
                .show(ctx, |ui| {
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            crate::paint_gulp_logo(ui, 30.0);
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("Gulpsuite Setup")
                                        .size(15.5)
                                        .strong()
                                        .color(Color32::from_rgb(0x11, 0x11, 0x11)),
                                );
                                ui.label(
                                    RichText::new(format!("Publisher: {PUBLISHER}"))
                                        .size(11.0)
                                        .color(Color32::from_rgb(0x57, 0x60, 0x6A)),
                                );
                            });
                        });
                        ui.add_space(18.0);
                        for step in SetupStep::ALL {
                            let active = self.step == step;
                            let color = if active {
                                Color32::from_rgb(0xE0, 0x53, 0x20)
                            } else {
                                Color32::from_rgb(0x2B, 0x2B, 0x2B)
                            };
                            ui.label(
                                RichText::new(step.label())
                                    .size(12.5)
                                    .strong()
                                    .color(color),
                            );
                            ui.add_space(10.0);
                        }
                    });
                });
        }

        // 3. Central Scrollable Wizard Content Area
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(Color32::WHITE)
                    .inner_margin(egui::Margin::symmetric(if compact_mode { 14 } else { 24 }, 18)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("setup-wizard-content-scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 8.0;
                        match self.step {
                            SetupStep::Welcome => {
                                ui.label(
                                    RichText::new(format!(
                                        "Welcome to the Gulpsuite {} Setup Wizard",
                                        self.version
                                    ))
                                    .size(18.5)
                                    .strong()
                                    .color(Color32::from_rgb(0x11, 0x11, 0x11)),
                                );
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(
                                        "This wizard will install Gulpsuite and configure browser interception support on your computer.",
                                    )
                                    .size(12.5)
                                    .color(Color32::from_rgb(0x1F, 0x23, 0x28)),
                                );
                                ui.add_space(4.0);
                                egui::Frame::new()
                                    .fill(Color32::from_rgb(0xF6, 0xF8, 0xFA))
                                    .stroke(Stroke::new(
                                        1.0_f32,
                                        Color32::from_rgb(0xD8, 0xDE, 0xE4),
                                    ))
                                    .corner_radius(4.0)
                                    .inner_margin(egui::Margin::symmetric(12, 10))
                                    .show(ui, |ui| {
                                        ui.set_min_width((ui.available_width() - 8.0).max(160.0));
                                        ui.label(
                                            RichText::new(format!(
                                                "Verified Publisher: {PUBLISHER}"
                                            ))
                                            .strong()
                                            .color(Color32::from_rgb(0x11, 0x11, 0x11)),
                                        );
                                        ui.label(format!("Target Platform: {}", self.platform));
                                        ui.hyperlink_to(REPO_URL, REPO_URL);
                                    });
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(
                                        "No global OS proxy settings or personal browser profiles are modified.",
                                    )
                                    .size(12.0)
                                    .color(Color32::from_rgb(0x57, 0x60, 0x6A)),
                                );
                            }
                            SetupStep::Directory => {
                                ui.label(
                                    RichText::new("Select Destination Directory")
                                        .size(18.5)
                                        .strong()
                                        .color(Color32::from_rgb(0x11, 0x11, 0x11)),
                                );
                                ui.add_space(2.0);
                                ui.label("Where should Gulpsuite be installed?");
                                ui.label(RichText::new("Destination folder:").size(12.0).strong());
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.destination)
                                        .desired_width(f32::INFINITY),
                                );
                                ui.horizontal_wrapped(|ui| {
                                    if ui.small_button("Default location (Recommended)").clicked() {
                                        self.destination = default_install_dir(&self.platform)
                                            .to_string_lossy()
                                            .into_owned();
                                    }
                                    if let Some(home) = std::env::var_os("USERPROFILE")
                                        .or_else(|| std::env::var_os("HOME"))
                                        .map(PathBuf::from)
                                    {
                                        if ui.small_button("User folder").clicked() {
                                            self.destination = home
                                                .join("Gulpsuite")
                                                .to_string_lossy()
                                                .into_owned();
                                        }
                                    }
                                });
                                ui.add_space(4.0);
                                ui.checkbox(
                                    &mut self.include_chromium,
                                    "Configure integrated Chromium / Chrome / Edge browser support",
                                );
                                ui.checkbox(
                                    &mut self.create_shortcut,
                                    "Create Start Menu & Desktop application shortcuts",
                                );
                            }
                            SetupStep::Installing => {
                                ui.label(
                                    RichText::new("Installing Gulpsuite")
                                        .size(18.5)
                                        .strong()
                                        .color(Color32::from_rgb(0x11, 0x11, 0x11)),
                                );
                                ui.add_space(6.0);
                                ui.add(
                                    egui::ProgressBar::new(self.progress)
                                        .show_percentage()
                                        .desired_width(f32::INFINITY),
                                );
                                ui.add_space(8.0);
                                for line in &self.logs {
                                    ui.label(RichText::new(line).monospace().size(11.5));
                                }
                            }
                            SetupStep::Finished => {
                                if let Some(err) = &self.error {
                                    ui.label(
                                        RichText::new("Setup Failed")
                                            .size(18.5)
                                            .strong()
                                            .color(theme.color("ui.icon.error")),
                                    );
                                    ui.add_space(6.0);
                                    ui.label(
                                        RichText::new(err).color(theme.color("ui.icon.error")),
                                    );
                                } else {
                                    ui.label(
                                        RichText::new(format!(
                                            "Completing the Gulpsuite {} Setup Wizard",
                                            self.version
                                        ))
                                        .size(18.5)
                                        .strong()
                                        .color(Color32::from_rgb(0x11, 0x11, 0x11)),
                                    );
                                    ui.add_space(6.0);
                                    ui.label(
                                        "Setup has finished installing Gulpsuite on your computer.",
                                    );
                                    if let Some(path) = &self.installed_path {
                                        ui.label(
                                            RichText::new(format!(
                                                "Installed at: {}",
                                                path.display()
                                            ))
                                            .monospace()
                                            .size(11.5),
                                        );
                                    }
                                    ui.add_space(8.0);
                                    ui.checkbox(&mut self.launch_on_finish, "Launch Gulpsuite now");
                                }
                            }
                        }
                    });
            });
    }
}

impl eframe::App for SetupWizard {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        if ctx.style().visuals.dark_mode {
            let mut style = (*ctx.style()).clone();
            style.visuals = egui::Visuals::light();
            style.visuals.panel_fill = Color32::WHITE;
            style.spacing.item_spacing = Vec2::new(8.0, 6.0);
            style.visuals.widgets.noninteractive.fg_stroke.color =
                Color32::from_rgb(0x1F, 0x23, 0x28);
            ctx.set_style(style);
        }

        self.draw_panels(ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_running_binary_is_moved_aside_so_the_new_one_can_be_written() {
        // Windows refuses to open a running exe for writing but does allow renaming it, so the
        // in-app update must rename first. The same sequence works on every platform.
        let dir = std::env::temp_dir().join(format!("gulp-move-aside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("gulpsuite.exe");
        std::fs::write(&target, b"old").unwrap();
        std::fs::write(dir.join("gulpsuite.exe.old"), b"older").unwrap();

        move_aside(&target);
        assert!(!target.exists(), "the name is free for the new binary");
        assert_eq!(std::fs::read(dir.join("gulpsuite.exe.old")).unwrap(), b"old", "a previous .old is replaced");
        // Once the new binary is written the old copy is cleared away.
        std::fs::write(&target, b"new").unwrap();
        discard_aside(&target);
        assert!(!dir.join("gulpsuite.exe.old").exists());
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        // Nothing to move is not an error.
        move_aside(&dir.join("absent.exe"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Silent Windows deployment uses the NSIS convention `setup.exe /S /D=<dir>`. `/S` was
    // honoured but `/D=` was ignored, so a silent install landed in the default folder.

    #[test]
    fn nsis_style_silent_install_honours_the_target_folder() {
        let args = parse_setup_args(["/S", "/D=C:\\Tools\\Gulpsuite"].map(String::from));
        assert!(args.yes);
        assert_eq!(args.prefix, Some(PathBuf::from("C:\\Tools\\Gulpsuite")));
    }

    #[test]
    fn an_unquoted_nsis_folder_with_spaces_takes_the_rest_of_the_command_line() {
        // NSIS: `/D=` comes last, is never quoted, and may contain spaces, which split it into
        // several arguments by the time they reach us.
        let args = parse_setup_args(["/S", "/D=D:\\a\\_temp\\Gulpsuite", "Installed"].map(String::from));
        assert_eq!(args.prefix, Some(PathBuf::from("D:\\a\\_temp\\Gulpsuite Installed")));
    }

    #[test]
    fn the_native_flags_still_parse() {
        let args = parse_setup_args(
            ["--install", "--yes", "--prefix", "/opt/My Tools/gulp", "--source", "/src"].map(String::from),
        );
        assert!(args.force_setup && args.yes && !args.uninstall);
        assert_eq!(args.prefix, Some(PathBuf::from("/opt/My Tools/gulp")));
        assert_eq!(args.source, Some(PathBuf::from("/src")));
        assert_eq!(
            parse_setup_args(["--prefix=/x".to_string()]).prefix,
            Some(PathBuf::from("/x"))
        );
    }

    #[test]
    fn a_directly_run_uninstaller_removes_its_own_folder_not_the_default_one() {
        let default = PathBuf::from("C:\\Users\\me\\AppData\\Local\\Programs\\Gulpsuite");
        let own = PathBuf::from("D:\\Tools\\Gulpsuite");
        let uninstall = SetupArgs { uninstall: true, ..Default::default() };
        assert_eq!(setup_destination(&uninstall, Some(&own), default.clone()), own);
        // An explicit --prefix always wins, and installs still default to the standard folder.
        let explicit = SetupArgs { uninstall: true, prefix: Some(PathBuf::from("E:\\G")), ..Default::default() };
        assert_eq!(setup_destination(&explicit, Some(&own), default.clone()), PathBuf::from("E:\\G"));
        let install = SetupArgs { yes: true, ..Default::default() };
        assert_eq!(setup_destination(&install, Some(&own), default.clone()), default);
    }

    #[test]
    fn the_uninstall_command_names_its_own_folder_and_survives_spaces() {
        let cmd = uninstall_command(
            Path::new(r"D:\Tools\My Apps\Gulpsuite\Uninstall.exe"),
            Path::new(r"D:\Tools\My Apps\Gulpsuite"),
        );
        assert_eq!(
            cmd,
            r#""D:\Tools\My Apps\Gulpsuite\Uninstall.exe" --uninstall --prefix "D:\Tools\My Apps\Gulpsuite""#
        );
    }

    #[test]
    fn windows_tools_are_taken_from_system32_not_the_download_folder() {
        assert_eq!(
            system_tool(Some(std::ffi::OsStr::new(r"C:\Windows")), "tar"),
            PathBuf::from(r"C:\Windows").join("System32").join("tar.exe")
        );
        // Without SystemRoot the standard location is still used, never a bare name.
        assert_eq!(system_tool(None, "reg"), PathBuf::from(r"C:\Windows").join("System32").join("reg.exe"));
    }

    fn payload_scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gulp-payload-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_self_extracting_setup_installs_itself_not_a_neighbouring_gulpsuite_exe() {
        // The downloaded setup carries the browser as an attached ZIP. A `gulpsuite.exe` that
        // happens to sit beside it (a dev build, an old portable copy) must not be installed in
        // its place: that binary has no uninstall mode, so `Uninstall.exe /S` would open the app.
        let dir = payload_scratch("sfx");
        std::fs::write(dir.join("gulpsuite.exe"), b"plain app without uninstall mode").unwrap();
        let setup = dir.join("Gulpsuite-0.2.9-windows-x64-setup.exe");
        let zip = b"PK-fake-zip";
        let mut bytes = b"setup-binary".to_vec();
        bytes.extend_from_slice(zip);
        bytes.extend_from_slice(&(zip.len() as u64).to_le_bytes());
        bytes.extend_from_slice(ATTACHED_BUNDLE_MAGIC);
        std::fs::write(&setup, bytes).unwrap();

        let chosen = choose_payload_binary(&dir, "windows-x64", Some(&setup)).unwrap();
        assert_eq!(chosen, setup);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_plain_setup_binary_still_installs_the_built_app_beside_it() {
        let dir = payload_scratch("plain");
        std::fs::write(dir.join("gulpsuite.exe"), b"built app").unwrap();
        let setup = dir.join("gulpsuite-setup.exe");
        std::fs::write(&setup, b"setup without attached bundle").unwrap();

        let chosen = choose_payload_binary(&dir, "windows-x64", Some(&setup)).unwrap();
        assert_eq!(chosen, dir.join("gulpsuite.exe"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn native_installer_installs_and_uninstalls_preserving_user_sentinel() {
        let root = std::env::temp_dir().join(format!(
            "gulp-native-setup-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = root.join("src");
        let stage = source.join(".build/browser-stage/resources/chromium");
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::write(source.join("gulpsuite"), b"fake-gulpsuite-bin").unwrap();
        std::fs::write(stage.join("chrome"), b"fake-chromium-bin").unwrap();
        std::fs::write(
            source.join(".build/browser-stage/resources/chromium-manifest.json"),
            r#"{"platform":"linux-x64","revision":"1","executable":"chrome"}"#,
        )
        .unwrap();

        let dest = root.join("dest");
        let installed = perform_install(
            &source,
            &dest,
            "linux-x64",
            "0.0.2",
            true,
            false,
            |_, _| {},
        )
        .unwrap();
        assert!(installed.join("gulpsuite").is_file());
        assert!(installed.join("resources/chromium/chrome").is_file());

        let sentinel = installed.join("user-sentinel.txt");
        std::fs::write(&sentinel, b"keep").unwrap();
        perform_uninstall(&dest, "linux-x64").unwrap();
        assert!(!installed.join("gulpsuite").exists());
        assert!(sentinel.is_file());
        std::fs::remove_dir_all(root).unwrap();
    }
}
