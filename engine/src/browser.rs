//! Bundled Chromium, owned by this app session, with no global browser settings changes.
use crate::cdp::Cdp;
use base64::Engine;
use serde_json::json;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

pub fn platform() -> &'static str {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "macos-arm64"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "macos-x64"
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        "windows-x64"
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "linux-x64"
    } else {
        "unsupported"
    }
}

#[cfg(any(windows, test))]
fn is_windows_app_control_block(code: i32) -> bool {
    matches!(code, 4551 | 1260)
}

#[cfg(any(windows, target_os = "linux", test))]
fn usable_fallback_candidates(blocked: &Path, candidates: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut usable = Vec::new();
    for candidate in candidates {
        if candidate != blocked && !usable.contains(&candidate) {
            usable.push(candidate);
        }
    }
    usable
}

/// Ubuntu 23.10 and later set this to 1, which stops Chromium's user-namespace sandbox from
/// starting unless an AppArmor profile grants `userns` to the browser (GitHub issue #5).
#[cfg(target_os = "linux")]
const USERNS_RESTRICTION_SYSCTL: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";

/// Whether the `apparmor_restrict_unprivileged_userns` sysctl, given its contents, is on.
/// Kernels without the knob have no such restriction.
#[cfg(any(target_os = "linux", test))]
fn userns_restricted(sysctl: Option<&str>) -> bool {
    sysctl.is_some_and(|value| value.trim() == "1")
}

/// What to tell the operator when the bundled Chromium died at startup on Linux and no installed
/// browser could stand in. It never suggests `--no-sandbox`: this browser opens the sites under
/// test, which may be hostile.
#[cfg(any(target_os = "linux", test))]
fn linux_sandbox_failure_message(bundled: &Path, restricted: bool, failures: &[String]) -> String {
    let mut message = format!("Chromium at {} exited during startup.", bundled.display());
    if restricted {
        message.push_str(
            " This system restricts unprivileged user namespaces \
             (kernel.apparmor_restrict_unprivileged_userns=1), which the Chromium sandbox needs. \
             Install Gulpsuite from the .deb package, or run the setup installer as root: both add \
             an AppArmor profile that lets the bundled browser start. Installing Google Chrome or \
             Chromium from your distribution also works. Gulpsuite will not turn off the browser \
             sandbox.",
        );
    } else {
        message.push_str(" Check that the system libraries Chromium needs are installed.");
    }
    if failures.is_empty() {
        message.push_str(" No installed Chrome or Chromium was found to use instead.");
    } else {
        message.push_str(" Installed browsers also failed: ");
        message.push_str(&failures.join("; "));
    }
    message
}

/// How long to watch a fresh Chromium for an immediate exit. On Linux a sandbox that cannot start
/// aborts during zygote startup, a little later than a missing executable fails elsewhere.
fn startup_exit_window() -> std::time::Duration {
    if cfg!(target_os = "linux") {
        std::time::Duration::from_millis(600)
    } else {
        std::time::Duration::from_millis(150)
    }
}

/// Chromium runs its network service in a Less Privileged AppContainer, which can read the
/// browser's files only where their ACL grants ALL APPLICATION PACKAGES (S-1-15-2-1) and ALL
/// RESTRICTED APPLICATION PACKAGES (S-1-15-2-2). Program Files grants both; the per-user install
/// under %LOCALAPPDATA%\Programs and a staged copy do not. The network service then fails to start
/// ("Sandbox cannot access executable ... Access is denied"), Chromium restarts it, and the page
/// being loaded aborts with net::ERR_ABORTED. Grant read and execute on the browser folder, as
/// Chrome's own installer does; the sandbox itself stays on. Best effort, once per folder.
#[cfg(windows)]
fn grant_app_container_access(executable: &Path) {
    use std::os::windows::process::CommandExt;
    static GRANTED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());
    let Some(dir) = executable.parent() else {
        return;
    };
    let mut granted = GRANTED.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if granted.iter().any(|done| done == dir) {
        return;
    }
    // Run System32's icacls, not whatever `icacls` the PATH finds first.
    let icacls = std::env::var_os("SystemRoot")
        .map(|root| PathBuf::from(root).join("System32").join("icacls.exe"))
        .filter(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from("icacls"));
    let status = Command::new(icacls)
        .arg(dir)
        .args(["/grant", "*S-1-15-2-1:(OI)(CI)(RX)", "*S-1-15-2-2:(OI)(CI)(RX)", "/Q"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .status();
    if status.is_ok_and(|status| status.success()) {
        granted.push(dir.to_path_buf());
    }
}

#[derive(Clone, Debug)]
pub struct LaunchConfig {
    pub proxy_port: u16,
    pub ca_spki: String,
    pub profile_dir: PathBuf,
    pub target: String,
    /// Install the DOM Invader content-script extension into the profile.
    pub dom_invader: bool,
    /// The marker string DOM Invader looks for; empty means pick one at random.
    pub dom_invader_canary: String,
}

impl LaunchConfig {
    pub fn arguments(&self) -> Result<Vec<OsString>, String> {
        if self.proxy_port == 0
            || (!self.ca_spki.is_empty() && base64::engine::general_purpose::STANDARD
                .decode(&self.ca_spki)
                .map(|pin| pin.len() != 32)
                .unwrap_or(true))
        {
            return Err("invalid browser proxy port or session CA pin".into());
        }
        if !self.profile_dir.is_absolute() {
            return Err("browser profile must be absolute".into());
        }
        if self.target != "about:blank" {
            let target = url::Url::parse(&self.target).map_err(|e| e.to_string())?;
            if !matches!(target.scheme(), "http" | "https")
                || target.host_str().is_none()
                || !target.username().is_empty()
                || target.password().is_some()
            {
                return Err(
                    "browser target must be HTTP/HTTPS without embedded credentials".into(),
                );
            }
        }
        let mut profile: OsString = "--user-data-dir=".into();
        profile.push(&self.profile_dir);
        let mut args = vec![
            profile,
            format!("--proxy-server=http://127.0.0.1:{}", self.proxy_port).into(),
            "--proxy-bypass-list=<-loopback>".into(),
            "--disable-quic".into(),
        ];
        if !self.ca_spki.is_empty() {
            args.push(format!("--ignore-certificate-errors-spki-list={}", self.ca_spki).into());
        }
        args.extend([
            "--no-first-run".into(),
            "--no-default-browser-check".into(),
            "--disable-background-networking".into(),
            "--disable-sync".into(),
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
            self.target.clone().into(),
        ]);
        Ok(args)
    }
}

#[derive(Clone, Debug)]
pub struct BrowserInstall {
    pub executable: PathBuf,
    pub revision: String,
}

impl BrowserInstall {
    pub fn resource_dir(app: &Path, platform: &str) -> Result<PathBuf, String> {
        let parent = app
            .parent()
            .ok_or("application executable has no directory")?;
        Ok(if platform.starts_with("macos-") {
            parent
                .parent()
                .ok_or("application bundle has no Contents directory")?
                .join("Resources")
        } else if matches!(platform, "windows-x64" | "linux-x64") {
            parent.join("resources")
        } else {
            return Err("unsupported bundled browser platform".into());
        })
    }

    pub fn from_app_executable(app: &Path) -> Result<Self, String> {
        let is_gulpsuite_bin = app.is_file()
            && app
                .file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(|s| {
                    let lower = s.to_ascii_lowercase();
                    lower == "gulpsuite" || lower.starts_with("gulpsuite-setup")
                });
        let mut resources = Self::resource_dir(app, platform())?;
        if !resources.join("chromium-manifest.json").is_file() && is_gulpsuite_bin {
            let mut ancestor = app.parent();
            for _ in 0..4 {
                let Some(dir) = ancestor else { break };
                let staged = dir.join(".build/browser-stage/resources");
                if staged.join("chromium-manifest.json").is_file() {
                    resources = staged;
                    break;
                }
                ancestor = dir.parent();
            }
        }
        if !resources.join("chromium-manifest.json").is_file() && is_gulpsuite_bin {
            if let Some(sys_browser) = Self::find_system_chromium_browser() {
                return Ok(Self {
                    executable: sys_browser,
                    revision: "system-chromium".into(),
                });
            }
        }
        let raw = std::fs::read(resources.join("chromium-manifest.json"))
            .map_err(|_| "Bundled Chromium is missing. Install the complete Gulpsuite package, not the standalone binary.".to_string())?;
        let manifest: serde_json::Value =
            serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        if manifest["platform"].as_str() != Some(platform()) {
            return Err("bundled Chromium architecture mismatch".into());
        }
        let relative = match platform() {
            "macos-arm64" | "macos-x64" => "Chromium.app/Contents/MacOS/Chromium",
            "windows-x64" => "chrome.exe",
            "linux-x64" => "chrome",
            _ => return Err("unsupported browser platform".into()),
        };
        if manifest["executable"].as_str() != Some(relative) {
            return Err("invalid bundled browser executable".into());
        }
        let executable = resources.join("chromium").join(relative);
        if !executable.is_file() {
            if is_gulpsuite_bin {
                if let Some(sys_browser) = Self::find_system_chromium_browser() {
                    return Ok(Self {
                        executable: sys_browser,
                        revision: "system-chromium".into(),
                    });
                }
            }
            return Err(format!(
                "bundled Chromium executable is missing: {}",
                executable.display()
            ));
        }
        Ok(Self {
            executable,
            revision: manifest["revision"]
                .as_str()
                .ok_or("browser revision missing")?
                .into(),
        })
    }

    /// Discovers an installed Chromium-based browser (Chromium, Google Chrome, Brave, Microsoft Edge)
    /// when the standalone binary is run without a staged `resources/chromium` bundle.
    fn system_chromium_candidates() -> Vec<PathBuf> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(custom) = std::env::var("GULPSUITE_BROWSER_PATH") {
            let p = PathBuf::from(custom);
            if p.is_file() {
                candidates.push(p);
            }
        }
        if cfg!(target_os = "macos") {
            if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
                candidates.push(home.join(
                    "Applications/Gulpsuite.app/Contents/Resources/chromium/Chromium.app/Contents/MacOS/Chromium",
                ));
                candidates.push(home.join("Applications/Chromium.app/Contents/MacOS/Chromium"));
                candidates.push(
                    home.join("Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                );
                candidates.push(
                    home.join("Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
                );
            }
            candidates.extend([
                PathBuf::from(
                    "/Applications/Gulpsuite.app/Contents/Resources/chromium/Chromium.app/Contents/MacOS/Chromium",
                ),
                PathBuf::from("/Applications/Chromium.app/Contents/MacOS/Chromium"),
                PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                PathBuf::from("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
                PathBuf::from("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            ]);
        } else if cfg!(target_os = "windows") {
            for env_key in ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"] {
                if let Some(base) = std::env::var_os(env_key).map(PathBuf::from) {
                    candidates.push(base.join("Google/Chrome/Application/chrome.exe"));
                    candidates.push(base.join("Chromium/Application/chrome.exe"));
                    candidates.push(base.join("BraveSoftware/Brave-Browser/Application/brave.exe"));
                    candidates.push(base.join("Microsoft/Edge/Application/msedge.exe"));
                }
            }
            candidates.extend([
                PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
                PathBuf::from(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
                PathBuf::from(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
                PathBuf::from(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
                PathBuf::from(r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"),
            ]);
        } else {
            candidates.extend([
                PathBuf::from("/usr/bin/chromium"),
                PathBuf::from("/usr/bin/chromium-browser"),
                PathBuf::from("/usr/bin/google-chrome"),
                PathBuf::from("/usr/bin/google-chrome-stable"),
                PathBuf::from("/usr/bin/brave-browser"),
                PathBuf::from("/usr/bin/microsoft-edge"),
                PathBuf::from("/snap/bin/chromium"),
            ]);
        }
        candidates
    }

    pub fn find_system_chromium_browser() -> Option<PathBuf> {
        Self::system_chromium_candidates()
            .into_iter()
            .find(|p| p.is_file())
    }

    /// The bundled Chromium exited at startup on Linux, usually because its sandbox cannot start.
    /// Try an installed Chrome/Chromium (distribution packages ship their own sandbox setup)
    /// before reporting how to fix it.
    #[cfg(target_os = "linux")]
    fn launch_after_linux_startup_failure(&self, config: LaunchConfig) -> Result<BrowserSession, String> {
        let mut failures = Vec::new();
        for executable in usable_fallback_candidates(&self.executable, Self::system_chromium_candidates()) {
            if !executable.is_file() {
                continue;
            }
            let install = Self {
                executable: executable.clone(),
                revision: "system-chromium".into(),
            };
            match install.launch(config.clone()) {
                Ok(session) => return Ok(session),
                Err(error) => failures.push(format!("{}: {error}", executable.display())),
            }
        }
        let restricted = userns_restricted(
            std::fs::read_to_string(USERNS_RESTRICTION_SYSCTL).ok().as_deref(),
        );
        Err(linux_sandbox_failure_message(&self.executable, restricted, &failures))
    }

    #[cfg(windows)]
    fn launch_after_policy_block(
        &self,
        config: LaunchConfig,
        blocked_error: std::io::Error,
    ) -> Result<BrowserSession, String> {
        let mut failures = Vec::new();
        for executable in usable_fallback_candidates(
            &self.executable,
            Self::system_chromium_candidates(),
        ) {
            if !executable.is_file() {
                continue;
            }
            let install = Self {
                executable: executable.clone(),
                revision: "system-chromium".into(),
            };
            match install.launch(config.clone()) {
                Ok(session) => return Ok(session),
                Err(error) => failures.push(format!("{}: {error}", executable.display())),
            }
        }
        Err(format!(
            "Windows Application Control blocked bundled Chromium ({blocked_error}). \
             No installed Chrome, Edge, or Brave browser could be launched with the isolated \
             Gulpsuite profile. Ask your administrator to allow the browser under the device \
             policy; Gulpsuite will not disable that policy. {}",
            failures.join("; ")
        ))
    }

    pub fn command(&self, config: &LaunchConfig) -> Result<Command, String> {
        #[cfg(windows)]
        if self.revision != "system-chromium" {
            grant_app_container_access(&self.executable);
        }
        let mut command = Command::new(&self.executable);
        command
            .args(config.arguments()?)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Ok(command)
    }

    pub fn launch(&self, config: LaunchConfig) -> Result<BrowserSession, String> {
        config.arguments()?;
        prepare_profile_dir(&config.profile_dir)?;
        if config.dom_invader {
            let _ = ensure_dom_invader_extension(&config.profile_dir, &config.dom_invader_canary);
        }
        let command = self.command(&config)?;
        let mut process = match OwnedChild::spawn(command, false) {
            Ok(process) => process,
            Err(error) => {
                #[cfg(windows)]
                if self.revision != "system-chromium"
                    && error
                        .raw_os_error()
                        .is_some_and(is_windows_app_control_block)
                {
                    return self.launch_after_policy_block(config, error);
                }
                return Err(format!(
                    "Cannot launch Chromium at {}: {error}",
                    self.executable.display()
                ));
            }
        };
        // Catch immediate loader/permission/sandbox errors, without waiting for full startup.
        std::thread::sleep(startup_exit_window());
        if let Some(status) = process.child.try_wait().map_err(|e| e.to_string())? {
            #[cfg(target_os = "linux")]
            if self.revision != "system-chromium" {
                let _ = status;
                return self.launch_after_linux_startup_failure(config);
            }
            return Err(format!("Chromium exited during startup ({status}). Check sandbox and system library support."));
        }
        Ok(BrowserSession {
            process,
            install: self.clone(),
            config,
        })
    }

    /// Starts Chromium headless with a loopback DevTools endpoint and attaches to one new blank
    /// page, with the `Page`, `Network` and `Runtime` domains enabled. The proxy, certificate pin
    /// and hardening flags are those of [`LaunchConfig::arguments`]; the sandbox stays on. The
    /// start page is always `about:blank`. `config.profile_dir` must be new (missing or empty):
    /// it belongs to the browser and is deleted when the [`DevToolsBrowser`] is dropped.
    pub async fn launch_devtools(
        &self,
        mut config: LaunchConfig,
    ) -> Result<DevToolsBrowser, String> {
        config.target = "about:blank".into();
        config.dom_invader = false;
        let failure = match self.start_devtools(&config).await {
            Ok(browser) => return Ok(browser),
            Err(failure) => failure,
        };
        #[cfg(any(windows, target_os = "linux"))]
        if failure.try_installed && self.revision != "system-chromium" {
            return self
                .devtools_with_installed_browser(&config, failure.message)
                .await;
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        let _ = failure.try_installed;
        Err(failure.message)
    }

    /// The bundled Chromium was blocked by Windows Application Control, or exited at startup on
    /// Linux: try an installed Chrome/Chromium, as [`BrowserInstall::launch`] does.
    #[cfg(any(windows, target_os = "linux"))]
    async fn devtools_with_installed_browser(
        &self,
        config: &LaunchConfig,
        bundled_error: String,
    ) -> Result<DevToolsBrowser, String> {
        let mut failures = Vec::new();
        for executable in
            usable_fallback_candidates(&self.executable, Self::system_chromium_candidates())
        {
            if !executable.is_file() {
                continue;
            }
            let install = Self {
                executable: executable.clone(),
                revision: "system-chromium".into(),
            };
            match install.start_devtools(config).await {
                Ok(browser) => return Ok(browser),
                Err(failure) => {
                    failures.push(format!("{}: {}", executable.display(), failure.message))
                }
            }
        }
        #[cfg(target_os = "linux")]
        let message = {
            let restricted = userns_restricted(
                std::fs::read_to_string(USERNS_RESTRICTION_SYSCTL)
                    .ok()
                    .as_deref(),
            );
            format!(
                "{} ({bundled_error})",
                linux_sandbox_failure_message(&self.executable, restricted, &failures)
            )
        };
        #[cfg(windows)]
        let message = format!(
            "Windows Application Control blocked bundled Chromium ({bundled_error}). No installed \
             Chrome, Edge, or Brave browser could be started instead; Gulpsuite will not disable \
             that policy. {}",
            failures.join("; ")
        );
        Err(message)
    }

    async fn start_devtools(
        &self,
        config: &LaunchConfig,
    ) -> Result<DevToolsBrowser, DevToolsFailure> {
        let fail = |message: String| DevToolsFailure {
            message,
            try_installed: false,
        };
        config.arguments().map_err(fail)?;
        let dir = &config.profile_dir;
        if std::fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_some()) {
            return Err(fail(format!(
                "the headless browser needs a new profile folder, not {}",
                dir.display()
            )));
        }
        prepare_profile_dir(dir).map_err(fail)?;
        let stderr_log = dir.join(DEVTOOLS_STDERR_LOG);
        let command = std::fs::File::create(&stderr_log)
            .map_err(|e| e.to_string())
            .and_then(|stderr| {
                let mut command = self.command(config)?;
                command
                    .args(["--headless=new", "--remote-debugging-port=0"])
                    .stderr(stderr);
                Ok(command)
            });
        let command = match command {
            Ok(command) => command,
            Err(error) => {
                let _ = std::fs::remove_dir_all(dir); // the folder this call just made
                return Err(fail(error));
            }
        };
        // The headless browser is the scan's alone: on Linux it dies with the app.
        let child = match OwnedChild::spawn(command, true) {
            Ok(child) => child,
            Err(error) => {
                let _ = std::fs::remove_dir_all(dir); // the folder this call just made
                #[cfg(windows)]
                let try_installed = error
                    .raw_os_error()
                    .is_some_and(is_windows_app_control_block);
                #[cfg(not(windows))]
                let try_installed = false;
                return Err(DevToolsFailure {
                    message: format!(
                        "Cannot launch Chromium at {}: {error}",
                        self.executable.display()
                    ),
                    try_installed,
                });
            }
        };
        // From here on, an early return drops `process`, which kills Chromium and removes the
        // profile folder.
        let mut process = DevToolsProcess {
            child,
            profile_dir: dir.clone(),
            counted: false,
        };
        let ws_url = process.devtools_url(&stderr_log).await?;
        let cdp = Cdp::connect(&ws_url).await.map_err(fail)?;
        let page_session = attach_blank_page(&cdp)
            .await
            .map_err(|error| fail(format!("DevTools setup failed: {error}")))?;
        let dialogs = AbortOnDrop(tokio::spawn(answer_dialogs(cdp.events(), cdp.handle())));
        process.counted = true;
        LIVE_DEVTOOLS_BROWSERS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(DevToolsBrowser {
            cdp,
            page_session,
            executable: self.executable.clone(),
            _dialogs: dialogs,
            process,
        })
    }
}

/// Where Chromium's stderr goes, inside the DevTools browser's profile folder, so a failed start
/// can say why without a pipe that must be drained.
const DEVTOOLS_STDERR_LOG: &str = "gulpsuite-chromium-stderr.log";
const DEVTOOLS_STARTUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const DEVTOOLS_POLL: std::time::Duration = std::time::Duration::from_millis(50);

struct DevToolsFailure {
    message: String,
    /// Chromium could not start at all here; an installed browser might.
    try_installed: bool,
}

/// The DevTools WebSocket URL from the contents of `<profile>/DevToolsActivePort`: the port on
/// line 1, the browser endpoint path on line 2. Always loopback.
fn devtools_url_from_port_file(contents: &str) -> Option<String> {
    let mut lines = contents.lines();
    let port = lines
        .next()?
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)?;
    let path = lines.next()?.trim();
    let id = path.strip_prefix("/devtools/browser/")?;
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return None;
    }
    Some(format!("ws://127.0.0.1:{port}{path}"))
}

/// The last lines of Chromium's stderr, for an error message.
fn stderr_tail(log: &Path) -> String {
    let text = std::fs::read(log)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let tail = lines[lines.len().saturating_sub(12)..].join("\n");
    if tail.is_empty() {
        "no output on stderr".into()
    } else {
        tail
    }
}

/// Opens one `about:blank` page target, attaches to it with a flat session and enables the
/// domains the crawler uses. Returns the session id. Downloads are refused for the whole
/// browser: a crawl that follows a link to an attachment must not write it to the user's
/// Downloads folder.
async fn attach_blank_page(cdp: &Cdp) -> Result<String, String> {
    cdp.call(
        None,
        "Browser.setDownloadBehavior",
        json!({ "behavior": "deny" }),
    )
    .await?;
    let target = cdp
        .call(None, "Target.createTarget", json!({ "url": "about:blank" }))
        .await?;
    let target_id = target["targetId"]
        .as_str()
        .ok_or("Target.createTarget returned no targetId")?;
    let attached = cdp
        .call(
            None,
            "Target.attachToTarget",
            json!({ "targetId": target_id, "flatten": true }),
        )
        .await?;
    let session = attached["sessionId"]
        .as_str()
        .ok_or("Target.attachToTarget returned no sessionId")?
        .to_string();
    for method in ["Page.enable", "Network.enable", "Runtime.enable"] {
        cdp.call(Some(&session), method, json!({})).await?;
    }
    Ok(session)
}

/// Answers every JavaScript dialog the browser opens, in any page it is attached to, as soon as
/// it opens: an `alert`, `confirm` or `prompt` is dismissed (a dismissed `confirm` also cancels
/// the action it guards, which is the safe answer for a crawler), and a `beforeunload` prompt is
/// accepted so the page can be left. An open dialog would otherwise block every script the
/// crawl runs in the page until the command times out. Runs until the connection closes.
async fn answer_dialogs(
    mut events: tokio::sync::broadcast::Receiver<crate::cdp::CdpEvent>,
    cdp: crate::cdp::CdpHandle,
) {
    use tokio::sync::broadcast::error::RecvError;
    loop {
        let event = match events.recv().await {
            Ok(event) => event,
            Err(RecvError::Lagged(_)) => continue,
            Err(RecvError::Closed) => return,
        };
        if event.method != "Page.javascriptDialogOpening" {
            continue;
        }
        let accept = event.params["type"] == "beforeunload";
        let cdp = cdp.clone();
        // On a task of its own, so the next event is read while this one is answered.
        tokio::spawn(async move {
            let _ = cdp
                .call(
                    event.session_id.as_deref(),
                    "Page.handleJavaScriptDialog",
                    json!({ "accept": accept }),
                )
                .await;
        });
    }
}

/// A task that is aborted when this is dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// How many [`DevToolsBrowser`]s are running in this process.
static LIVE_DEVTOOLS_BROWSERS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// How many headless DevTools browsers (the scanner's browser crawl) are running in this
/// process; the app waits for this to reach zero when it quits.
pub fn running_devtools_browsers() -> usize {
    LIVE_DEVTOOLS_BROWSERS.load(std::sync::atomic::Ordering::SeqCst)
}

/// Writes the preloaded Manifest V3 DOM Invader extension (`manifest.json` + `dom_invader.js`)
/// into the session Chromium profile directory for client-side DOM XSS source/sink,
/// `postMessage`, DOM clobbering, and prototype pollution instrumentation.
pub fn ensure_dom_invader_extension(profile_dir: &Path, canary: &str) -> Result<PathBuf, String> {
    let ext_dir = profile_dir.join("dom-invader-extension");
    std::fs::create_dir_all(&ext_dir).map_err(|e| e.to_string())?;
    let manifest = r#"{
  "manifest_version": 3,
  "name": "Gulpsuite DOM Invader",
  "version": "1.0.0",
  "description": "DOM XSS source/sink tracer, postMessage monitor, and Prototype Pollution scanner for Gulpsuite.",
  "content_scripts": [
    {
      "matches": ["<all_urls>"],
      "js": ["dom_invader.js"],
      "run_at": "document_start",
      "all_frames": true
    }
  ]
}
"#;
    let content_js = r#"// Gulpsuite DOM Invader — Client-Side Source/Sink, postMessage & Prototype Pollution Monitor
(function() {
  const state = {
    canary: __GULP_CANARY__,
    sources: [],
    sinks: [],
    messages: [],
    prototypePollution: []
  };
  window.__GULP_DOM_INVADER__ = state;

  for (const [name, val] of [
    ["location.search", window.location.search],
    ["location.hash", window.location.hash],
    ["window.name", window.name],
    ["document.referrer", document.referrer]
  ]) {
    if (val && val.length > 1) {
      state.sources.push({ source: name, value: val, timestamp: Date.now() });
    }
  }

  window.addEventListener("message", function(ev) {
    state.messages.push({
      origin: ev.origin,
      data: typeof ev.data === "string" ? ev.data : JSON.stringify(ev.data),
      timestamp: Date.now()
    });
  }, true);

  const origWrite = document.write;
  document.write = function(...args) {
    state.sinks.push({ sink: "document.write", value: args.join(""), timestamp: Date.now() });
    return origWrite.apply(this, args);
  };
})();
"#;
    // A caller-supplied canary is written in as a JSON string literal; an empty one keeps the
    // random default so the page cannot predict it.
    let canary_literal = match canary.trim() {
        "" => "\"gulpsuite\" + Math.random().toString(36).slice(2, 8)".to_string(),
        value => serde_json::to_string(value).unwrap_or_else(|_| "\"gulpsuitecanary\"".to_string()),
    };
    let content_js = content_js.replace("__GULP_CANARY__", &canary_literal);
    std::fs::write(ext_dir.join("manifest.json"), manifest).map_err(|e| e.to_string())?;
    std::fs::write(ext_dir.join("dom_invader.js"), &content_js).map_err(|e| e.to_string())?;
    Ok(ext_dir)
}

pub struct BrowserSession {
    process: OwnedChild,
    install: BrowserInstall,
    pub config: LaunchConfig,
}

impl BrowserSession {
    pub fn uses_installed_browser(&self) -> bool {
        self.install.revision == "system-chromium"
    }

    pub fn is_running(&mut self) -> bool {
        matches!(self.process.child.try_wait(), Ok(None))
    }

    pub fn open_window(&mut self, target: String) -> Result<(), String> {
        if !self.is_running() {
            return Err("integrated browser has closed; open it again".into());
        }
        let mut config = self.config.clone();
        config.target = target;
        // Chromium forwards to the profile's existing process, then exits. Reap that helper.
        let mut child = self
            .install
            .command(&config)?
            .arg("--new-window")
            .spawn()
            .map_err(|e| e.to_string())?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

impl Drop for BrowserSession {
    fn drop(&mut self) {
        self.process.terminate(std::time::Duration::from_secs(1));
    }
}

/// A headless Chromium driven over the DevTools protocol, with one attached page session.
/// Dropping it closes the connection, kills the browser with its helper processes, and deletes
/// its profile folder; this is safe outside a tokio runtime.
pub struct DevToolsBrowser {
    pub cdp: Cdp,
    /// The flat session id of the page, for `Cdp::call` and to filter `CdpEvent`s.
    pub page_session: String,
    /// The Chromium that was started: the bundled one, or an installed one it fell back to.
    executable: PathBuf,
    /// Answers the JavaScript dialogs pages open.
    _dialogs: AbortOnDrop,
    // Declared last so the connection is closed before the process is killed.
    process: DevToolsProcess,
}

impl DevToolsBrowser {
    /// The browser's process id.
    pub fn pid(&self) -> u32 {
        self.process.child.child.id()
    }

    /// The Chromium executable that was started. On Windows and Linux it is an installed browser
    /// when the bundled one could not start.
    pub fn executable(&self) -> &Path {
        &self.executable
    }
}

struct DevToolsProcess {
    child: OwnedChild,
    profile_dir: PathBuf,
    /// Counted in [`LIVE_DEVTOOLS_BROWSERS`] (from the moment it is handed out as a
    /// [`DevToolsBrowser`] until it is dropped).
    counted: bool,
}

impl DevToolsProcess {
    /// Waits (polling every 50 ms, up to 10 s) for Chromium to write `DevToolsActivePort`, and
    /// fails fast with its stderr if it exits first.
    async fn devtools_url(&mut self, stderr_log: &Path) -> Result<String, DevToolsFailure> {
        let port_file = self.profile_dir.join("DevToolsActivePort");
        let start = std::time::Instant::now();
        loop {
            if let Some(url) = std::fs::read_to_string(&port_file)
                .ok()
                .and_then(|contents| devtools_url_from_port_file(&contents))
            {
                return Ok(url);
            }
            match self.child.child.try_wait() {
                Ok(Some(status)) => {
                    return Err(DevToolsFailure {
                        message: format!(
                            "Chromium exited during startup ({status}): {}",
                            stderr_tail(stderr_log)
                        ),
                        try_installed: cfg!(target_os = "linux"),
                    })
                }
                Ok(None) => {}
                Err(error) => {
                    return Err(DevToolsFailure {
                        message: format!("Cannot watch Chromium: {error}"),
                        try_installed: false,
                    })
                }
            }
            if start.elapsed() >= DEVTOOLS_STARTUP_TIMEOUT {
                return Err(DevToolsFailure {
                    message: format!(
                        "Chromium did not open its DevTools endpoint within {} s: {}",
                        DEVTOOLS_STARTUP_TIMEOUT.as_secs(),
                        stderr_tail(stderr_log)
                    ),
                    try_installed: false,
                });
            }
            tokio::time::sleep(DEVTOOLS_POLL).await;
        }
    }
}

impl Drop for DevToolsProcess {
    fn drop(&mut self) {
        // Headless, with a throwaway profile: nothing to save, so no grace period.
        self.child.terminate(std::time::Duration::ZERO);
        // Windows can hold the profile's files for a moment after the processes have exited.
        for _ in 0..10 {
            if std::fs::remove_dir_all(&self.profile_dir).is_ok() || !self.profile_dir.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if self.counted {
            LIVE_DEVTOOLS_BROWSERS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Creates a browser profile folder, readable only by this user on Unix.
fn prepare_profile_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// A Chromium started by Gulpsuite: the leader of its own process group on Unix, inside a
/// kill-on-close Job object on Windows, so its helper processes can be ended with it.
struct OwnedChild {
    child: Child,
    #[cfg(windows)]
    job: windows_job::Job,
}

impl OwnedChild {
    /// Starts `command`. With `die_with_parent`, on Linux the kernel kills the browser
    /// (`PR_SET_PDEATHSIG`) if the thread that started it goes away, as it does when the app
    /// exits without the chance to end it; elsewhere the caller must end it.
    fn spawn(mut command: Command, die_with_parent: bool) -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        #[cfg(target_os = "linux")]
        if die_with_parent {
            use std::os::unix::process::CommandExt;
            let parent = std::process::id() as libc::pid_t;
            // Safety: between fork and exec only async-signal-safe calls are made: prctl and
            // getppid, and an io::Error built from a raw code, which does not allocate.
            unsafe {
                command.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    // The app may have exited before the signal was armed.
                    if libc::getppid() != parent {
                        return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                    }
                    Ok(())
                });
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = die_with_parent;
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x4);
        } // CREATE_SUSPENDED, assign job before resume
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut child = command.spawn()?;
        #[cfg(windows)]
        let job = match windows_job::Job::attach(&child) {
            Ok(job) => job,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(std::io::Error::other(error));
            }
        };
        Ok(Self {
            child,
            #[cfg(windows)]
            job,
        })
    }

    /// Ends the browser and its helpers. With a `grace` period it first asks (SIGTERM to the
    /// process group; on Windows the Job is terminated outright) and waits up to `grace`; then it
    /// kills, and waits about a second to reap. Never blocks longer than that, so it is safe in
    /// `Drop`, inside or outside a tokio runtime.
    fn terminate(&mut self, grace: std::time::Duration) {
        let poll = std::time::Duration::from_millis(25);
        let exited_within = |child: &mut Child, limit: std::time::Duration| {
            let start = std::time::Instant::now();
            loop {
                if !matches!(child.try_wait(), Ok(None)) {
                    return true;
                }
                if start.elapsed() >= limit {
                    return false;
                }
                std::thread::sleep(poll);
            }
        };
        if !grace.is_zero() {
            #[cfg(unix)]
            unsafe {
                libc::kill(-(self.child.id() as i32), libc::SIGTERM);
            }
            #[cfg(windows)]
            self.job.terminate();
            if exited_within(&mut self.child, grace) {
                return;
            }
        }
        #[cfg(unix)]
        unsafe {
            libc::kill(-(self.child.id() as i32), libc::SIGKILL);
        }
        #[cfg(windows)]
        self.job.terminate();
        let _ = self.child.kill();
        exited_within(&mut self.child, std::time::Duration::from_secs(1));
    }
}

pub fn new_profile_dir() -> Result<PathBuf, String> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_nanos();
    Ok(crate::platform_paths::data_dir()?
        .join("BrowserProfiles")
        .join(format!("session-{}-{nonce}", std::process::id())))
}

#[cfg(windows)]
mod windows_job {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{
        Foundation::*,
        System::{Diagnostics::ToolHelp::*, JobObjects::*, Threading::*},
    };
    pub struct Job(HANDLE);
    unsafe impl Send for Job {}
    // A kernel handle may be used from any thread; `terminate` is the only `&self` use. This keeps
    // `DevToolsBrowser` Sync on Windows as on the other platforms.
    unsafe impl Sync for Job {}
    impl Job {
        pub fn attach(child: &std::process::Child) -> Result<Self, String> {
            unsafe {
                let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if handle.is_null() {
                    return Err(std::io::Error::last_os_error().to_string());
                }
                let job = Self(handle);
                let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                if SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    &limits as *const _ as _,
                    std::mem::size_of_val(&limits) as u32,
                ) == 0
                    || AssignProcessToJobObject(handle, child.as_raw_handle() as _) == 0
                {
                    return Err(std::io::Error::last_os_error().to_string());
                }
                let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
                if snapshot == INVALID_HANDLE_VALUE {
                    return Err(std::io::Error::last_os_error().to_string());
                }
                let mut entry: THREADENTRY32 = std::mem::zeroed();
                entry.dwSize = std::mem::size_of_val(&entry) as u32;
                let mut found = Thread32First(snapshot, &mut entry) != 0;
                let mut resumed = false;
                while found {
                    if entry.th32OwnerProcessID == child.id() {
                        let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                        if !thread.is_null() {
                            resumed = ResumeThread(thread) != u32::MAX;
                            CloseHandle(thread);
                        }
                        break;
                    }
                    found = Thread32Next(snapshot, &mut entry) != 0;
                }
                CloseHandle(snapshot);
                if !resumed {
                    return Err("Cannot resume Chromium inside its owned job".into());
                }
                Ok(job)
            }
        }
        pub fn terminate(&self) {
            unsafe {
                TerminateJobObject(self.0, 0);
            }
        }
    }
    impl Drop for Job {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[cfg(test)]
mod windows_policy_recovery_tests {
    #[cfg(windows)]
    #[test]
    fn the_bundled_browser_folder_is_readable_by_chromiums_app_container_sandbox() {
        let dir = std::env::temp_dir().join(format!("gulp-lpac-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("chrome.exe");
        std::fs::write(&exe, b"").unwrap();
        super::grant_app_container_access(&exe);
        let acl = std::process::Command::new("icacls").arg(&exe).output().unwrap();
        let acl = String::from_utf8_lossy(&acl.stdout).to_string();
        let _ = std::fs::remove_dir_all(&dir); // only this test's own folder
        assert!(acl.contains("ALL APPLICATION PACKAGES"), "{acl}");
        assert!(acl.contains("ALL RESTRICTED APPLICATION PACKAGES"), "{acl}");
    }

    // GitHub issue #5 (@0xsheet): on Ubuntu 23.10+ the bundled Chromium cannot start its sandbox
    // because unprivileged user namespaces are restricted by AppArmor.

    #[test]
    fn the_ubuntu_user_namespace_restriction_is_read_from_its_sysctl() {
        assert!(super::userns_restricted(Some("1\n")));
        assert!(!super::userns_restricted(Some("0\n")));
        assert!(!super::userns_restricted(None), "kernels without the knob are not restricted");
    }

    #[test]
    fn a_linux_sandbox_failure_explains_the_fix_and_never_disables_the_sandbox() {
        let bundled = std::path::Path::new("/opt/gulpsuite/resources/chromium/chrome");
        let restricted = super::linux_sandbox_failure_message(bundled, true, &[]);
        assert!(restricted.contains("apparmor_restrict_unprivileged_userns"), "{restricted}");
        assert!(restricted.contains(".deb"), "{restricted}");
        assert!(restricted.contains("will not turn off the browser sandbox"), "{restricted}");
        assert!(!restricted.contains("--no-sandbox"), "never suggest disabling the sandbox");
        assert!(restricted.contains("No installed Chrome or Chromium"), "{restricted}");
        let other = super::linux_sandbox_failure_message(
            bundled,
            false,
            &["/usr/bin/chromium: exited".into()],
        );
        assert!(other.contains("system libraries"), "{other}");
        assert!(other.contains("/usr/bin/chromium: exited"), "{other}");
    }

    #[test]
    fn windows_app_control_codes_are_recoverable_without_bypassing_policy() {
        assert!(super::is_windows_app_control_block(4551));
        assert!(super::is_windows_app_control_block(1260));
        assert!(!super::is_windows_app_control_block(5));
    }

    #[test]
    fn fallback_candidates_skip_the_blocked_executable_and_duplicates() {
        use std::path::PathBuf;
        let blocked = PathBuf::from("C:/Gulpsuite/chrome.exe");
        let edge = PathBuf::from("C:/Program Files/Microsoft/Edge/msedge.exe");
        let chrome = PathBuf::from("C:/Program Files/Google/Chrome/chrome.exe");
        let candidates = super::usable_fallback_candidates(
            &blocked,
            vec![blocked.clone(), edge.clone(), edge.clone(), chrome.clone()],
        );
        assert_eq!(candidates, vec![edge, chrome]);
    }
}

#[cfg(test)]
mod dom_invader_tests {
    use super::*;

    #[test]
    fn a_configured_canary_is_written_into_the_extension_as_a_string_literal() {
        let dir = std::env::temp_dir().join(format!("gulp-dom-invader-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ext = ensure_dom_invader_extension(&dir, "mycanary123").expect("write extension");
        let js = std::fs::read_to_string(ext.join("dom_invader.js")).unwrap();
        assert!(js.contains("canary: \"mycanary123\""), "the user's canary is used verbatim");
        assert!(!js.contains("Math.random"), "no random fallback when a canary is given");

        // A blank canary keeps the unpredictable random default.
        let ext = ensure_dom_invader_extension(&dir, "   ").expect("write extension");
        let js = std::fs::read_to_string(ext.join("dom_invader.js")).unwrap();
        assert!(js.contains("Math.random"), "a blank canary stays random");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod devtools_tests {
    use super::*;

    #[test]
    fn the_devtools_port_file_gives_a_loopback_websocket_url() {
        assert_eq!(
            devtools_url_from_port_file("41234\n/devtools/browser/3c1e-9a0f\n").as_deref(),
            Some("ws://127.0.0.1:41234/devtools/browser/3c1e-9a0f")
        );
        assert_eq!(
            devtools_url_from_port_file("41234\r\n/devtools/browser/abc").as_deref(),
            Some("ws://127.0.0.1:41234/devtools/browser/abc")
        );
        for partial in [
            "",
            "41234",
            "41234\n",
            "41234\n/devtools/browser/",
            "0\n/devtools/browser/abc",
            "x\n/devtools/browser/abc",
            "41234\n/devtools/page/abc",
            "41234\n/devtools/browser/a b",
            "41234\n/devtools/browser/../x",
        ] {
            assert_eq!(devtools_url_from_port_file(partial), None, "{partial:?}");
        }
    }

    #[test]
    fn a_devtools_browser_can_be_shared_and_started_from_a_spawned_task() {
        fn send_sync<T: Send + Sync>() {}
        fn send<T: Send>(_: &T) {}
        send_sync::<DevToolsBrowser>();
        let install = BrowserInstall {
            executable: PathBuf::from("/nonexistent"),
            revision: "test".into(),
        };
        let config = LaunchConfig {
            proxy_port: 1,
            ca_spki: String::new(),
            profile_dir: PathBuf::from("/nonexistent"),
            target: "about:blank".into(),
            dom_invader: false,
            dom_invader_canary: String::new(),
        };
        send(&install.launch_devtools(config)); // never polled
    }

    #[tokio::test]
    async fn a_devtools_browser_never_takes_over_an_existing_folder() {
        let dir = std::env::temp_dir().join(format!("gulp-devtools-guard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let keep = dir.join("keep.txt");
        std::fs::write(&keep, b"keep").unwrap();
        let install = BrowserInstall {
            executable: dir.join("no-such-chromium"),
            revision: "test".into(),
        };
        let config = LaunchConfig {
            proxy_port: 8080,
            ca_spki: String::new(),
            profile_dir: dir.clone(),
            target: "about:blank".into(),
            dom_invader: false,
            dom_invader_canary: String::new(),
        };
        let error = install.launch_devtools(config).await.err().unwrap();
        assert!(error.contains("new profile folder"), "{error}");
        assert!(keep.is_file(), "the caller's folder was left alone");
        let _ = std::fs::remove_dir_all(&dir); // only this test's own folder
    }

    #[tokio::test]
    async fn a_devtools_browser_that_cannot_start_leaves_no_profile_behind() {
        let dir =
            std::env::temp_dir().join(format!("gulp-devtools-nostart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let install = BrowserInstall {
            executable: dir.with_extension("missing-chromium"),
            revision: "test".into(),
        };
        let config = LaunchConfig {
            proxy_port: 8080,
            ca_spki: String::new(),
            profile_dir: dir.clone(),
            target: "https://example.test/start".into(),
            dom_invader: false,
            dom_invader_canary: String::new(),
        };
        let error = install.launch_devtools(config).await.err().unwrap();
        assert!(error.contains("Cannot launch Chromium"), "{error}");
        assert!(!dir.exists(), "the profile folder was removed");
    }
}
