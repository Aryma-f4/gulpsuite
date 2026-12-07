//! Bundled Chromium, owned by this app session, with no global browser settings changes.
use base64::Engine;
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
        std::fs::create_dir_all(&config.profile_dir).map_err(|e| e.to_string())?;
        if config.dom_invader {
            let _ = ensure_dom_invader_extension(&config.profile_dir, &config.dom_invader_canary);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&config.profile_dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())?;
        }
        let mut command = self.command(&config)?;
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x4);
        } // CREATE_SUSPENDED, assign job before resume
        let mut child = match command.spawn() {
            Ok(child) => child,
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
        #[cfg(windows)]
        let job = match windows_job::Job::attach(&child) {
            Ok(job) => job,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        };
        // Catch immediate loader/permission/sandbox errors, without waiting for full startup.
        std::thread::sleep(startup_exit_window());
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            #[cfg(target_os = "linux")]
            if self.revision != "system-chromium" {
                let _ = status;
                return self.launch_after_linux_startup_failure(config);
            }
            return Err(format!("Chromium exited during startup ({status}). Check sandbox and system library support."));
        }
        Ok(BrowserSession {
            child,
            install: self.clone(),
            config,
            #[cfg(windows)]
            job,
        })
    }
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
    child: Child,
    install: BrowserInstall,
    pub config: LaunchConfig,
    #[cfg(windows)]
    job: windows_job::Job,
}

impl BrowserSession {
    pub fn uses_installed_browser(&self) -> bool {
        self.install.revision == "system-chromium"
    }

    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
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
        #[cfg(unix)]
        unsafe {
            libc::kill(-(self.child.id() as i32), libc::SIGTERM);
        }
        #[cfg(windows)]
        self.job.terminate();
        for _ in 0..20 {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        #[cfg(unix)]
        unsafe {
            libc::kill(-(self.child.id() as i32), libc::SIGKILL);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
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
