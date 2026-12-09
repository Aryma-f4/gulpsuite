//! Per-scan session: its own cookie jar plus optional static headers, applied to every request a
//! scan sends. The jar is separate from the proxy's so a scan never leaks into, or reads from,
//! the user's browsing session.
//!
//! The session also watches for being logged out (see [`ScanSession::send`]): a learned or manual
//! check page tells whether it is still alive, and a lost session is logged in again or, when
//! that is not possible, the scan pauses.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Mutex;

use crate::cookies::{parse_set_cookie_headers, set_header, CookieJar};
use crate::proxy::Proxy;
use crate::scanner::pause::PauseGate;
use crate::scanner::{crawler, http, login_form, Scope};
use crate::ui::panels::scanner::ScanUpdate;

/// Redirects followed while logging in.
const MAX_REDIRECTS: usize = 5;
/// Linked pages searched for a login form when no login URL is given.
const MAX_LINKED_PAGES: usize = 20;
/// Scan requests between two routine session checks.
const CHECK_EVERY: u64 = 50;
/// Pages tried when learning the automatic session check.
const MAX_CHECK_CANDIDATES: usize = 5;
/// Failed re-logins in a row that pause the scan.
const MAX_RELOGIN_FAILURES: usize = 3;
/// Timeout of a session-check request.
const CHECK_TIMEOUT_MS: u64 = 15_000;

/// What the last login learned, for the session check and re-login.
#[derive(Default)]
struct LoginInfo {
    cookie_names: Vec<String>,
    login_url: Option<String>,
    /// Where the login submits its credentials (a form's action, a recording's POST steps).
    login_actions: Vec<String>,
    /// Names of the fields the login submits (credentials, hidden fields, tokens).
    login_fields: Vec<String>,
}

/// How a scan obtains its authenticated state.
pub enum LoginMethod {
    None,
    CurrentSession,
    Credentials {
        login_url: Option<String>,
        username: String,
        password: String,
    },
    Recorded(crate::replay::Recording),
    StaticHeaders(Vec<(String, String)>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    NotUsed,
    LoggedIn,
    Relogging,
    Lost,
}

/// What a page looks like while logged in, as far as the session check compares it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub status: u16,
    /// Absolute target of a redirect, when the page redirects.
    pub redirect: Option<String>,
    pub login_form: bool,
}

/// What must appear on the check page while logged in, when the user sets the check by hand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManualIndicator {
    Text(String),
    Regex(String),
}

impl ManualIndicator {
    /// True when `body` shows the indicator. A regex that does not compile is matched as text.
    pub fn matches(&self, body: &str) -> bool {
        match self {
            Self::Text(text) => body.contains(text.as_str()),
            Self::Regex(pattern) => match regex::Regex::new(pattern) {
                Ok(re) => re.is_match(body),
                Err(_) => body.contains(pattern.as_str()),
            },
        }
    }
}

/// The request that tells whether the scan is still logged in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionCheck {
    pub url: String,
    pub logged_in: Signature,
    pub manual: Option<ManualIndicator>,
}

/// The stored check, plus the logged-in and logged-out body lengths when only the length told
/// the two apart.
#[derive(Clone)]
struct LearnedCheck {
    check: SessionCheck,
    lengths: Option<(usize, usize)>,
}

impl LearnedCheck {
    /// True when the check page's `response` still looks logged in.
    fn passes(&self, response: &http::Response) -> bool {
        if let Some(indicator) = &self.check.manual {
            return indicator.matches(&response.body);
        }
        let signature = &self.check.logged_in;
        if response.status != signature.status
            || redirect_path(response) != signature.redirect.as_deref().map(location_path)
            || (!signature.login_form && login_form::body_has_login_form(&response.body))
        {
            return false;
        }
        match self.lengths {
            Some((with, without)) => {
                let length = response.body.len();
                length.abs_diff(with) <= length.abs_diff(without)
            }
            None => true,
        }
    }
}

pub struct ScanSession {
    proxy: Proxy,
    jar: CookieJar,
    method: LoginMethod,
    pause: PauseGate,
    info: Mutex<LoginInfo>,
    check: Mutex<Option<LearnedCheck>>,
    /// Scope and start URLs of the first login, reused to log in again.
    target: Mutex<Option<(Scope, Vec<String>)>>,
    state: Mutex<SessionState>,
    updates: Mutex<Option<Sender<ScanUpdate>>>,
    /// Scan requests sent through [`ScanSession::send`].
    requests: AtomicU64,
    /// Bumped by every successful login, so a worker can tell the session was renewed meanwhile.
    generation: AtomicU64,
    /// Held while logging in again: one re-login at a time.
    relogin: tokio::sync::Mutex<()>,
    /// Why the last login failed or the session could not be renewed; cleared by a login.
    login_error: Mutex<Option<String>>,
}

impl ScanSession {
    pub fn new(proxy: Proxy, method: LoginMethod, pause: PauseGate) -> Self {
        let state = match method {
            LoginMethod::None => SessionState::NotUsed,
            _ => SessionState::LoggedIn,
        };
        Self {
            proxy,
            jar: CookieJar::new(),
            method,
            pause,
            info: Mutex::new(LoginInfo::default()),
            check: Mutex::new(None),
            target: Mutex::new(None),
            state: Mutex::new(state),
            updates: Mutex::new(None),
            requests: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            relogin: tokio::sync::Mutex::new(()),
            login_error: Mutex::new(None),
        }
    }

    pub fn jar(&self) -> &CookieJar {
        &self.jar
    }

    /// True when the scan has a login method (anything but none).
    pub fn uses_login(&self) -> bool {
        !matches!(self.method, LoginMethod::None)
    }

    pub fn state(&self) -> SessionState {
        *self.state.lock().expect("session state is not poisoned")
    }

    /// The headers of the Static headers login method, empty for any other method. The browser
    /// crawl hands them to the browser.
    pub fn static_headers(&self) -> Vec<(String, String)> {
        match &self.method {
            LoginMethod::StaticHeaders(headers) => headers.clone(),
            _ => Vec::new(),
        }
    }

    /// Counts successful logins (the first one and every re-login), so a caller that copied the
    /// session's cookies elsewhere can tell when to copy them again.
    pub fn login_generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// Runs the session check and, when it fails, renews the session as [`ScanSession::send`]
    /// would: credentials and recordings log in again; other methods pause the scan. For traffic
    /// that does not go through `send` (the browser crawl). True when the session is alive.
    pub async fn ensure_logged_in(&self) -> bool {
        if matches!(self.method, LoginMethod::None) {
            return true;
        }
        let generation = self.generation.load(Ordering::SeqCst);
        if self.is_logged_in().await {
            return true;
        }
        self.recover(generation).await
    }

    /// Why the last login or re-login failed, or why a lost session could not be renewed.
    pub fn last_login_error(&self) -> Option<String> {
        self.login_error
            .lock()
            .expect("login error is not poisoned")
            .clone()
    }

    fn set_login_error(&self, error: Option<String>) {
        *self
            .login_error
            .lock()
            .expect("login error is not poisoned") = error;
    }

    /// Where state changes are reported, as [`ScanUpdate::Session`].
    pub fn set_updates(&self, tx: Sender<ScanUpdate>) {
        *self.updates.lock().expect("updates sender is not poisoned") = Some(tx);
    }

    fn set_state(&self, state: SessionState) {
        let mut current = self.state.lock().expect("session state is not poisoned");
        if *current == state {
            return;
        }
        *current = state;
        drop(current);
        if let Some(tx) = self
            .updates
            .lock()
            .expect("updates sender is not poisoned")
            .as_ref()
        {
            let _ = tx.send(ScanUpdate::Session(state));
        }
    }

    /// Learns the automatic session check from up to five candidate pages (start URLs first):
    /// each is fetched with and without the session and the pair that differs most wins. Stores
    /// and returns it; `None` (session check off) when no page differs.
    pub async fn learn_check(&self, candidates: &[String]) -> Option<SessionCheck> {
        let scope = self
            .target
            .lock()
            .expect("login target is not poisoned")
            .as_ref()
            .map(|(scope, _)| scope.clone());
        let mut tried: Vec<&String> = Vec::new();
        let mut best: Option<(u32, LearnedCheck)> = None;
        for url in candidates {
            if tried.len() == MAX_CHECK_CANDIDATES {
                break;
            }
            // Fetching a logout URL with the session would end it.
            let usable = scope.as_ref().is_none_or(|scope| scope.allows(url))
                && !is_logout_url(url)
                && !tried.contains(&url);
            if !usable {
                continue;
            }
            tried.push(url);
            let Some((host, port)) = crate::proxy::host_port("", url) else {
                continue;
            };
            let secure = url.starts_with("https://");
            let raw = http::build_get(url, &host, port, secure, None);
            let Ok((_, with)) = self
                .transmit(&host, port, &raw, secure, CHECK_TIMEOUT_MS)
                .await
            else {
                continue;
            };
            // Straight through the proxy: neither the jar nor the static headers.
            let Ok((_, without)) = self
                .proxy
                .one_shot_secure(&host, port, &raw, secure, CHECK_TIMEOUT_MS)
                .await
            else {
                continue;
            };
            let (with, without) = (http::parse_response(&with), http::parse_response(&without));
            let Some(points) = score(&with, &without) else {
                continue;
            };
            if best.as_ref().is_some_and(|(top, _)| *top >= points) {
                continue;
            }
            let check = SessionCheck {
                url: url.clone(),
                logged_in: Signature {
                    status: with.status,
                    redirect: redirect_target(url, &with),
                    login_form: login_form::body_has_login_form(&with.body),
                },
                manual: None,
            };
            let lengths = (points < FORM_FOUND).then_some((with.body.len(), without.body.len()));
            best = Some((points, LearnedCheck { check, lengths }));
        }
        let learned = best.map(|(_, learned)| learned);
        *self.check.lock().expect("session check is not poisoned") = learned.clone();
        learned.map(|learned| learned.check)
    }

    /// Replaces the automatic check with the user's: `url` must show `indicator` while logged in.
    pub fn set_manual_check(&self, url: String, indicator: ManualIndicator) {
        let check = SessionCheck {
            url,
            // Unknown: a manual check decides by its indicator alone.
            logged_in: Signature {
                status: 0,
                redirect: None,
                login_form: false,
            },
            manual: Some(indicator),
        };
        *self.check.lock().expect("session check is not poisoned") = Some(LearnedCheck {
            check,
            lengths: None,
        });
    }

    /// True when a scan response suggests the session is gone: a `401`, a redirect to the login
    /// URL or a login-looking path, or a login form the logged-in check page did not have.
    pub fn looks_logged_out(&self, status: u16, response: &str) -> bool {
        if matches!(self.method, LoginMethod::None) {
            return false;
        }
        if status == 401 {
            return true;
        }
        let parsed = http::parse_response(response);
        if (300..400).contains(&status) {
            let Some(target) = parsed.header("location").map(location_path) else {
                return false;
            };
            let login = self.login_url().map(|url| location_path(&url));
            return login.as_deref() == Some(target.as_str()) || looks_like_login_path(&target);
        }
        let had_form = self
            .check
            .lock()
            .expect("session check is not poisoned")
            .as_ref()
            .is_some_and(|learned| learned.check.logged_in.login_form);
        !had_form && login_form::body_has_login_form(&parsed.body)
    }

    /// Sends the session check. Without a check (none learned, or no login) the session is
    /// assumed alive; so is it when the check request itself fails.
    pub async fn is_logged_in(&self) -> bool {
        if matches!(self.method, LoginMethod::None) {
            return true;
        }
        let learned = self
            .check
            .lock()
            .expect("session check is not poisoned")
            .clone();
        let Some(learned) = learned else {
            return true;
        };
        let url = &learned.check.url;
        let Some((host, port)) = crate::proxy::host_port("", url) else {
            return true;
        };
        let secure = url.starts_with("https://");
        let raw = http::build_get(url, &host, port, secure, None);
        match self
            .transmit(&host, port, &raw, secure, CHECK_TIMEOUT_MS)
            .await
        {
            Ok((_, response)) => learned.passes(&http::parse_response(&response)),
            Err(_) => true,
        }
    }

    /// Adds the session's cookies and static headers to a raw request. A header the request
    /// already carries is never overridden, so a probe's own `Cookie` wins over the jar.
    pub fn prepare(&self, raw: &str, host: &str, secure: bool) -> String {
        let (head, rest) = match raw.find("\r\n\r\n") {
            Some(at) => (&raw[..at], &raw[at..]),
            None => (raw, ""),
        };
        let path = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("/");
        let path = path.split(['?', '#']).next().unwrap_or("/");
        let has = |h: &str, name: &str| {
            h.split("\r\n").skip(1).any(|l| {
                l.split_once(':')
                    .is_some_and(|(n, _)| n.trim().eq_ignore_ascii_case(name))
            })
        };

        let mut head = head.to_string();
        let mut static_cookie: Option<&str> = None;
        if let LoginMethod::StaticHeaders(headers) = &self.method {
            for (name, value) in headers {
                if name.eq_ignore_ascii_case("cookie") {
                    static_cookie = Some(value);
                } else if !has(&head, name) {
                    head = format!("{head}\r\n{name}: {value}");
                }
            }
        }
        if !has(&head, "cookie") {
            let jar = self.jar.header(host, path, secure);
            let merged = match (static_cookie, jar) {
                (Some(s), Some(j)) => Some(format!("{s}; {j}")),
                (Some(s), None) => Some(s.to_string()),
                (None, Some(j)) => Some(j),
                (None, None) => None,
            };
            if let Some(value) = merged {
                // `set_header` ends the head with a line break; the body separator is still in `rest`.
                head = set_header(&head, "Cookie", &value)
                    .trim_end_matches("\r\n")
                    .to_string();
            }
        }
        format!("{head}{rest}")
    }

    /// Logs in with the configured method, before the crawl. `None` and `StaticHeaders` need
    /// nothing; `CurrentSession` copies the proxy's in-scope cookies; `Credentials` and `Recorded`
    /// send their requests through the session so every hop's cookies land in the jar. The scope
    /// and start URLs are kept for logging in again when the session is lost.
    pub async fn login(&self, scope: &Scope, start_urls: &[String]) -> Result<(), String> {
        *self.target.lock().expect("login target is not poisoned") =
            Some((scope.clone(), start_urls.to_vec()));
        self.info
            .lock()
            .expect("login info is not poisoned")
            .cookie_names
            .clear();
        if let Err(why) = self.authenticate(scope, start_urls).await {
            self.set_login_error(Some(why.clone()));
            return Err(why);
        }
        self.set_login_error(None);
        self.generation.fetch_add(1, Ordering::SeqCst);
        if !matches!(self.method, LoginMethod::None) {
            self.set_state(SessionState::LoggedIn);
        }
        Ok(())
    }

    /// Logs in again with the scope and start URLs of the last login, for a scan the user resumes
    /// after it lost its session: the browser session copies the proxy's cookies again, and
    /// credentials and recordings log in anew.
    pub async fn renew(&self) -> Result<(), String> {
        let target = self
            .target
            .lock()
            .expect("login target is not poisoned")
            .clone();
        let Some((scope, start_urls)) = target else {
            return Err("the scan never logged in".to_string());
        };
        self.login(&scope, &start_urls).await
    }

    /// One login with the configured method, without touching the session state. A re-login
    /// adds to the session cookie names rather than clearing them, so the audit never sees an
    /// empty list while it runs.
    async fn authenticate(&self, scope: &Scope, start_urls: &[String]) -> Result<(), String> {
        match &self.method {
            LoginMethod::None | LoginMethod::StaticHeaders(_) => Ok(()),
            LoginMethod::CurrentSession => self.copy_proxy_cookies(scope, start_urls),
            LoginMethod::Credentials {
                login_url,
                username,
                password,
            } => {
                self.login_with_form(scope, start_urls, login_url.as_deref(), username, password)
                    .await
            }
            LoginMethod::Recorded(recording) => self.replay_recording(recording, scope).await,
        }
    }

    /// Names of the cookies the last login set.
    pub fn session_cookie_names(&self) -> Vec<String> {
        self.info
            .lock()
            .expect("login info is not poisoned")
            .cookie_names
            .clone()
    }

    /// The URL of the login page the last login used.
    pub fn login_url(&self) -> Option<String> {
        self.info
            .lock()
            .expect("login info is not poisoned")
            .login_url
            .clone()
    }

    fn set_login_url(&self, url: Option<String>) {
        self.info
            .lock()
            .expect("login info is not poisoned")
            .login_url = url;
    }

    /// Where the last login submitted its credentials. Differs from [`Self::login_url`] when the
    /// form posts to another path (`GET /login`, `POST /session`).
    pub fn login_actions(&self) -> Vec<String> {
        self.info
            .lock()
            .expect("login info is not poisoned")
            .login_actions
            .clone()
    }

    fn set_login_actions(&self, actions: Vec<String>) {
        self.info
            .lock()
            .expect("login info is not poisoned")
            .login_actions = actions;
    }

    /// The login page and every URL the login submits to: the login fields sent there are never
    /// fuzzed (see [`filter_session_points`]).
    pub fn login_targets(&self) -> Vec<String> {
        let info = self.info.lock().expect("login info is not poisoned");
        info.login_url
            .iter()
            .chain(info.login_actions.iter())
            .cloned()
            .collect()
    }

    /// Names of the fields the last login submitted.
    pub fn login_fields(&self) -> Vec<String> {
        self.info
            .lock()
            .expect("login info is not poisoned")
            .login_fields
            .clone()
    }

    fn set_login_fields(&self, fields: Vec<String>) {
        self.info
            .lock()
            .expect("login info is not poisoned")
            .login_fields = fields;
    }

    /// True when `url` is the login page, which the audit skips. A login action is not: the page
    /// it names may have other inputs, and only the login fields sent to it are left alone.
    pub fn is_login_page(&self, url: &str) -> bool {
        self.login_url()
            .is_some_and(|page| matches_target(url, &page))
    }

    fn note_names(&self, names: &[String]) {
        let mut info = self.info.lock().expect("login info is not poisoned");
        for name in names {
            if !info.cookie_names.contains(name) {
                info.cookie_names.push(name.clone());
            }
        }
    }

    fn note_cookies(&self, response: &str) {
        let mut names = Vec::new();
        collect_names(&mut names, response);
        self.note_names(&names);
    }

    /// Copies the proxy's cookies for the scan's hosts into the scan's jar: a cookie whose domain
    /// matches a host in the scope or a start URL's host (one for `example.com` also serves
    /// `www.example.com`), and, with subdomains in scope, one an in-scope subdomain set. The
    /// scope's paths do not filter cookies, which are mostly set for `/`. Fails when nothing is
    /// copied: the scan would otherwise run logged out without saying so.
    fn copy_proxy_cookies(&self, scope: &Scope, start_urls: &[String]) -> Result<(), String> {
        let mut targets: Vec<String> = scope.hosts.clone();
        targets.extend(
            start_urls
                .iter()
                .filter_map(|url| crate::scanner::split(url))
                .map(|(host, _)| host.to_ascii_lowercase()),
        );
        let mut names = Vec::new();
        for cookie in self.proxy.cookies().all() {
            let host = cookie.domain.trim_start_matches('.').to_ascii_lowercase();
            let serves = |target: &String| {
                scope.allows_host(target)
                    && (crate::cookies::Cookie::domain_matches(&host, target)
                        || (scope.include_subdomains
                            && host.ends_with(&format!(".{target}"))
                            && scope.allows_host(&host)))
            };
            if !targets.iter().any(serves) {
                continue;
            }
            let mut header = format!("{}={}; Path={}", cookie.name, cookie.value, cookie.path);
            if cookie.secure {
                header.push_str("; Secure");
            }
            if let Some(expires) = cookie.expires {
                match expires.duration_since(std::time::SystemTime::now()) {
                    Ok(left) if left.as_secs() > 0 => {
                        header.push_str(&format!("; Max-Age={}", left.as_secs()));
                    }
                    // Already expired: a dead cookie must not turn into a session cookie.
                    _ => continue,
                }
            }
            if self.jar.store(&host, &header).is_some() && !names.contains(&cookie.name) {
                names.push(cookie.name);
            }
        }
        if names.is_empty() {
            let host = start_urls
                .iter()
                .find_map(|url| crate::scanner::split(url))
                .map(|(host, _)| host)
                .or_else(|| scope.hosts.first().cloned())
                .unwrap_or_else(|| "the scan's hosts".to_string());
            return Err(format!(
                "No cookies for {host} in the proxy. Log in with Gulpsuite's browser first."
            ));
        }
        self.info
            .lock()
            .expect("login info is not poisoned")
            .cookie_names = names;
        Ok(())
    }

    /// Fetches `url` (or submits `form` to it) and follows up to [`MAX_REDIRECTS`] redirects,
    /// keeping the cookies of every hop. Returns the final URL, status, raw response and the names of
    /// the cookies the chain set (the caller decides whether they belong to the login).
    async fn fetch(
        &self,
        scope: &Scope,
        url: &str,
        form: Option<&[(String, String)]>,
    ) -> Result<(String, u16, String, Vec<String>), String> {
        let mut url = url.to_string();
        let mut names: Vec<String> = Vec::new();
        let mut form = form;
        let mut hops = 0;
        loop {
            let (host, port) =
                crate::proxy::host_port("", &url).ok_or_else(|| format!("cannot reach {url}"))?;
            let secure = url.starts_with("https://");
            let raw = match form {
                Some(fields) => http::build_post(&url, &host, port, secure, fields),
                None => http::build_get(&url, &host, port, secure, None),
            };
            let (status, response) = self.transmit(&host, port, &raw, secure, 15_000).await?;
            collect_names(&mut names, &response);
            let location = http::parse_response(&response)
                .header("location")
                .and_then(|l| crawler::resolve(&url, l));
            match location {
                Some(next) if (300..400).contains(&status) && hops < MAX_REDIRECTS => {
                    if !scope.allows(&next) {
                        return Ok((url, status, response, names));
                    }
                    hops += 1;
                    url = next;
                    // 307 and 308 would keep the method, but a login redirect is a "see other".
                    form = None;
                }
                _ => return Ok((url, status, response, names)),
            }
        }
    }

    async fn login_with_form(
        &self,
        scope: &Scope,
        start_urls: &[String],
        login_url: Option<&str>,
        username: &str,
        password: &str,
    ) -> Result<(), String> {
        let (page_url, form) = match login_url {
            Some(url) => {
                let (final_url, _, response, names) = self.fetch(scope, url, None).await?;
                self.note_names(&names);
                let page = http::parse_response(&response).body;
                let form = login_form::find_login_form(&final_url, &page)
                    .ok_or_else(|| format!("no login form found at {url}"))?;
                (url.to_string(), form)
            }
            None => {
                let (page, form, names) = self.discover_login_form(scope, start_urls).await?;
                self.note_names(&names);
                (page, form)
            }
        };
        let same_site = login_url.is_some_and(|url| authority(url) == authority(&form.action));
        if !scope.allows(&form.action) && !same_site {
            return Err(format!(
                "login at {page_url} not attempted: the form submits to {}, which is out of scope",
                form.action
            ));
        }
        self.set_login_url(Some(page_url.clone()));
        self.set_login_actions(vec![form.action.clone()]);
        let mut login_fields: Vec<String> =
            form.fields.iter().map(|(name, _)| name.clone()).collect();
        login_fields.push(form.username_field.clone());
        login_fields.push(form.password_field.clone());
        self.set_login_fields(login_fields);

        let mut fields = form.fields.clone();
        fields.push((form.username_field.clone(), username.to_string()));
        fields.push((form.password_field.clone(), password.to_string()));
        let (final_url, status, response, names) = if form.get {
            let target = crawler::with_form_query(&form.action, &fields);
            self.fetch(scope, &target, None).await?
        } else {
            self.fetch(scope, &form.action, Some(&fields)).await?
        };
        self.note_names(&names);
        let body = http::parse_response(&response).body;
        if status >= 400 {
            return Err(format!(
                "login at {page_url} failed: the server answered {status}"
            ));
        }
        if login_form::find_login_form(&final_url, &body).is_some() {
            return Err(format!(
                "login at {page_url} failed: the response still shows a login form"
            ));
        }
        Ok(())
    }

    /// Looks for a login form on each start URL and then on the in-scope pages they link to.
    async fn discover_login_form(
        &self,
        scope: &Scope,
        start_urls: &[String],
    ) -> Result<(String, login_form::LoginForm, Vec<String>), String> {
        let mut seen: Vec<String> = Vec::new();
        let mut linked: Vec<String> = Vec::new();
        for start in start_urls {
            if seen.contains(start) {
                continue;
            }
            seen.push(start.clone());
            let Ok((final_url, _, response, names)) = self.fetch(scope, start, None).await else {
                continue;
            };
            let body = http::parse_response(&response).body;
            if let Some(form) = login_form::find_login_form(&final_url, &body) {
                return Ok((final_url, form, names));
            }
            for link in crawler::links(&body, &final_url) {
                if scope.allows(&link) && !linked.contains(&link) {
                    linked.push(link);
                }
            }
        }
        for link in linked.into_iter().take(MAX_LINKED_PAGES) {
            if seen.contains(&link) {
                continue;
            }
            seen.push(link.clone());
            let Ok((final_url, _, response, names)) = self.fetch(scope, &link, None).await else {
                continue;
            };
            let body = http::parse_response(&response).body;
            if let Some(form) = login_form::find_login_form(&final_url, &body) {
                return Ok((final_url, form, names));
            }
        }
        Err("no login form found on the start URLs or the pages they link to".to_string())
    }

    /// Sends each recorded step in order. `{{csrf}}`-style markers are filled from earlier live
    /// responses. A recorded `Cookie` header is always dropped, markers and all: the live jar
    /// holds every cookie the login set, the ones a `{{cookie:name}}` marker names included.
    async fn replay_recording(
        &self,
        recording: &crate::replay::Recording,
        scope: &Scope,
    ) -> Result<(), String> {
        let wanted = crate::replay::markers(recording.steps.iter().map(|s| s.request.clone()));
        let mut live: Vec<(String, String)> = Vec::new();
        for step in &recording.steps {
            if !scope.allows(&step.url) {
                return Err(format!("recorded login step {} is out of scope", step.url));
            }
            let (host, port) = crate::proxy::host_port(&step.request, &step.url)
                .ok_or_else(|| format!("cannot resolve the target of {}", step.url))?;
            let request = without_stale_cookie(&crate::replay::substitute(&step.request, &live));
            let secure = step.url.starts_with("https://");
            let (_, response) = self
                .transmit(&host, port, &request, secure, 15_000)
                .await
                .map_err(|why| format!("recorded login step {} failed: {why}", step.url))?;
            self.note_cookies(&response);
            for name in &wanted {
                let value = match name.strip_prefix("cookie:") {
                    Some(cookie) => crate::replay::cookie_from(&response, cookie),
                    None => crate::replay::token_from(&response, name),
                };
                if let Some(value) = value {
                    // A later response carries the live value, so it replaces an earlier one.
                    live.retain(|(key, _)| key != name);
                    live.push((name.clone(), value));
                }
            }
        }
        let first = recording.steps.first().map(|s| s.url.clone());
        self.set_login_url(first);
        self.set_login_actions(recorded_actions(recording));
        self.set_login_fields(recorded_fields(recording));
        Ok(())
    }

    /// Sends a scan request through the session, waiting while the scan is paused. Every 50th
    /// request, and any response that looks logged out, runs the session check; when the session
    /// is gone it is renewed and this request is sent once more.
    /// When it cannot be renewed the scan is paused and the response received is returned.
    pub async fn send(
        &self,
        host: &str,
        port: u16,
        raw: &str,
        secure: bool,
        timeout_ms: u64,
    ) -> Result<(u16, String), String> {
        // The one door every scan request passes: once the scan is stopped, nothing goes out.
        if !self.pause.wait().await {
            return Err("the scan was stopped".into());
        }
        // Read before the request goes out: the jar it carries is at least this generation's.
        let generation = self.generation.load(Ordering::SeqCst);
        let first = self.transmit(host, port, raw, secure, timeout_ms).await?;
        if matches!(self.method, LoginMethod::None) {
            return Ok(first);
        }
        let count = self.requests.fetch_add(1, Ordering::SeqCst) + 1;
        let suspicious = self.looks_logged_out(first.0, &first.1);
        if !suspicious && !count.is_multiple_of(CHECK_EVERY) {
            return Ok(first);
        }
        let resend = if self.is_logged_in().await {
            // Alive now, but a logged-out answer to a request sent before another worker logged
            // in again is stale: send it with the new session. That worker may still be checking
            // its new login (whose cookie made this check pass), so wait for any re-login in
            // progress before comparing generations. The lock is free unless one is running.
            suspicious && {
                drop(self.relogin.lock().await);
                self.generation.load(Ordering::SeqCst) != generation
            }
        } else {
            self.recover(generation).await
        };
        if resend {
            self.transmit(host, port, raw, secure, timeout_ms).await
        } else {
            Ok(first)
        }
    }

    /// Renews a lost session, one worker at a time. `generation` is the one the caller's request
    /// was sent with: when another worker has logged in since, this only reports that. Credentials
    /// and recordings log in again (up to three times in a row) and re-run the check; the browser
    /// session and static headers cannot, so the scan pauses. True when the caller should send its
    /// request again.
    async fn recover(&self, generation: u64) -> bool {
        let _turn = self.relogin.lock().await;
        if self.generation.load(Ordering::SeqCst) != generation {
            return true;
        }
        // Another worker already gave up, and the user has not resumed yet.
        if self.state() == SessionState::Lost && self.pause.is_paused() {
            return false;
        }
        let target = self
            .target
            .lock()
            .expect("login target is not poisoned")
            .clone();
        let can_relogin = matches!(
            self.method,
            LoginMethod::Credentials { .. } | LoginMethod::Recorded(_)
        );
        let Some((scope, start_urls)) = target.filter(|_| can_relogin) else {
            let why = if can_relogin {
                "the session check failed and the scan never logged in, so it cannot log in again"
            } else {
                "the session check failed and this login method cannot log in again"
            };
            self.set_login_error(Some(why.to_string()));
            self.lose();
            return false;
        };
        self.set_state(SessionState::Relogging);
        for _ in 0..MAX_RELOGIN_FAILURES {
            let outcome = match self.authenticate(&scope, &start_urls).await {
                Ok(()) if self.is_logged_in().await => Ok(()),
                Ok(()) => Err("logged in again, but the session check still fails".to_string()),
                Err(why) => Err(why),
            };
            match outcome {
                Ok(()) => {
                    self.set_login_error(None);
                    self.generation.fetch_add(1, Ordering::SeqCst);
                    self.set_state(SessionState::LoggedIn);
                    return true;
                }
                Err(why) => self.set_login_error(Some(why)),
            }
        }
        // The last attempt's error stays as the reason.
        self.lose();
        false
    }

    /// Pauses the scan and reports the session lost, its reason first so the Event log shows why.
    fn lose(&self) {
        self.pause.pause();
        if let Some(why) = self.last_login_error() {
            if let Some(tx) = self
                .updates
                .lock()
                .expect("updates sender is not poisoned")
                .as_ref()
            {
                let _ = tx.send(ScanUpdate::Progress(format!("Session lost: {why}")));
            }
        }
        self.set_state(SessionState::Lost);
    }

    /// Sends a request with the session's cookies and headers and stores any cookies the
    /// response sets. No session check: login and check traffic use this directly.
    async fn transmit(
        &self,
        host: &str,
        port: u16,
        raw: &str,
        secure: bool,
        timeout_ms: u64,
    ) -> Result<(u16, String), String> {
        let prepared = self.prepare(raw, host, secure);
        let (status, response) = self
            .proxy
            .one_shot_secure(host, port, &prepared, secure, timeout_ms)
            .await?;
        for header in parse_set_cookie_headers(&response) {
            self.jar.store(host, &header);
        }
        Ok((status, response))
    }
}

/// Drops the `Cookie` header a recording captured in the browser: its values are stale, and every
/// live cookie (including ones a step's `{{cookie:name}}` marker pointed at) is in the jar.
fn without_stale_cookie(request: &str) -> String {
    let (head, rest) = match request.find("\r\n\r\n") {
        Some(at) => (&request[..at], &request[at..]),
        None => (request, ""),
    };
    let kept: Vec<&str> = head
        .split("\r\n")
        .filter(|line| {
            !line
                .split_once(':')
                .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("cookie"))
        })
        .collect();
    format!("{}{rest}", kept.join("\r\n"))
}

/// Score tiers of [`score`], strongest first. A body-length difference scores its size, below all.
const STATUS_DIFFERS: u32 = 3 << 30;
const REDIRECT_TO_LOGIN: u32 = 2 << 30;
const FORM_FOUND: u32 = 1 << 30;

/// How strongly a page tells logged in (`with`) from logged out (`without`); higher is stronger,
/// `None` when it cannot tell them apart. A different status beats a redirect to a login page,
/// which beats a login form shown only when logged out, which beats the largest body-length
/// difference (which must exceed 10% of the larger body).
fn score(with: &http::Response, without: &http::Response) -> Option<u32> {
    if with.status != without.status {
        return Some(STATUS_DIFFERS);
    }
    let out = redirect_path(without);
    if out.as_deref().is_some_and(looks_like_login_path) && redirect_path(with) != out {
        return Some(REDIRECT_TO_LOGIN);
    }
    if login_form::body_has_login_form(&without.body)
        && !login_form::body_has_login_form(&with.body)
    {
        return Some(FORM_FOUND);
    }
    let (a, b) = (with.body.len(), without.body.len());
    let difference = a.abs_diff(b);
    (difference * 10 > a.max(b)).then(|| difference.min(FORM_FOUND as usize - 1) as u32)
}

/// The lower-cased path a redirect points to, when `response` is a redirect.
fn redirect_path(response: &http::Response) -> Option<String> {
    if !(300..400).contains(&response.status) {
        return None;
    }
    response.header("location").map(location_path)
}

/// The absolute target of a redirect from `url`, when `response` is a redirect.
fn redirect_target(url: &str, response: &http::Response) -> Option<String> {
    if !(300..400).contains(&response.status) {
        return None;
    }
    let location = response.header("location")?;
    Some(crawler::resolve(url, location).unwrap_or_else(|| location.to_string()))
}

/// The lower-cased path of an absolute or relative URL, without query or fragment.
fn location_path(url: &str) -> String {
    let url = url.trim();
    let path = match url.split_once("://") {
        Some((_, rest)) => rest.find('/').map_or("/", |at| &rest[at..]),
        None => url,
    };
    path.split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// A path that looks like a login page.
fn looks_like_login_path(path: &str) -> bool {
    const WORDS: [&str; 8] = [
        "login", "log-in", "log_in", "signin", "sign-in", "sign_in", "logon", "log-on",
    ];
    let path = path.to_ascii_lowercase();
    WORDS.iter().any(|word| path.contains(word))
}

/// The logout pattern, matched case-insensitively.
pub(crate) const LOGOUT_WORDS: [&str; 9] = [
    "logout",
    "log-out",
    "signout",
    "sign-out",
    "logoff",
    "log-off",
    "signoff",
    "endsession",
    "end-session",
];

/// Names that mark a field as an anti-forgery token.
const CSRF_WORDS: [&str; 5] = [
    "csrf",
    "xsrf",
    "_token",
    "authenticity_token",
    "__requestverificationtoken",
];

/// Whether `text` holds a logout word as a whole word: it starts after a non-alphanumeric
/// character (or the start) and ends before one, the end, or an upper-case letter (`endSession`).
/// An underscore reads as a hyphen, so `sign_out` (Devise's `/users/sign_out`), `log_out` and
/// `end_session` match too.
fn has_logout_word(text: &str) -> bool {
    let text = text.replace('_', "-");
    let lower = text.to_ascii_lowercase();
    LOGOUT_WORDS.iter().any(|word| {
        lower.match_indices(word).any(|(at, _)| {
            let end = at + word.len();
            let starts = lower[..at]
                .chars()
                .next_back()
                .is_none_or(|before| !before.is_ascii_alphanumeric());
            let ends = text[end..]
                .chars()
                .next()
                .is_none_or(|after| !after.is_ascii_alphanumeric() || after.is_ascii_uppercase());
            starts && ends
        })
    })
}

/// A URL whose path or query matches the logout pattern (the host is not searched). Following
/// such a link with the scan's session would end it.
pub fn is_logout_url(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let tail = rest.find(['/', '?']).map_or("", |at| &rest[at..]);
    has_logout_word(tail.split('#').next().unwrap_or(""))
}

/// Link text or a label that matches the logout pattern ("Log out", "Sign-out", "LOGOUT"). Runs
/// of whitespace read as a hyphen, and the match must be a whole word, so "catalog out" is not one.
pub fn is_logout_text(text: &str) -> bool {
    let words: Vec<&str> = text.split_whitespace().collect();
    has_logout_word(&words.join("-"))
}

/// A field name that carries an anti-forgery token, which a scan must not fuzz.
pub fn is_csrf_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    CSRF_WORDS.iter().any(|word| lower.contains(word))
}

/// True when `url` names the login target `target`: the same scheme, host and path, plus every
/// query parameter the target has, in any order. A login routed by its query
/// (`/index.php?route=account/login`) matches only that route; a target without a query matches
/// its path whatever the query.
fn matches_target(url: &str, target: &str) -> bool {
    fn split(url: &str) -> (&str, &str) {
        let url = url.split('#').next().unwrap_or("");
        url.split_once('?').unwrap_or((url, ""))
    }
    let (base, query) = split(url);
    let (target_base, target_query) = split(target);
    base == target_base
        && target_query
            .split('&')
            .filter(|pair| !pair.is_empty())
            .all(|pair| query.split('&').any(|have| have == pair))
}

/// Whether a recorded step submits something rather than loading a page.
fn is_submission(step: &crate::replay::Step) -> bool {
    !["GET", "HEAD", "OPTIONS"]
        .iter()
        .any(|method| step.method.eq_ignore_ascii_case(method))
}

/// The URLs a recorded login submits to: its steps that are not plain page loads.
fn recorded_actions(recording: &crate::replay::Recording) -> Vec<String> {
    let mut actions: Vec<String> = Vec::new();
    for step in recording.steps.iter().filter(|step| is_submission(step)) {
        if !actions.contains(&step.url) {
            actions.push(step.url.clone());
        }
    }
    actions
}

/// The field names a recorded login submits: the keys of its form-encoded or JSON bodies.
fn recorded_fields(recording: &crate::replay::Recording) -> Vec<String> {
    let mut fields: Vec<String> = Vec::new();
    for step in recording.steps.iter().filter(|step| is_submission(step)) {
        let body = step
            .request
            .split_once("\r\n\r\n")
            .map_or("", |(_, body)| body)
            .trim();
        let names: Vec<String> = if body.starts_with('{') {
            match serde_json::from_str::<serde_json::Value>(body) {
                Ok(serde_json::Value::Object(map)) => map.keys().cloned().collect(),
                _ => Vec::new(),
            }
        } else {
            body.split('&')
                .filter_map(|pair| pair.split('=').next())
                .filter(|name| !name.is_empty())
                .map(str::to_string)
                .collect()
        };
        for name in names {
            if !fields.contains(&name) {
                fields.push(name);
            }
        }
    }
    fields
}

/// Drops the insertion points a scan must leave alone: a session cookie (matched by exact name),
/// an anti-forgery field, and a login field sent to a login target (the login page or a URL the
/// login submits to, see [`ScanSession::login_targets`] and [`matches_target`]). Other fields
/// sent to that URL are kept. When the login fields are unknown, every form or query field sent
/// to a login target is left alone.
pub fn filter_session_points(
    points: Vec<crate::scanner::active::InjectionPoint>,
    session_cookie_names: &[String],
    login_targets: &[String],
    login_fields: &[String],
) -> Vec<crate::scanner::active::InjectionPoint> {
    use crate::scanner::active::InjectionMethod;
    points
        .into_iter()
        .filter(|point| {
            let session_cookie = session_cookie_names.iter().any(|name| *name == point.name);
            let login_field =
                matches!(point.method, InjectionMethod::Form | InjectionMethod::Query)
                    && (login_fields.is_empty() || login_fields.contains(&point.name))
                    && login_targets
                        .iter()
                        .any(|login| matches_target(&point.url, login));
            !(session_cookie || is_csrf_field(&point.name) || login_field)
        })
        .collect()
}

/// Adds the names of the cookies a response sets to `names`.
fn collect_names(names: &mut Vec<String>, response: &str) {
    for header in parse_set_cookie_headers(response) {
        if let Some(cookie) = crate::cookies::parse_set_cookie(&header) {
            if !names.contains(&cookie.name) {
                names.push(cookie.name);
            }
        }
    }
}

/// `host:port` of an absolute URL.
fn authority(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split(['/', '?', '#']).next().unwrap_or(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(method: LoginMethod) -> ScanSession {
        let (proxy, _events) = Proxy::new();
        ScanSession::new(proxy, method, PauseGate::new())
    }

    /// A browser-session scan whose proxy holds `cookies`, each a host and a `Set-Cookie` value.
    fn browser_session_with(cookies: &[(&str, &str)]) -> ScanSession {
        let s = session(LoginMethod::CurrentSession);
        for (host, header) in cookies {
            s.proxy.cookies().store(host, header);
        }
        s
    }

    /// Logs in, the way the scan does before its crawl.
    fn log_in(s: &ScanSession, scope: &Scope, start_urls: &[&str]) -> Result<(), String> {
        let start_urls: Vec<String> = start_urls.iter().map(|url| url.to_string()).collect();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(s.login(scope, &start_urls))
    }

    /// The `name=value` pairs in the scan's own jar, sorted.
    fn scan_cookies(s: &ScanSession) -> Vec<String> {
        let mut pairs: Vec<String> = s.jar().all().iter().map(|c| c.pair()).collect();
        pairs.sort();
        pairs
    }

    #[test]
    fn the_browser_session_copies_a_parent_domain_cookie_for_a_www_scope() {
        let s = browser_session_with(&[
            ("example.test", "sid=1; Domain=example.test; Path=/"),
            ("other.test", "elsewhere=1; Path=/"),
        ]);
        let scope = Scope::for_host("www.example.test");
        log_in(&s, &scope, &["https://www.example.test/"]).unwrap();
        assert_eq!(scan_cookies(&s), ["sid=1"]);
        let request = "GET / HTTP/1.1\r\nHost: www.example.test\r\n\r\n";
        assert!(s
            .prepare(request, "www.example.test", true)
            .contains("sid=1"));
    }

    #[test]
    fn the_browser_session_ignores_the_scope_paths() {
        let s = browser_session_with(&[("app.test", "sid=1; Path=/")]);
        let scope = Scope::from_spec("app.test, /path:/api/", "", 3, 10);
        log_in(&s, &scope, &["http://app.test/api/items"]).unwrap();
        assert_eq!(scan_cookies(&s), ["sid=1"]);
    }

    #[test]
    fn the_browser_session_copies_in_scope_subdomain_cookies_but_not_excluded_ones() {
        let s = browser_session_with(&[
            ("api.app.test", "token=1; Path=/"),
            ("admin.app.test", "admin=1; Path=/"),
            ("app.test.evil", "evil=1; Path=/"),
        ]);
        let scope = Scope::from_spec("app.test", "admin.app.test", 3, 10);
        log_in(&s, &scope, &["http://app.test/"]).unwrap();
        assert_eq!(scan_cookies(&s), ["token=1"]);
    }

    #[test]
    fn the_browser_session_fails_without_a_cookie_for_the_scan() {
        let message =
            "No cookies for app.test in the proxy. Log in with Gulpsuite's browser first.";
        let empty = session(LoginMethod::CurrentSession);
        let scope = Scope::for_host("app.test");
        assert_eq!(
            log_in(&empty, &scope, &["http://app.test:8080/"]),
            Err(message.to_string())
        );
        let elsewhere = browser_session_with(&[("other.test", "sid=1; Path=/")]);
        assert_eq!(
            log_in(&elsewhere, &scope, &["http://app.test:8080/"]),
            Err(message.to_string())
        );
    }

    #[test]
    fn logout_urls_are_recognised() {
        for url in ["http://a.test/logout", "http://a.test/account/sign-out?x=1", "http://a.test/api/endSession", "/LogOff", "/x/logout.php", "/api/endSessionNow"] {
            assert!(is_logout_url(url), "{url}");
        }
        for url in [
            "http://a.test/blog/logging-in-tips",
            "http://a.test/catalog",
            "http://logout.test/home",
            "http://a.test/catalog-outlet",
            "http://a.test/dialog-outline",
            "http://a.test/blog-outreach",
            "http://a.test/design-outlet",
            "http://a.test/backlog-outstanding",
        ] {
            assert!(!is_logout_url(url), "{url}");
        }
        // An underscore separates words like a hyphen: Devise's `/users/sign_out` and friends.
        for url in [
            "http://a.test/users/sign_out",
            "http://a.test/log_out",
            "http://a.test/oauth/end_session?x=1",
            "http://a.test/a?do=log_off",
        ] {
            assert!(is_logout_url(url), "{url}");
        }
        assert!(!is_logout_url("http://a.test/catalog_outlet"));
        assert!(is_logout_text("Sign_out"));
        assert!(is_logout_text("Log out"));
        assert!(is_logout_text("Sign-Out"));
        assert!(!is_logout_text("catalog out"));
        assert!(!is_logout_text("Home"));
    }

    #[test]
    fn csrf_fields_are_recognised() {
        for name in ["csrf", "XSRF-TOKEN", "csrf_token", "authenticity_token", "__RequestVerificationToken", "form_token"] {
            assert!(is_csrf_field(name), "{name}");
        }
        for name in ["q", "username", "id"] {
            assert!(!is_csrf_field(name), "{name}");
        }
    }

    #[test]
    fn session_cookie_is_not_an_insertion_point() {
        use crate::scanner::active::{InjectionMethod, InjectionPoint};
        let login_field = |name: &str| InjectionPoint {
            url: "http://a.test/login".into(),
            name: name.into(),
            method: InjectionMethod::Form,
            siblings: Vec::new(),
            position: 0,
            http_method: None,
            body: None,
            content_type: None,
        };
        let points = vec![
            InjectionPoint::cookie("http://a.test/", "sid"),
            InjectionPoint::cookie("http://a.test/", "theme"),
            InjectionPoint::query("http://a.test/p", "csrf_token"),
            InjectionPoint::query("http://a.test/p", "q"),
            login_field("user"),
            InjectionPoint { url: "http://a.test/other".into(), ..login_field("user") },
        ];
        // Login fields unknown: every form field sent to the login target is left alone.
        let kept = filter_session_points(
            points,
            &["sid".to_string()],
            &["http://a.test/login?".to_string()],
            &[],
        );
        let kept: Vec<(&str, &str)> = kept.iter().map(|p| (p.url.as_str(), p.name.as_str())).collect();
        assert_eq!(
            kept,
            vec![("http://a.test/", "theme"), ("http://a.test/p", "q"), ("http://a.test/other", "user")]
        );
    }

    fn form_field(url: &str, name: &str) -> crate::scanner::active::InjectionPoint {
        crate::scanner::active::InjectionPoint {
            url: url.into(),
            name: name.into(),
            method: crate::scanner::active::InjectionMethod::Form,
            siblings: Vec::new(),
            position: 0,
            http_method: None,
            body: None,
            content_type: None,
        }
    }

    fn kept_points(
        points: Vec<crate::scanner::active::InjectionPoint>,
        targets: &[&str],
        fields: &[&str],
    ) -> Vec<(String, String)> {
        let targets: Vec<String> = targets.iter().map(|t| t.to_string()).collect();
        let fields: Vec<String> = fields.iter().map(|f| f.to_string()).collect();
        filter_session_points(points, &[], &targets, &fields)
            .into_iter()
            .map(|p| (p.url, p.name))
            .collect()
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(url, name)| (url.to_string(), name.to_string()))
            .collect()
    }

    #[test]
    fn a_login_form_posting_elsewhere_is_not_an_insertion_point() {
        use crate::scanner::active::InjectionPoint;
        let points = vec![
            form_field("http://a.test/session", "user"),
            form_field("http://a.test/session", "pass"),
            // The same form sent with GET puts its fields in the action's query string.
            InjectionPoint::query("http://a.test/session?user=&pass=", "user"),
            form_field("http://a.test/comment", "text"),
            InjectionPoint::query("http://a.test/p", "q"),
        ];
        let kept = kept_points(
            points,
            &["http://a.test/login", "http://a.test/session"],
            &["user", "pass"],
        );
        assert_eq!(
            kept,
            pairs(&[("http://a.test/comment", "text"), ("http://a.test/p", "q")])
        );
    }

    #[test]
    fn a_login_form_posting_to_the_home_page_leaves_its_other_fields() {
        use crate::scanner::active::InjectionPoint;
        let points = vec![
            InjectionPoint::query("http://a.test/?q=x", "q"),
            form_field("http://a.test/", "username"),
            form_field("http://a.test/", "password"),
            form_field("http://a.test/", "comment"),
        ];
        let kept = kept_points(points, &["http://a.test/"], &["username", "password"]);
        assert_eq!(
            kept,
            pairs(&[("http://a.test/?q=x", "q"), ("http://a.test/", "comment")])
        );
    }

    #[test]
    fn a_login_route_in_the_query_protects_only_that_route() {
        use crate::scanner::active::InjectionPoint;
        let login = "http://a.test/index.php?route=account/login";
        let points = vec![
            form_field(login, "email"),
            InjectionPoint::query("http://a.test/index.php?route=product/search&q=x", "q"),
            InjectionPoint::query(
                "http://a.test/index.php?route=product/search&email=x",
                "email",
            ),
        ];
        let kept = kept_points(points, &[login], &["email", "password"]);
        assert_eq!(
            kept,
            pairs(&[
                ("http://a.test/index.php?route=product/search&q=x", "q"),
                (
                    "http://a.test/index.php?route=product/search&email=x",
                    "email"
                ),
            ])
        );
    }

    #[test]
    fn only_the_login_page_is_skipped_by_the_audit() {
        let s = session(credentials());
        s.set_login_url(Some("http://a.test/login".into()));
        s.set_login_actions(vec!["http://a.test/session".into()]);
        assert!(s.is_login_page("http://a.test/login?next=%2Fhome"));
        assert!(!s.is_login_page("http://a.test/session"));
        assert!(!s.is_login_page("http://a.test/logins"));
        assert!(!s.is_login_page("http://a.test/home"));
        assert!(!s.is_login_page("http://b.test/login"));
    }

    #[test]
    fn a_login_page_routed_by_its_query_matches_only_that_route() {
        let s = session(credentials());
        s.set_login_url(Some("http://a.test/index.php?route=account/login".into()));
        assert!(s.is_login_page("http://a.test/index.php?route=account/login"));
        assert!(s.is_login_page("http://a.test/index.php?language=en&route=account/login"));
        assert!(!s.is_login_page("http://a.test/index.php?route=product/search&q=x"));
        assert!(!s.is_login_page("http://a.test/index.php"));

        s.set_login_url(Some(
            "http://a.test/index.php?option=com_users&view=login".into(),
        ));
        assert!(s.is_login_page("http://a.test/index.php?view=login&option=com_users"));
        assert!(!s.is_login_page("http://a.test/index.php?option=com_content&view=article"));
    }

    fn recorded_step(method: &str, url: &str, body: &str) -> crate::replay::Step {
        crate::replay::Step {
            method: method.into(),
            url: url.into(),
            request: format!("{method} / HTTP/1.1\r\nHost: a.test\r\n\r\n{body}"),
            response: String::new(),
            status: 200,
        }
    }

    #[test]
    fn a_recorded_login_submits_to_its_non_get_steps() {
        let recording = crate::replay::Recording {
            name: "login".into(),
            host: "a.test".into(),
            steps: vec![
                recorded_step("GET", "http://a.test/login", ""),
                recorded_step(
                    "POST",
                    "http://a.test/session",
                    "csrf={{csrf}}&username=alice",
                ),
                recorded_step("POST", "http://a.test/session", "{\"password\":\"s3cret\"}"),
                recorded_step("GET", "http://a.test/home", "ignored=1"),
            ],
        };
        assert_eq!(
            recorded_actions(&recording),
            vec!["http://a.test/session".to_string()]
        );
        assert_eq!(
            recorded_fields(&recording),
            vec![
                "csrf".to_string(),
                "username".to_string(),
                "password".to_string()
            ]
        );
    }

    const REQ: &str = "GET /x HTTP/1.1\r\nHost: app.test\r\n\r\n";

    #[test]
    fn prepare_adds_jar_cookies_for_matching_host_and_path() {
        let s = session(LoginMethod::None);
        s.jar().store("app.test", "sid=1; Path=/");
        assert!(s.prepare(REQ, "app.test", false).contains("Cookie: sid=1"));
    }

    #[test]
    fn explicit_cookie_header_wins_over_jar() {
        let s = session(LoginMethod::None);
        s.jar().store("app.test", "sid=1; Path=/");
        let raw = "GET /x HTTP/1.1\r\nHost: app.test\r\nCookie: probe=<x>\r\n\r\n";
        let out = s.prepare(raw, "app.test", false);
        assert!(out.contains("probe=<x>"));
        assert!(!out.contains("sid="));
    }

    #[test]
    fn prepare_leaves_the_body_untouched_when_adding_a_cookie() {
        let s = session(LoginMethod::None);
        s.jar().store("app.test", "sid=1; Path=/");
        let raw = "POST /x HTTP/1.1\r\nHost: app.test\r\nContent-Length: 3\r\n\r\na=1";
        let out = s.prepare(raw, "app.test", false);
        assert!(out.ends_with("\r\n\r\na=1"), "{out:?}");
        assert!(!out.contains("\r\n\r\n\r\n"), "{out:?}");
    }

    #[test]
    fn static_headers_are_added_unless_present() {
        let s = session(LoginMethod::StaticHeaders(vec![(
            "Authorization".into(),
            "Bearer t".into(),
        )]));
        assert!(s
            .prepare(REQ, "app.test", false)
            .contains("Authorization: Bearer t"));
        let own = "GET /x HTTP/1.1\r\nHost: app.test\r\nAuthorization: mine\r\n\r\n";
        let out = s.prepare(own, "app.test", false);
        assert!(out.contains("Authorization: mine"));
        assert!(!out.contains("Bearer t"));
    }

    #[test]
    fn static_headers_are_exposed_only_for_that_method() {
        let headers = vec![("X-Token".to_string(), "t".to_string())];
        assert_eq!(
            session(LoginMethod::StaticHeaders(headers.clone())).static_headers(),
            headers
        );
        assert!(session(LoginMethod::None).static_headers().is_empty());
        assert!(session(LoginMethod::CurrentSession)
            .static_headers()
            .is_empty());
    }

    #[test]
    fn static_cookie_and_jar_cookies_merge_into_one_header() {
        let s = session(LoginMethod::StaticHeaders(vec![("Cookie".into(), "a=1".into())]));
        s.jar().store("app.test", "sid=2; Path=/");
        let out = s.prepare(REQ, "app.test", false);
        assert_eq!(out.matches("Cookie:").count(), 1);
        assert!(out.contains("a=1") && out.contains("sid=2"));
    }

    #[test]
    fn send_respects_cookie_path_and_domain() {
        let s = session(LoginMethod::None);
        s.jar().store("app.test", "k=v; Path=/app");
        let other = "GET /other HTTP/1.1\r\nHost: app.test\r\n\r\n";
        assert!(!s.prepare(other, "app.test", false).contains("k="));
        let inside = "GET /app/x?q=1 HTTP/1.1\r\nHost: app.test\r\n\r\n";
        assert!(s.prepare(inside, "app.test", false).contains("k=v"));
    }

    #[test]
    fn state_reflects_method() {
        assert_eq!(session(LoginMethod::None).state(), SessionState::NotUsed);
        assert_eq!(
            session(LoginMethod::StaticHeaders(vec![])).state(),
            SessionState::LoggedIn
        );
    }

    fn response(status: u16, extra: &str, body: &str) -> http::Response {
        http::parse_response(&format!(
            "HTTP/1.1 {status} X\r\n{extra}Content-Length: {}\r\n\r\n{body}",
            body.len()
        ))
    }

    const LOGIN_PAGE: &str =
        r#"<form method="post"><input name="u"><input type="password" name="p"></form>"#;

    #[test]
    fn check_prefers_status_difference_over_length() {
        let with = response(200, "", "Welcome alice");
        let status = score(&with, &response(403, "", "Welcome alice")).expect("status differs");
        let long = "x".repeat(4000);
        let length =
            score(&response(200, "", &long), &response(200, "", "short")).expect("length differs");
        assert!(status > length, "{status} vs {length}");
        let redirect = score(
            &response(302, "Location: /home\r\n", ""),
            &response(302, "Location: /login?next=/\r\n", ""),
        )
        .expect("redirect to login");
        let form = score(&with, &response(200, "", LOGIN_PAGE)).expect("login form");
        assert!(status > redirect && redirect > form && form > length);
    }

    #[test]
    fn no_difference_means_no_check() {
        let page = response(200, "", "same page");
        assert_eq!(score(&page, &response(200, "", "same page")), None);
        // A few bytes on a large page (a timestamp, a token) are noise, not a session sign.
        let a = "a".repeat(1000);
        let b = "b".repeat(950);
        assert_eq!(score(&response(200, "", &a), &response(200, "", &b)), None);
    }

    #[test]
    fn redirect_to_login_looks_logged_out() {
        let s = session(credentials());
        s.set_login_url(Some("http://app.test/signon".into()));
        s.set_manual_check(
            "http://app.test/home".into(),
            ManualIndicator::Text("Welcome".into()),
        );
        let to = |target: &str| format!("HTTP/1.1 302 Found\r\nLocation: {target}\r\n\r\n");
        assert!(s.looks_logged_out(302, &to("/signon")));
        assert!(s.looks_logged_out(302, &to("http://app.test/signon?next=%2Fx")));
        assert!(s.looks_logged_out(302, &to("/account/login")));
        assert!(!s.looks_logged_out(302, &to("/home")));
        assert!(s.looks_logged_out(401, "HTTP/1.1 401 Unauthorized\r\n\r\n"));
        let form = format!("HTTP/1.1 200 OK\r\n\r\n{LOGIN_PAGE}");
        assert!(s.looks_logged_out(200, &form));
        assert!(!s.looks_logged_out(200, "HTTP/1.1 200 OK\r\n\r\nWelcome alice"));
    }

    #[test]
    fn no_login_never_looks_logged_out() {
        let s = session(LoginMethod::None);
        assert!(!s.looks_logged_out(401, "HTTP/1.1 401 Unauthorized\r\n\r\n"));
    }

    #[test]
    fn manual_regex_indicator_decides() {
        let indicator = ManualIndicator::Regex("Welcome \\w+".into());
        assert!(indicator.matches("<p>Welcome alice</p>"));
        assert!(!indicator.matches("<p>Welcome !</p>"));
        assert!(ManualIndicator::Text("Hi bob".into()).matches("Hi bob, again"));
        // An invalid pattern falls back to plain text rather than never matching.
        assert!(ManualIndicator::Regex("Hi (".into()).matches("Hi (bob)"));
    }

    fn credentials() -> LoginMethod {
        LoginMethod::Credentials {
            login_url: None,
            username: "u".into(),
            password: "p".into(),
        }
    }
}
