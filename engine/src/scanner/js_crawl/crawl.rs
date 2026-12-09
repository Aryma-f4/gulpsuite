//! The crawl loop: breadth-first over the states of a web app in one headless Chromium page.
//!
//! A state is a URL (its fragment kept only for hash routers, `#/route` or `#!/route`) plus a
//! DOM fingerprint. For each state the crawl waits at the pause gate, loads the URL, waits for the
//! network to settle, reads the page, queues its links, then clicks up to [`MAX_CLICKS`] of its
//! controls and submits each form once, loading the state's URL again before each so every action
//! starts from the same page. What an action leads to (a new URL, links it revealed, a page it
//! loaded) is queued one level deeper. The number of states and their depth follow the scope.
//!
//! The browser carries the scan session: its cookies and static headers are handed over before
//! the first page loads and again after every re-login, cookies the app sets are copied back into
//! the scan's jar, and the session check runs every [`CHECK_EVERY`] browser requests. Every
//! response the app gets is passively analysed, and every request it makes is recorded for the
//! audit.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::sync::broadcast::{error::RecvError, Receiver};
use tokio::task::JoinHandle;

use super::capture::{self, CapturedRequest, Recorder, RequestKind};
use super::page::{self, Snapshot};
use crate::browser::{BrowserInstall, DevToolsBrowser, LaunchConfig};
use crate::cdp::{CdpEvent, CdpHandle};
use crate::scanner::pause::PauseGate;
use crate::scanner::session::{is_logout_url, ScanSession};
use crate::scanner::{crawler, http, passive, Coverage, Finding, Scope};
use crate::ui::panels::scanner::{CrawlItem, FoundBy};

/// Controls clicked per state, at most.
pub const MAX_CLICKS: usize = 20;
/// Browser requests between two session checks.
pub const CHECK_EVERY: usize = 50;
/// How long the passive analysis of the last responses may still take once the crawl is done.
const ANALYSIS_GRACE: Duration = Duration::from_secs(3);

/// What the browser crawl reached.
#[derive(Clone, Default)]
pub struct JsCoverage {
    /// The pages the browser loaded (URL without fragment, status), and the passive findings on
    /// every response the app got.
    pub coverage: Coverage,
    /// The requests the app made (pages, XHR, fetch), merged by shape: audit targets with their
    /// real method and body.
    pub requests: Vec<CapturedRequest>,
    /// Why the crawl ended before it was done, when the browser went away under it.
    pub ended_early: Option<String>,
}

/// Crawls from `seeds` in a headless Chromium that goes through the Gulpsuite proxy on
/// `proxy_port` (trusting its CA by the `ca_spki` pin), and kills it afterwards. Stopping the
/// gate ends the crawl with what it has. `Err` only when the browser crawl could not start (no
/// browser, or the browser could not be set up); a browser that goes away mid-crawl ends it with
/// `Ok` and the partial coverage.
#[allow(clippy::too_many_arguments)]
pub async fn js_crawl(
    seeds: &[String],
    scope: &Scope,
    session: &ScanSession,
    install: &BrowserInstall,
    proxy_port: u16,
    ca_spki: String,
    on_item: &(dyn Fn(CrawlItem) + Send + Sync),
    gate: &PauseGate,
) -> Result<JsCoverage, String> {
    let config = LaunchConfig {
        proxy_port,
        ca_spki,
        profile_dir: crate::browser::new_profile_dir()?,
        target: "about:blank".into(),
        dom_invader: false,
        dom_invader_canary: String::new(),
    };
    let browser = tokio::select! {
        launched = install.launch_devtools(config) => launched?,
        _ = gate.stopped() => return Ok(JsCoverage::default()),
    };
    let outcome = crawl_page(&browser, seeds, scope, session, on_item, gate).await;
    // Dropping the browser kills it and deletes its profile, which blocks for a moment.
    let _ = tokio::task::spawn_blocking(move || drop(browser)).await;
    outcome
}

/// The crawl of [`js_crawl`] on a browser that is already running; the caller ends the browser.
/// `Err` only when the browser cannot be kept in scope or given the session.
pub async fn crawl_page(
    b: &DevToolsBrowser,
    seeds: &[String],
    scope: &Scope,
    session: &ScanSession,
    on_item: &(dyn Fn(CrawlItem) + Send + Sync),
    gate: &PauseGate,
) -> Result<JsCoverage, String> {
    // Everything is in place before the first page loads: the event watch, the scope guard, the
    // recorder, the session's cookies and headers.
    let mut events = b.cdp.events();
    let guard = capture::enable_scope_guard(b, scope.clone(), gate.clone()).await?;
    let recorder = Recorder::start(b, scope.clone());
    let watched = Mutex::new(Watched::default());
    let findings: Arc<Mutex<Vec<Finding>>> = Arc::default();
    let mut crawl = Crawl {
        b,
        scope,
        session,
        on_item,
        gate,
        recorder: &recorder,
        watched: &watched,
        seeds,
        queue: VecDeque::new(),
        known: HashSet::new(),
        states: HashSet::new(),
        forms: HashSet::new(),
        visited: 0,
        site_requests: 0,
        captured: Vec::new(),
        checks: 0,
        pushed: session.login_generation(),
        blanked: false,
    };
    if let Err(error) = crawl.hand_over_session(true).await {
        guard.abort();
        return Err(format!("cannot give the browser the scan session: {error}"));
    }

    let watch = Watch {
        cdp: b.cdp.handle(),
        page: b.page_session.clone(),
        scope,
        session,
        watched: &watched,
        findings: findings.clone(),
    };
    let ended = tokio::select! {
        _ = crawl.run() => End::Done,
        _ = watch.run(&mut events) => End::Closed,
        _ = gate.stopped() => End::Stopped,
        _ = b.cdp.closed() => End::Closed,
    };
    // The crawl may notice a lost connection (its commands fail) before `closed` resolves.
    let ended = match ended {
        End::Done if b.cdp.is_closed() => End::Closed,
        other => other,
    };
    // Events that arrived after the last action, while the browser is still there.
    if ended == End::Done {
        while let Ok(event) = events.try_recv() {
            watch.observe(&event);
        }
    }
    guard.abort();
    crawl.drain(0, &FoundBy::Link);

    let (documents, requests, bodies) = {
        let mut w = watched.lock().unwrap();
        (
            std::mem::take(&mut w.documents),
            w.requests,
            std::mem::take(&mut w.bodies),
        )
    };
    let deadline = tokio::time::Instant::now() + ANALYSIS_GRACE;
    for body in bodies {
        if ended == End::Done {
            let _ = tokio::time::timeout_at(deadline, body).await;
        } else {
            body.abort();
        }
    }
    let findings = std::mem::take(&mut *findings.lock().unwrap());
    let ended_early = (ended == End::Closed).then(|| {
        "the browser closed its DevTools connection (it crashed or was killed)".to_string()
    });
    Ok(JsCoverage {
        coverage: Coverage {
            pages: documents,
            requests_made: requests + crawl.site_requests,
            findings,
        },
        requests: crawl.captured,
        ended_early,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// Every state was visited, or the caps were reached.
    Done,
    /// The gate was stopped.
    Stopped,
    /// The DevTools connection closed.
    Closed,
}

/// The state key of a URL: the URL without its fragment, unless the fragment is a hash router's
/// route (`#/route`, `#!/route`); an empty route (`#/`) is the page itself.
pub fn state_key(url: &str) -> String {
    match url.split_once('#') {
        Some((base, fragment)) => {
            let route = fragment
                .strip_prefix('!')
                .unwrap_or(fragment)
                .strip_prefix('/');
            match route {
                Some(rest) if !rest.is_empty() => url.to_string(),
                _ => base.to_string(),
            }
        }
        None => url.to_string(),
    }
}

/// The URL without its fragment.
fn without_fragment(url: &str) -> &str {
    url.split('#').next().unwrap_or(url)
}

/// A URL waiting to be visited.
struct Pending {
    url: String,
    depth: usize,
    found_by: FoundBy,
}

/// The crawl's own state; the browser's traffic is in [`Watched`].
struct Crawl<'a> {
    b: &'a DevToolsBrowser,
    scope: &'a Scope,
    session: &'a ScanSession,
    on_item: &'a (dyn Fn(CrawlItem) + Send + Sync),
    gate: &'a PauseGate,
    recorder: &'a Recorder,
    watched: &'a Mutex<Watched>,
    seeds: &'a [String],
    queue: VecDeque<Pending>,
    /// State keys queued or visited.
    known: HashSet<String>,
    /// (state key, fingerprint) of every state seen.
    states: HashSet<(String, u64)>,
    /// Forms submitted, by action and field names.
    forms: HashSet<(String, Vec<String>)>,
    /// States visited, against the scope's page cap.
    visited: usize,
    /// `robots.txt` and `sitemap.xml` requests.
    site_requests: usize,
    captured: Vec<CapturedRequest>,
    /// Session checks run so far (one per [`CHECK_EVERY`] browser requests).
    checks: usize,
    /// The session's login generation whose cookies the browser has.
    pushed: u64,
    /// The page was sent to `about:blank` while the scan was paused, so the state must be
    /// loaded again before the next action.
    blanked: bool,
}

impl Crawl<'_> {
    async fn run(&mut self) {
        // The start URLs the user gave are always visited: the destructive filter is for links
        // the crawl discovers.
        for seed in self.seeds {
            self.queue_url(seed, 0, FoundBy::Link);
        }
        self.seed_from_site_files().await;
        while let Some(next) = self.queue.pop_front() {
            if self.visited >= self.scope.max_pages
                || self.b.cdp.is_closed()
                || self.gate.is_stopped()
            {
                break;
            }
            self.visit(next).await;
        }
    }

    /// Queues a URL the crawl discovered, at `depth`, unless it is a logout or destructive URL
    /// ([`page::never_follow`]) or [`Crawl::queue_url`] refuses it.
    fn enqueue(&mut self, url: &str, depth: usize, found_by: FoundBy) {
        if !page::never_follow(url) {
            self.queue_url(url, depth, found_by);
        }
    }

    /// Queues `url` at `depth` unless it is out of scope, too deep, or known.
    fn queue_url(&mut self, url: &str, depth: usize, found_by: FoundBy) {
        if depth > self.scope.max_depth
            || !url.starts_with("http")
            || !self.scope.allows(url)
            || !self.known.insert(state_key(url))
        {
            return;
        }
        self.queue.push_back(Pending {
            url: url.to_string(),
            depth,
            found_by,
        });
    }

    /// Queues the paths `robots.txt` and `sitemap.xml` name, for each seed's origin. They are
    /// fetched through the scan session, not the browser.
    async fn seed_from_site_files(&mut self) {
        let mut origins: Vec<String> = Vec::new();
        for seed in self.seeds {
            if let Some((scheme, rest)) = seed.split_once("://") {
                let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
                let origin = format!("{scheme}://{authority}");
                if !origins.contains(&origin) {
                    origins.push(origin);
                }
            }
        }
        for origin in origins {
            for (file, found_by) in [
                ("/robots.txt", FoundBy::Robots),
                ("/sitemap.xml", FoundBy::Sitemap),
            ] {
                let url = format!("{origin}{file}");
                if !self.scope.allows(&url) {
                    continue;
                }
                let Some((host, port, tls, raw)) =
                    crate::scanner::active::InjectionPoint::baseline_request(&url)
                else {
                    continue;
                };
                if !self.gate.wait().await {
                    return;
                }
                let Ok((_, text)) = self.session.send(&host, port, &raw, tls, 15_000).await else {
                    continue;
                };
                self.site_requests += 1;
                let response = http::parse_response(&text);
                if response.status != 200 {
                    continue;
                }
                let links = if found_by == FoundBy::Robots {
                    crawler::parse_robots_txt(&response.body, &url)
                } else {
                    crawler::parse_sitemap_xml(&response.body, &url)
                };
                for link in links {
                    self.enqueue(&link, 1, found_by.clone());
                }
            }
        }
    }

    /// Visits one state: load it, read it, queue its links, click its controls, submit its
    /// forms.
    async fn visit(&mut self, state: Pending) {
        let depth = state.depth;
        if !self.ready().await {
            return;
        }
        self.blanked = false; // the state is loaded now
        let before = self.requests();
        if page::navigate(self.b, &state.url).await.is_err() {
            self.drain(depth, &FoundBy::Link);
            return;
        }
        let Ok(snapshot) = page::snapshot(self.b).await else {
            return;
        };
        self.drain(depth, &FoundBy::Link);
        (self.on_item)(CrawlItem {
            url: state.url.clone(),
            method: "GET".into(),
            found_by: state.found_by.clone(),
            depth,
            status: self.status_of(&state.url),
            requests: self.requests() - before,
        });
        if !self.scope.allows(&snapshot.url) {
            return; // the browser shows an error page
        }
        let key = state_key(&snapshot.url);
        self.known.insert(key.clone());
        if !self.states.insert((key.clone(), snapshot.fingerprint)) {
            return; // the same state under another URL
        }
        self.visited += 1;
        for link in &snapshot.links {
            self.enqueue(link, depth + 1, FoundBy::Link);
        }

        let mut pristine = true;
        for control in snapshot.clickables.iter().take(MAX_CLICKS) {
            if !self.restore(&snapshot, &mut pristine).await {
                return;
            }
            if page::click(self.b, control).await.is_err() {
                continue;
            }
            let found_by = FoundBy::Click(control.label.clone());
            self.after_action(&snapshot, &key, depth, &found_by).await;
        }
        for form in &snapshot.forms {
            if !self.may_submit(form) {
                continue;
            }
            if !self.restore(&snapshot, &mut pristine).await {
                return;
            }
            if page::fill_and_submit(self.b, form).await.is_err() {
                continue;
            }
            self.after_action(&snapshot, &key, depth, &FoundBy::Form)
                .await;
        }
    }

    /// Whether a form may be filled and submitted: not a login form (a wrong password can end
    /// the session), not to a logout or destructive or out-of-scope URL, not one whose submit
    /// controls or hidden fields read as destructive ([`page::destructive_form`]), and not one
    /// already submitted.
    fn may_submit(&mut self, form: &page::FormInfo) -> bool {
        if form.fields.iter().any(|(_, kind)| kind == "password")
            || page::destructive_form(form)
            || page::never_click(&form.action)
            || is_logout_url(&form.action)
            || !self.scope.allows(&form.action)
        {
            return false;
        }
        let mut names: Vec<String> = form.fields.iter().map(|(name, _)| name.clone()).collect();
        names.sort();
        self.forms
            .insert((without_fragment(&form.action).to_string(), names))
    }

    /// Waits at the gate and keeps the session, then loads the state again unless the page is
    /// as it was just loaded. False when the state can no longer be loaded.
    async fn restore(&mut self, state: &Snapshot, pristine: &mut bool) -> bool {
        if !self.ready().await {
            return false;
        }
        let blanked = std::mem::take(&mut self.blanked);
        if std::mem::replace(pristine, false) && !blanked {
            return true;
        }
        page::navigate(self.b, &state.url).await.is_ok()
    }

    /// After a click or a form: record what the app requested, and queue what the action led to
    /// — a new URL, links it revealed — one level deeper.
    async fn after_action(
        &mut self,
        state: &Snapshot,
        key: &str,
        depth: usize,
        found_by: &FoundBy,
    ) {
        self.drain(depth, found_by);
        let Ok(after) = page::snapshot(self.b).await else {
            return;
        };
        if state_key(&after.url) != key {
            self.enqueue(&after.url, depth + 1, found_by.clone());
        } else if after.fingerprint != state.fingerprint {
            // A new DOM state at the same URL: it cannot be loaded again by URL, so what it
            // offers is taken now.
            self.states.insert((key.to_string(), after.fingerprint));
        }
        for link in &after.links {
            self.enqueue(link, depth + 1, found_by.clone());
        }
    }

    /// Takes the requests recorded since the last call: page loads are queued as states (a new
    /// window's page among them), XHR and fetch calls are reported, and all are kept for the
    /// audit. Redirects the browser followed are reported too.
    fn drain(&mut self, depth: usize, found_by: &FoundBy) {
        let redirects = std::mem::take(&mut self.watched.lock().unwrap().redirects);
        for url in redirects {
            (self.on_item)(CrawlItem {
                status: self.status_of(&url),
                url,
                method: "GET".into(),
                found_by: FoundBy::Redirect,
                depth: depth + 1,
                requests: 1,
            });
        }
        for request in self.recorder.drain() {
            let found = match request.kind {
                RequestKind::Document if request.method.eq_ignore_ascii_case("GET") => {
                    self.enqueue(&request.url, depth + 1, found_by.clone());
                    None
                }
                RequestKind::Document => Some(found_by.clone()),
                RequestKind::Xhr => Some(FoundBy::Xhr),
                RequestKind::Fetch => Some(FoundBy::Fetch),
            };
            if let Some(found_by) = found {
                (self.on_item)(CrawlItem {
                    url: request.url.clone(),
                    method: request.method.clone(),
                    found_by,
                    depth,
                    status: self.status_of(&request.url),
                    requests: 1,
                });
            }
            self.captured.push(request);
        }
    }

    /// Before every navigation and click: wait while the scan is paused, run the session check
    /// every [`CHECK_EVERY`] browser requests (a lost session pauses the scan until it is
    /// renewed), and give the browser the session's cookies again after a re-login. False once
    /// the scan is stopped: the caller must not load or click anything more.
    async fn ready(&mut self) -> bool {
        if !self.park().await {
            return false;
        }
        let due = self.requests() / CHECK_EVERY;
        if due > self.checks {
            self.checks = due;
            self.session.ensure_logged_in().await;
            if !self.park().await {
                return false;
            }
        }
        if self.session.login_generation() != self.pushed {
            let _ = self.hand_over_session(false).await;
        }
        true
    }

    /// Waits at the gate. While the scan is paused (by the user, or because the session was
    /// lost) the page is sent to `about:blank` first, so its own scripts (polling, keep-alives,
    /// sockets) send nothing; the next action loads the state again. Requests already on their
    /// way are held by the scope guard until the scan resumes. False once the scan is stopped.
    async fn park(&mut self) -> bool {
        if self.gate.is_paused() && !self.gate.is_stopped() {
            let _ = self
                .b
                .cdp
                .call(
                    Some(&self.b.page_session),
                    "Page.navigate",
                    json!({ "url": "about:blank" }),
                )
                .await;
            self.blanked = true;
        }
        self.gate.wait().await
    }

    /// Gives the browser the scan session: its cookies (`Network.setCookies`) and, the first
    /// time, its static headers (`Network.setExtraHTTPHeaders`; a static `Cookie` header becomes
    /// cookies for every seed's origin).
    async fn hand_over_session(&mut self, first: bool) -> Result<(), String> {
        self.pushed = self.session.login_generation();
        let page = Some(self.b.page_session.as_str());
        let mut cookies: Vec<Value> = self
            .session
            .jar()
            .all()
            .iter()
            .map(|cookie| browser_cookie(cookie, self.seeds))
            .collect();
        let mut headers = serde_json::Map::new();
        if first {
            for (name, value) in self.session.static_headers() {
                if !name.eq_ignore_ascii_case("cookie") {
                    headers.insert(name, Value::String(value));
                    continue;
                }
                for pair in value.split(';') {
                    let Some((cookie, value)) = pair.trim().split_once('=') else {
                        continue;
                    };
                    for seed in self.seeds {
                        if let Some(origin) = origin_of(seed) {
                            cookies.push(json!({
                                "name": cookie.trim(),
                                "value": value.trim(),
                                "url": format!("{origin}/"),
                            }));
                        }
                    }
                }
            }
        }
        if !cookies.is_empty() {
            self.b
                .cdp
                .call(page, "Network.setCookies", json!({ "cookies": cookies }))
                .await?;
        }
        if !headers.is_empty() {
            self.b
                .cdp
                .call(
                    page,
                    "Network.setExtraHTTPHeaders",
                    json!({ "headers": headers }),
                )
                .await?;
        }
        Ok(())
    }

    fn requests(&self) -> usize {
        self.watched.lock().unwrap().requests
    }

    fn status_of(&self, url: &str) -> Option<u16> {
        self.watched
            .lock()
            .unwrap()
            .statuses
            .get(without_fragment(url))
            .copied()
    }
}

/// `scheme://authority` of an absolute URL.
fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    (!authority.is_empty()).then(|| format!("{scheme}://{authority}"))
}

/// A jar cookie as `Network.setCookies` takes it. The jar sends a cookie to its domain and every
/// subdomain, so the browser gets it as a domain cookie (`.a.test`) too; an IP address or a
/// one-label host such as `localhost` can only carry a host cookie, so it gets none.
fn browser_cookie(cookie: &crate::cookies::Cookie, seeds: &[String]) -> Value {
    let mut entry = json!({
        "name": cookie.name,
        "value": cookie.value,
        "url": cookie_url(&cookie.domain, cookie.secure, seeds),
        "path": cookie.path,
        "secure": cookie.secure,
        "httpOnly": cookie.http_only,
    });
    let domain = cookie.domain.trim_start_matches('.').to_ascii_lowercase();
    let ip = domain
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok();
    if !ip && domain.contains('.') {
        entry["domain"] = json!(format!(".{domain}"));
    }
    if let Some(expires) = cookie
        .expires
        .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
    {
        entry["expires"] = json!(expires.as_secs_f64());
    }
    entry
}

/// The URL a jar cookie for `domain` is set for in the browser: the scheme and port of the seed
/// on that domain (cookies ignore ports, but the browser records where one came from), else the
/// cookie's own.
fn cookie_url(domain: &str, secure: bool, seeds: &[String]) -> String {
    let domain = domain.trim_start_matches('.').to_ascii_lowercase();
    for seed in seeds {
        let Some((host, port, tls)) = crate::scanner::endpoint(seed) else {
            continue;
        };
        let host = host.to_ascii_lowercase();
        if host == domain || host.ends_with(&format!(".{domain}")) {
            let scheme = if tls { "https" } else { "http" };
            let default = if tls { 443 } else { 80 };
            return if port == default {
                format!("{scheme}://{domain}/")
            } else {
                format!("{scheme}://{domain}:{port}/")
            };
        }
    }
    format!("{}://{domain}/", if secure { "https" } else { "http" })
}

/// What the page's network traffic showed, kept by [`Watch`].
#[derive(Default)]
struct Watched {
    /// Requests the page made.
    requests: usize,
    /// In-scope page loads: URL without fragment and its (latest) status, in the order first
    /// seen.
    documents: Vec<(String, u16)>,
    /// Latest status by URL without fragment.
    statuses: HashMap<String, u16>,
    /// Pages a redirect led to, since the crawl last took them.
    redirects: Vec<String>,
    /// Host of each request, for the cookies its response sets.
    hosts: HashMap<String, String>,
    /// `Set-Cookie` values of responses whose request was not seen yet.
    early_cookies: HashMap<String, Vec<String>>,
    /// In-scope page, XHR and fetch responses waiting for their body.
    responses: HashMap<String, Received>,
    /// Raw response headers (with `Set-Cookie`) by request id.
    raw_headers: HashMap<String, Vec<(String, String)>>,
    /// Passive analyses running.
    bodies: Vec<JoinHandle<()>>,
}

/// A response whose body is awaited for passive analysis.
struct Received {
    url: String,
    status: u16,
    headers: Vec<(String, String)>,
}

/// Follows the page's `Network` events: counts requests, records statuses and redirects, copies
/// `Set-Cookie` values into the scan jar, and passively analyses in-scope responses.
struct Watch<'a> {
    cdp: CdpHandle,
    page: String,
    scope: &'a Scope,
    session: &'a ScanSession,
    watched: &'a Mutex<Watched>,
    findings: Arc<Mutex<Vec<Finding>>>,
}

impl Watch<'_> {
    /// Runs until the connection closes.
    async fn run(&self, events: &mut Receiver<CdpEvent>) {
        loop {
            match events.recv().await {
                Ok(event) => self.observe(&event),
                Err(RecvError::Lagged(_)) => continue, // those events are lost; carry on
                Err(RecvError::Closed) => return,
            }
        }
    }

    fn observe(&self, event: &CdpEvent) {
        if event.session_id.as_deref() != Some(self.page.as_str()) {
            return;
        }
        let params = &event.params;
        let id = params["requestId"].as_str().unwrap_or_default().to_string();
        let mut w = self.watched.lock().unwrap();
        match event.method.as_str() {
            "Network.requestWillBeSent" => {
                w.requests += 1;
                let url = params["request"]["url"].as_str().unwrap_or_default();
                let document = params["type"] == "Document";
                if params["redirectResponse"].is_object() {
                    let from = params["redirectResponse"]["url"]
                        .as_str()
                        .unwrap_or_default();
                    let status = params["redirectResponse"]["status"].as_u64().unwrap_or(0) as u16;
                    record_status(&mut w, self.scope, from, status, document);
                    if document && self.scope.allows(url) {
                        w.redirects.push(url.to_string());
                    }
                }
                if let Some((host, _)) = crate::scanner::split(url) {
                    for cookie in w.early_cookies.remove(&id).unwrap_or_default() {
                        self.session.jar().store(&host, &cookie);
                    }
                    w.hosts.insert(id, host);
                }
            }
            "Network.responseReceived" => {
                let response = &params["response"];
                let url = response["url"].as_str().unwrap_or_default();
                let status = response["status"].as_u64().unwrap_or(0) as u16;
                let kind = params["type"].as_str().unwrap_or_default();
                record_status(&mut w, self.scope, url, status, kind == "Document");
                if matches!(kind, "Document" | "XHR" | "Fetch") && self.scope.allows(url) {
                    w.responses.insert(
                        id,
                        Received {
                            url: without_fragment(url).to_string(),
                            status,
                            headers: header_list(&response["headers"]),
                        },
                    );
                }
            }
            "Network.responseReceivedExtraInfo" => {
                let headers = header_list(&params["headers"]);
                let cookies: Vec<String> = headers
                    .iter()
                    .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
                    .map(|(_, value)| value.clone())
                    .collect();
                match w.hosts.get(&id).cloned() {
                    Some(host) => {
                        for cookie in &cookies {
                            self.session.jar().store(&host, cookie);
                        }
                    }
                    None => w
                        .early_cookies
                        .entry(id.clone())
                        .or_default()
                        .extend(cookies),
                }
                w.raw_headers.insert(id, headers);
            }
            "Network.loadingFinished" => {
                if let Some(mut received) = w.responses.remove(&id) {
                    if let Some(raw) = w.raw_headers.remove(&id) {
                        received.headers = raw;
                    }
                    let task = tokio::spawn(analyse(
                        self.cdp.clone(),
                        self.page.clone(),
                        id,
                        received,
                        self.findings.clone(),
                    ));
                    w.bodies.retain(|task| !task.is_finished());
                    w.bodies.push(task);
                }
            }
            "Network.loadingFailed" => {
                w.responses.remove(&id);
                w.raw_headers.remove(&id);
            }
            _ => {}
        }
    }
}

/// Records a response status; an in-scope page load also counts as a page crawled.
fn record_status(w: &mut Watched, scope: &Scope, url: &str, status: u16, document: bool) {
    let url = without_fragment(url);
    if url.is_empty() || status == 0 {
        return;
    }
    w.statuses.insert(url.to_string(), status);
    if document && scope.allows(url) {
        match w.documents.iter_mut().find(|(seen, _)| seen == url) {
            Some(entry) => entry.1 = status,
            None => w.documents.push((url.to_string(), status)),
        }
    }
}

/// DevTools `Headers` (a name → value object, repeated values joined by line breaks) as a list.
fn header_list(headers: &Value) -> Vec<(String, String)> {
    headers
        .as_object()
        .into_iter()
        .flatten()
        .flat_map(|(name, value)| {
            value
                .as_str()
                .unwrap_or_default()
                .split('\n')
                .map(|line| (name.clone(), line.to_string()))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Fetches a response's body from the browser and runs the passive checks on it.
async fn analyse(
    cdp: CdpHandle,
    page: String,
    id: String,
    received: Received,
    findings: Arc<Mutex<Vec<Finding>>>,
) {
    let Ok(reply) = cdp
        .call(
            Some(&page),
            "Network.getResponseBody",
            json!({ "requestId": id }),
        )
        .await
    else {
        return;
    };
    if reply["base64Encoded"].as_bool() == Some(true) {
        return; // binary
    }
    let response = http::Response {
        status: received.status,
        reason: String::new(),
        headers: received.headers,
        body: reply["body"].as_str().unwrap_or_default().to_string(),
    };
    let found = passive::inspect(&received.url, &response);
    findings.lock().unwrap().extend(found);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_keys_keep_only_hash_routes() {
        assert_eq!(
            state_key("http://a.test/app#/search"),
            "http://a.test/app#/search"
        );
        assert_eq!(
            state_key("http://a.test/app#!/search"),
            "http://a.test/app#!/search"
        );
        assert_eq!(state_key("http://a.test/app#top"), "http://a.test/app");
        assert_eq!(state_key("http://a.test/app#/"), "http://a.test/app");
        assert_eq!(state_key("http://a.test/app#"), "http://a.test/app");
        assert_eq!(state_key("http://a.test/app?q=1"), "http://a.test/app?q=1");
    }

    #[test]
    fn cookie_url_uses_the_seed_on_that_domain() {
        let seeds = vec!["http://127.0.0.1:8080/app".to_string()];
        assert_eq!(
            cookie_url("127.0.0.1", false, &seeds),
            "http://127.0.0.1:8080/"
        );
        let seeds = vec!["https://www.a.test/".to_string()];
        assert_eq!(cookie_url(".a.test", false, &seeds), "https://a.test/");
        assert_eq!(cookie_url("b.test", true, &seeds), "https://b.test/");
    }

    fn jar_cookie(domain: &str) -> crate::cookies::Cookie {
        crate::cookies::Cookie {
            name: "sid".into(),
            value: "1".into(),
            domain: domain.into(),
            path: "/app".into(),
            expires: None,
            secure: true,
            http_only: true,
        }
    }

    #[test]
    fn a_domain_cookie_reaches_the_subdomains_in_the_browser_too() {
        // Logged in on a.test, crawling www.a.test: the jar sends the cookie to www.a.test, so
        // the browser must get it for the whole domain, not only for the host a.test.
        let seeds = vec!["https://www.a.test/".to_string()];
        let entry = browser_cookie(&jar_cookie("a.test"), &seeds);
        assert_eq!(entry["domain"], ".a.test");
        assert_eq!(entry["url"], "https://a.test/");
        assert_eq!(entry["path"], "/app");
        assert_eq!(entry["secure"], true);
        assert_eq!(entry["httpOnly"], true);
        assert!(entry.get("expires").is_none());
        // An IP address or a one-label host takes only a host cookie.
        for host in ["127.0.0.1", "localhost"] {
            let seeds = vec![format!("http://{host}:8080/")];
            let entry = browser_cookie(&jar_cookie(host), &seeds);
            assert!(entry.get("domain").is_none(), "{host}: {entry}");
            assert_eq!(entry["url"], format!("http://{host}:8080/"));
        }
    }

    #[test]
    fn header_lists_split_repeated_values() {
        let headers = json!({ "Set-Cookie": "a=1\nb=2", "Content-Type": "text/html" });
        let list = header_list(&headers);
        assert!(list.contains(&("Set-Cookie".into(), "a=1".into())));
        assert!(list.contains(&("Set-Cookie".into(), "b=2".into())));
        assert!(list.contains(&("Content-Type".into(), "text/html".into())));
    }
}
