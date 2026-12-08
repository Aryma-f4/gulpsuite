//! Keeps the browser inside the scope and records the requests the app makes.
//!
//!   * [`enable_scope_guard`] pauses every request the browser makes (`Fetch.enable`) and lets
//!     through only in-scope, non-logout ones, so the crawl cannot leave the scope even through
//!     scripts. New windows are never followed: their first request is failed and they are
//!     closed.
//!   * [`Recorder`] records the app's own `Document`, `XHR` and `Fetch` requests with their
//!     method, headers and body, merged by shape, so they become audit targets.

use crate::browser::DevToolsBrowser;
use crate::cdp::{CdpEvent, CdpHandle};
use crate::scanner::pause::PauseGate;
use crate::scanner::session::{is_logout_url, LOGOUT_WORDS};
use crate::scanner::Scope;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::broadcast::{error::RecvError, Receiver};
use tokio::task::JoinHandle;

/// A new window that never makes a request (`window.open()` with no URL) is closed after this.
const NEW_WINDOW_LIMIT: Duration = Duration::from_secs(2);

/// A request the app made in the browser.
#[derive(Clone, Debug, PartialEq)]
pub struct CapturedRequest {
    pub method: String,
    /// Absolute, without a fragment.
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub kind: RequestKind,
    /// The scope guard failed it in the browser (see [`guard_allows`]): it never reached the
    /// server, and the audit must not send it either.
    pub blocked: bool,
}

/// What made the request, as DevTools reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestKind {
    /// A page or frame load (including a new window's).
    Document,
    Xhr,
    Fetch,
}

impl RequestKind {
    /// From a DevTools `ResourceType`; `None` for kinds that are not recorded.
    fn from_cdp(kind: &str) -> Option<RequestKind> {
        match kind {
            "Document" => Some(RequestKind::Document),
            "XHR" => Some(RequestKind::Xhr),
            "Fetch" => Some(RequestKind::Fetch),
            _ => None,
        }
    }
}

impl CapturedRequest {
    /// The first header called `name`, ignoring case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The decoded query parameters, in order.
    pub fn query_pairs(&self) -> Vec<(String, String)> {
        let url = self.url.split('#').next().unwrap_or_default();
        match url.split_once('?') {
            Some((_, query)) => decode_pairs(query),
            None => Vec::new(),
        }
    }

    /// The decoded fields of an `application/x-www-form-urlencoded` body, in order.
    pub fn form_fields(&self) -> Option<Vec<(String, String)>> {
        let form = self
            .header("content-type")?
            .to_ascii_lowercase()
            .contains("application/x-www-form-urlencoded");
        form.then(|| decode_pairs(self.body.as_deref().unwrap_or_default()))
    }

    /// The top-level properties of a JSON object body as (name, raw JSON value), in order. The
    /// body is recognised by its shape: `fetch()` sends a string body as `text/plain`.
    pub fn json_members(&self) -> Option<Vec<(String, String)>> {
        json_object_members(self.body.as_deref()?)
    }

    /// The sorted, unique names of the query parameters and of the body's form fields or JSON
    /// properties.
    fn param_names(&self) -> Vec<String> {
        let body = self
            .form_fields()
            .or_else(|| self.json_members())
            .unwrap_or_default();
        let mut names: Vec<String> = self
            .query_pairs()
            .into_iter()
            .chain(body)
            .map(|(name, _)| name)
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// Requests with the same shape are one audit target: method, URL without query, and
    /// parameter names.
    fn shape(&self) -> Shape {
        let path = self.url.split(['?', '#']).next().unwrap_or_default();
        (
            self.method.to_ascii_uppercase(),
            path.to_string(),
            self.param_names(),
        )
    }
}

type Shape = (String, String, Vec<String>);

fn decode_pairs(encoded: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(encoded.as_bytes())
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect()
}

/// The top-level properties of a JSON object as (name, raw JSON value), in document order, with
/// each value exactly as written. `None` unless `body` is a JSON object.
pub fn json_object_members(body: &str) -> Option<Vec<(String, String)>> {
    // Validating first means the scan below only ever sees well-formed JSON.
    if !serde_json::from_str::<Value>(body).ok()?.is_object() {
        return None;
    }
    let text = body.trim_matches([' ', '\t', '\n', '\r']);
    let bytes = text.as_bytes();
    let mut members = Vec::new();
    let mut at = 1; // past the `{`
    loop {
        at = skip_whitespace(bytes, at);
        match bytes.get(at)? {
            b'}' => return Some(members),
            b',' => {
                at += 1;
                continue;
            }
            _ => {}
        }
        let key_end = string_end(bytes, at)?;
        let name: String = serde_json::from_str(&text[at..key_end]).ok()?;
        let colon = skip_whitespace(bytes, key_end);
        let start = skip_whitespace(bytes, colon + 1);
        let end = value_end(bytes, start)?;
        let raw = text[start..end].trim_end_matches([' ', '\t', '\n', '\r']);
        members.push((name, raw.to_string()));
        at = end;
    }
}

fn skip_whitespace(bytes: &[u8], mut at: usize) -> usize {
    while matches!(bytes.get(at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        at += 1;
    }
    at
}

/// Just past the closing quote of the string that opens at `start`.
fn string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut at = start + 1;
    while at < bytes.len() {
        match bytes[at] {
            b'\\' => at += 2,
            b'"' => return Some(at + 1),
            _ => at += 1,
        }
    }
    None
}

/// The `,` or `}` that ends the object member value starting at `start`.
fn value_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut at = start;
    while at < bytes.len() {
        match bytes[at] {
            b'"' => {
                at = string_end(bytes, at)?;
                continue;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' if depth == 0 => return Some(at),
            b'}' | b']' => depth -= 1,
            b',' if depth == 0 => return Some(at),
            _ => {}
        }
        at += 1;
    }
    None
}

/// Whether the scope guard lets the browser make a `method` request to `url`: an `http(s)` URL
/// inside the scope that is not a logout URL nor a [`destructive_request`], or a `data:`/`blob:`
/// URL (which never reaches the network). Everything else is failed.
pub fn guard_allows(scope: &Scope, method: &str, url: &str) -> bool {
    let scheme = url
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    match scheme.as_str() {
        "data" | "blob" => true,
        "http" | "https" => {
            scope.allows(url) && !is_logout_url(url) && !destructive_request(method, url)
        }
        _ => false,
    }
}

/// A request the browser must never send, whatever its target says: any DELETE, and any other
/// non-GET request to a URL that reads as destructive ([`super::page::never_follow`]). A GET
/// is left to the crawl, which never follows such a link but always loads the start URLs the
/// user gave. This is the backstop for a control that reads as harmless, such as an icon-only
/// trash button that sends `fetch(url, { method: 'DELETE' })`.
pub fn destructive_request(method: &str, url: &str) -> bool {
    method.eq_ignore_ascii_case("DELETE")
        || (!method.eq_ignore_ascii_case("GET") && super::page::never_follow(url))
}

/// Whether a request is one to record: in scope and not a logout URL.
fn recordable(scope: &Scope, url: &str) -> bool {
    scope.allows(url) && !is_logout_url(url)
}

/// A [`CapturedRequest`] from a DevTools `Request` object.
fn captured(request: &Value, kind: RequestKind) -> CapturedRequest {
    let headers = request["headers"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, value)| (name.clone(), value.as_str().unwrap_or_default().to_string()))
        .collect();
    let method = request["method"].as_str().unwrap_or("GET").to_string();
    let url = request["url"].as_str().unwrap_or_default().to_string();
    CapturedRequest {
        blocked: destructive_request(&method, &url),
        method,
        url,
        headers,
        body: request["postData"].as_str().map(str::to_string),
        kind,
    }
}

/// The request a `Network.requestWillBeSent` event records, if it is an in-scope `Document`,
/// `XHR` or `Fetch` request, with `true` when it has a body the event left out.
fn captured_from_network(params: &Value, scope: &Scope) -> Option<(CapturedRequest, bool)> {
    let kind = RequestKind::from_cdp(params["type"].as_str()?)?;
    let request = &params["request"];
    if !recordable(scope, request["url"].as_str()?) {
        return None;
    }
    let found = captured(request, kind);
    let missing = found.body.is_none() && request["hasPostData"].as_bool() == Some(true);
    Some((found, missing))
}

/// The request a `Fetch.requestPaused` event records, if it is an in-scope `Document`, `XHR` or
/// `Fetch` request.
fn captured_from_paused(params: &Value, scope: &Scope) -> Option<CapturedRequest> {
    let kind = RequestKind::from_cdp(params["resourceType"].as_str()?)?;
    let request = &params["request"];
    recordable(scope, request["url"].as_str()?).then(|| captured(request, kind))
}

/// Auto-attach to new related targets, paused until the guard has enabled `Fetch` on them.
fn auto_attach() -> Value {
    json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true })
}

/// Pause every request at the request stage.
fn pause_everything() -> Value {
    json!({ "patterns": [{ "urlPattern": "*", "requestStage": "Request" }] })
}

/// Refuses WebSocket and WebTransport connections outside the scope; see the script's header.
const SOCKET_GUARD_JS: &str = include_str!("socket_guard.js");

/// [`SOCKET_GUARD_JS`] with `scope` (and the logout words) filled in.
fn socket_guard_script(scope: &Scope) -> String {
    let settings = json!({
        "hosts": scope.hosts,
        "includeSubdomains": scope.include_subdomains,
        "excludedHosts": scope.excluded_hosts,
        "pathPrefixes": scope.path_prefixes,
        "excludedPathPrefixes": scope.excluded_path_prefixes,
        "logoutWords": LOGOUT_WORDS,
    });
    SOCKET_GUARD_JS.replace("/*SCOPE*/null", &settings.to_string())
}

/// Installs the socket guard in a target before its own scripts run: in every new document of a
/// page or frame (and the current one), or, for a worker that is still paused, in its global
/// scope.
async fn guard_sockets(
    cdp: &CdpHandle,
    session: &str,
    kind: &str,
    script: &str,
) -> Result<(), String> {
    let on = Some(session);
    if kind.ends_with("worker") {
        let reply = cdp
            .call(on, "Runtime.evaluate", json!({ "expression": script }))
            .await?;
        if let Some(details) = reply.get("exceptionDetails") {
            return Err(format!("the socket guard failed: {details}"));
        }
    } else {
        cdp.call(
            on,
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": script, "runImmediately": true }),
        )
        .await?;
    }
    Ok(())
}

/// Turns on scope enforcement for the browser: every request is paused (`Fetch.enable`) and
/// continued only when [`guard_allows`] it; the rest fail with `BlockedByClient`. While `gate`
/// is paused, allowed requests wait for it to resume (and fail once it is stopped), so a paused
/// scan's browser sends nothing.
///
/// WebSocket handshakes are not paused by `Fetch`, and `Network.setBlockedURLs` does not stop
/// them either (checked on Chromium 158), so every guarded page, frame and worker also gets
/// `socket_guard.js` before its scripts run: it makes the `WebSocket` and `WebTransport`
/// constructors refuse URLs that [`guard_allows`] would fail. That part is best effort against a
/// script set on getting around it.
///
/// Targets that appear later are attached paused (`Target.setAutoAttach` with
/// `waitForDebuggerOnStart`, on the page and on the browser) and handled by their
/// [`TargetRole`] before they run: frames in another process and other app targets get the same
/// `Fetch` guard (one the guard cannot be enabled on stays paused, so it never makes a request);
/// dedicated workers have no `Fetch` domain, but their requests are paused in their page's
/// session, so they only get the socket guard; new windows are never followed. Chromium's own targets (its UI and
/// built-in extensions) are not the app's and are left alone.
///
/// The returned task answers every paused request until the connection closes. While `Fetch`
/// is enabled every request waits for it, so abort it only when the browser is going away.
pub async fn enable_scope_guard(
    b: &DevToolsBrowser,
    scope: Scope,
    gate: PauseGate,
) -> Result<JoinHandle<()>, String> {
    // Subscribe first, so no paused request is missed.
    let events = b.cdp.events();
    let page = Some(b.page_session.as_str());
    let info = b.cdp.call(page, "Target.getTargetInfo", json!({})).await?;
    let own = info["targetInfo"]["targetId"]
        .as_str()
        .ok_or("Target.getTargetInfo returned no targetId")?
        .to_string();
    let script: Arc<str> = socket_guard_script(&scope).into();
    let guard = tokio::spawn(guard_loop(
        events,
        b.cdp.handle(),
        scope,
        gate,
        own,
        script.clone(),
    ));
    let setup = async {
        b.cdp.call(page, "Fetch.enable", pause_everything()).await?;
        guard_sockets(&b.cdp.handle(), &b.page_session, "page", &script).await?;
        b.cdp
            .call(page, "Target.setAutoAttach", auto_attach())
            .await?;
        b.cdp
            .call(None, "Target.setAutoAttach", auto_attach())
            .await
    };
    if let Err(error) = setup.await {
        let _ = b.cdp.call(page, "Fetch.disable", json!({})).await;
        guard.abort();
        return Err(format!("cannot keep the browser in scope: {error}"));
    }
    Ok(guard)
}

/// How the scope guard treats a target it was attached to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TargetRole {
    /// The crawl's own page, attached a second time by the browser-wide auto-attach: detached.
    Own,
    /// Chromium's own UI or built-in extensions, not the app: resumed if paused, and detached.
    Internal,
    /// A dedicated worker: its requests are paused in its page's session, so it gets only the
    /// socket guard, then runs.
    Worker,
    /// A page the app opened (`window.open`, `target=_blank`): it is never followed. Every
    /// request it makes is failed, and it is closed after its first one (which the [`Recorder`]
    /// records), or after [`NEW_WINDOW_LIMIT`] if it makes none.
    NewWindow,
    /// Any other app target (a frame in another process, a shared or service worker, a page
    /// that was already open): gets the `Fetch` guard and the socket guard, then runs.
    Guarded,
}

/// The role of an attached target, from its `TargetInfo` and whether it waits to be resumed.
fn target_role(info: &Value, waiting: bool, own: &str) -> TargetRole {
    let kind = info["type"].as_str().unwrap_or_default();
    let url = info["url"].as_str().unwrap_or_default();
    let scheme = url.split(':').next().unwrap_or_default();
    let app_url = url.is_empty() || matches!(scheme, "http" | "https" | "about" | "blob" | "data");
    let app_kind = matches!(
        kind,
        "page" | "iframe" | "worker" | "shared_worker" | "service_worker"
    );
    if info["targetId"].as_str() == Some(own) {
        TargetRole::Own
    } else if !app_kind || !app_url {
        TargetRole::Internal
    } else if kind == "worker" {
        TargetRole::Worker
    } else if kind == "page" && waiting {
        TargetRole::NewWindow
    } else {
        TargetRole::Guarded
    }
}

/// Answers paused requests and handles new targets. It never waits on the browser itself: every
/// command goes out on its own task, so the event queue keeps draining.
async fn guard_loop(
    mut events: Receiver<CdpEvent>,
    cdp: CdpHandle,
    scope: Scope,
    gate: PauseGate,
    own: String,
    script: Arc<str>,
) {
    // New windows, by session id, with their target id.
    let mut new_windows: HashMap<String, String> = HashMap::new();
    loop {
        let event = match events.recv().await {
            Ok(event) => event,
            Err(RecvError::Lagged(missed)) => {
                // Paused requests among the missed events cannot be recovered.
                eprintln!("scope guard: {missed} browser events were dropped");
                continue;
            }
            Err(RecvError::Closed) => return,
        };
        let params = &event.params;
        match event.method.as_str() {
            "Fetch.requestPaused" => {
                let (Some(session), Some(id)) = (event.session_id, params["requestId"].as_str())
                else {
                    continue;
                };
                let new_window = new_windows.get(&session).cloned();
                let url = params["request"]["url"].as_str().unwrap_or_default();
                let method = params["request"]["method"].as_str().unwrap_or("GET");
                let allow = new_window.is_none() && guard_allows(&scope, method, url);
                let cdp = cdp.clone();
                let id = id.to_string();
                let gate = gate.clone();
                tokio::spawn(async move {
                    // A paused scan sends nothing, the page's own requests included: they wait
                    // here until it resumes, and fail if it is stopped.
                    let allow = allow && gate.wait().await;
                    answer(&cdp, &session, &id, allow).await;
                    if let Some(target) = new_window {
                        close(&cdp, &target).await;
                    }
                });
            }
            "Target.attachedToTarget" => {
                let info = &params["targetInfo"];
                let (Some(session), Some(target)) =
                    (params["sessionId"].as_str(), info["targetId"].as_str())
                else {
                    continue;
                };
                let waiting = params["waitingForDebugger"].as_bool() == Some(true);
                let role = target_role(info, waiting, &own);
                if role == TargetRole::NewWindow {
                    new_windows.insert(session.to_string(), target.to_string());
                }
                let attached = Attached {
                    session: session.to_string(),
                    target: target.to_string(),
                    kind: info["type"].as_str().unwrap_or_default().to_string(),
                    role,
                    waiting,
                };
                tokio::spawn(handle_target(cdp.clone(), attached, script.clone()));
            }
            "Target.detachedFromTarget" => {
                if let Some(session) = params["sessionId"].as_str() {
                    new_windows.remove(session);
                }
            }
            _ => {}
        }
    }
}

/// Continues or fails one paused request.
async fn answer(cdp: &CdpHandle, session: &str, id: &str, allow: bool) {
    let (method, params) = if allow {
        ("Fetch.continueRequest", json!({ "requestId": id }))
    } else {
        (
            "Fetch.failRequest",
            json!({ "requestId": id, "errorReason": "BlockedByClient" }),
        )
    };
    if let Err(error) = cdp.call(Some(session), method, params).await {
        // The target may have gone away meanwhile; the guard keeps going.
        eprintln!("scope guard: {method} failed: {error}");
    }
}

async fn close(cdp: &CdpHandle, target: &str) {
    let _ = cdp
        .call(None, "Target.closeTarget", json!({ "targetId": target }))
        .await;
}

/// A target the guard was attached to.
struct Attached {
    session: String,
    target: String,
    /// Its `TargetInfo.type`: `page`, `iframe`, `worker`, ...
    kind: String,
    role: TargetRole,
    /// Whether it waits to be resumed.
    waiting: bool,
}

/// Sets up an attached target according to its role, then lets it run. A target the guard
/// cannot be fully installed on stays paused, so it never makes a request.
async fn handle_target(cdp: CdpHandle, t: Attached, script: Arc<str>) {
    let on = Some(t.session.as_str());
    let run = || cdp.call(on, "Runtime.runIfWaitingForDebugger", json!({}));
    let detach = || {
        cdp.call(
            None,
            "Target.detachFromTarget",
            json!({ "sessionId": t.session }),
        )
    };
    match t.role {
        TargetRole::Own => {
            let _ = detach().await;
        }
        TargetRole::Internal => {
            if t.waiting {
                let _ = run().await;
            }
            let _ = detach().await;
        }
        TargetRole::Worker => {
            // Workers it starts are attached paused too.
            let _ = cdp.call(on, "Target.setAutoAttach", auto_attach()).await;
            if let Err(error) = guard_sockets(&cdp, &t.session, &t.kind, &script).await {
                eprintln!("scope guard: cannot guard a worker, leaving it paused: {error}");
                return;
            }
            let _ = run().await;
        }
        TargetRole::NewWindow | TargetRole::Guarded => {
            let new_window = t.role == TargetRole::NewWindow;
            if !new_window {
                // Frames and workers inside it are attached paused too. Not every target type
                // has children, so a failure here is fine.
                let _ = cdp.call(on, "Target.setAutoAttach", auto_attach()).await;
            }
            let guarded = match cdp.call(on, "Fetch.enable", pause_everything()).await {
                Ok(_) => guard_sockets(&cdp, &t.session, &t.kind, &script).await,
                Err(error) => Err(error),
            };
            if let Err(error) = guarded {
                eprintln!("scope guard: cannot guard a browser target, leaving it paused: {error}");
                if new_window {
                    close(&cdp, &t.target).await;
                }
                return;
            }
            let _ = run().await;
            if new_window {
                tokio::time::sleep(NEW_WINDOW_LIMIT).await;
                close(&cdp, &t.target).await;
            }
        }
    }
}

/// What the recorder has collected.
#[derive(Default)]
struct Collected {
    /// Every shape recorded so far, drained or not.
    seen: HashSet<Shape>,
    /// Requests recorded since the last drain.
    fresh: Vec<CapturedRequest>,
}

/// Records the in-scope `Document`, `XHR` and `Fetch` requests the browser makes, merging
/// requests of the same shape (method, URL without query, parameter names); the first one seen
/// is kept. Requests of the page come from `Network.requestWillBeSent`; those of other targets
/// (a new window's first request, frames in another process) from the scope guard's
/// `Fetch.requestPaused`, so they are seen only while the guard is on. Requests of the page's
/// dedicated workers are guarded but not recorded: the page's `Network` domain does not report
/// them. Stops when dropped.
pub struct Recorder {
    collected: Arc<Mutex<Collected>>,
    task: Option<JoinHandle<()>>,
}

impl Recorder {
    /// Starts recording; must be called on a tokio runtime.
    pub fn start(b: &DevToolsBrowser, scope: Scope) -> Recorder {
        let collected = Arc::new(Mutex::new(Collected::default()));
        let task = tokio::spawn(record_loop(
            b.cdp.events(),
            b.cdp.handle(),
            b.page_session.clone(),
            scope,
            collected.clone(),
        ));
        Recorder {
            collected,
            task: Some(task),
        }
    }

    /// The requests recorded since the last drain, in the order they were made.
    pub fn drain(&self) -> Vec<CapturedRequest> {
        std::mem::take(&mut self.collected.lock().unwrap().fresh)
    }

    fn record(collected: &Mutex<Collected>, request: CapturedRequest) {
        let shape = request.shape();
        let mut collected = collected.lock().unwrap();
        if collected.seen.insert(shape) {
            collected.fresh.push(request);
        }
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn record_loop(
    mut events: Receiver<CdpEvent>,
    cdp: CdpHandle,
    page: String,
    scope: Scope,
    collected: Arc<Mutex<Collected>>,
) {
    loop {
        let event = match events.recv().await {
            Ok(event) => event,
            Err(RecvError::Lagged(_)) => continue, // those requests are not recorded
            Err(RecvError::Closed) => return,
        };
        let from_page = event.session_id.as_deref() == Some(page.as_str());
        match event.method.as_str() {
            "Network.requestWillBeSent" if from_page => {
                let Some((mut request, missing)) = captured_from_network(&event.params, &scope)
                else {
                    continue;
                };
                match event.params["requestId"].as_str() {
                    Some(id) if missing => {
                        // The body was too large for the event: ask for it, best effort.
                        let (cdp, page, collected) = (cdp.clone(), page.clone(), collected.clone());
                        let id = id.to_string();
                        tokio::spawn(async move {
                            if let Ok(reply) = cdp
                                .call(
                                    Some(&page),
                                    "Network.getRequestPostData",
                                    json!({ "requestId": id }),
                                )
                                .await
                            {
                                request.body = reply["postData"].as_str().map(str::to_string);
                            }
                            Recorder::record(&collected, request);
                        });
                    }
                    _ => Recorder::record(&collected, request),
                }
            }
            "Fetch.requestPaused" if !from_page && event.session_id.is_some() => {
                if let Some(request) = captured_from_paused(&event.params, &scope) {
                    Recorder::record(&collected, request);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request(method: &str, url: &str, content_type: &str, body: Option<&str>) -> CapturedRequest {
        CapturedRequest {
            method: method.into(),
            url: url.into(),
            headers: if content_type.is_empty() {
                Vec::new()
            } else {
                vec![("Content-Type".into(), content_type.into())]
            },
            body: body.map(str::to_string),
            kind: RequestKind::Fetch,
            blocked: false,
        }
    }

    #[test]
    fn recorder_merges_same_shape_requests() {
        let collected = Mutex::new(Collected::default());
        let record = |r| Recorder::record(&collected, r);
        record(request("GET", "http://a.test/s?q=1", "", None));
        record(request("GET", "http://a.test/s?q=2#x", "", None)); // same shape
        record(request("GET", "http://a.test/s?page=1&q=1", "", None));
        record(request("GET", "http://a.test/s?q=1&page=2&q=3", "", None)); // same names
        record(request(
            "POST",
            "http://a.test/s",
            "",
            Some(r#"{"q":"a","n":1}"#),
        ));
        record(request(
            "POST",
            "http://a.test/s",
            "",
            Some(r#"{"n":2,"q":"b"}"#),
        )); // same keys
        record(request(
            "POST",
            "http://a.test/s",
            "application/x-www-form-urlencoded",
            Some("q=a&n=1"),
        )); // same names as the JSON body
        record(request("POST", "http://a.test/s", "", Some(r#"{"q":"a"}"#)));
        record(request("PUT", "http://a.test/s", "", Some(r#"{"q":"a"}"#)));
        record(request("GET", "http://b.test/s?q=1", "", None)); // another host
        let first = {
            let mut c = collected.lock().unwrap();
            std::mem::take(&mut c.fresh)
        };
        let shapes: Vec<(&str, &str)> = first
            .iter()
            .map(|r| (r.method.as_str(), r.url.as_str()))
            .collect();
        assert_eq!(
            shapes,
            vec![
                ("GET", "http://a.test/s?q=1"),
                ("GET", "http://a.test/s?page=1&q=1"),
                ("POST", "http://a.test/s"),
                ("POST", "http://a.test/s"),
                ("PUT", "http://a.test/s"),
                ("GET", "http://b.test/s?q=1"),
            ]
        );
        // The first one seen wins.
        assert_eq!(first[2].body.as_deref(), Some(r#"{"q":"a","n":1}"#));
        // Draining clears, and a shape already seen stays merged after a drain.
        record(request("GET", "http://a.test/s?q=9", "", None));
        record(request("GET", "http://a.test/t", "", None));
        let second = std::mem::take(&mut collected.lock().unwrap().fresh);
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].url, "http://a.test/t");
    }

    #[test]
    fn json_members_are_raw_and_in_order() {
        let body = r#" { "z" : "a\"b" , "a":{"k":[1,"]}"]},"n":-2.50e1,"t":true,"uA":null } "#;
        assert_eq!(
            json_object_members(body).unwrap(),
            vec![
                ("z".to_string(), r#""a\"b""#.to_string()),
                ("a".to_string(), r#"{"k":[1,"]}"]}"#.to_string()),
                ("n".to_string(), "-2.50e1".to_string()),
                ("t".to_string(), "true".to_string()),
                ("uA".to_string(), "null".to_string()),
            ]
        );
        assert_eq!(json_object_members("{}").unwrap(), Vec::new());
        for not_an_object in ["[1]", "\"s\"", "{", "{\"a\":}", "q=1", ""] {
            assert!(
                json_object_members(not_an_object).is_none(),
                "{not_an_object}"
            );
        }
    }

    #[test]
    fn body_fields_follow_the_content_type() {
        let form = request(
            "POST",
            "http://a.test/p?x=1&y=a%20b",
            "application/x-www-form-urlencoded; charset=UTF-8",
            Some("a=1+2&b=%3Cx%3E&c"),
        );
        assert_eq!(
            form.header("content-type").unwrap(),
            "application/x-www-form-urlencoded; charset=UTF-8"
        );
        assert_eq!(
            form.form_fields().unwrap(),
            vec![
                ("a".to_string(), "1 2".to_string()),
                ("b".to_string(), "<x>".to_string()),
                ("c".to_string(), String::new()),
            ]
        );
        assert!(form.json_members().is_none());
        assert_eq!(
            form.query_pairs(),
            vec![
                ("x".to_string(), "1".to_string()),
                ("y".to_string(), "a b".to_string())
            ]
        );
        // fetch() sends a string body as text/plain: JSON is recognised by its shape.
        let json = request(
            "POST",
            "http://a.test/api",
            "text/plain;charset=UTF-8",
            Some(r#"{"q":"x"}"#),
        );
        assert_eq!(
            json.json_members().unwrap(),
            vec![("q".to_string(), r#""x""#.to_string())]
        );
        assert!(json.form_fields().is_none());
        let text = request("POST", "http://a.test/api", "text/plain", Some("a=1"));
        assert!(text.form_fields().is_none() && text.json_members().is_none());
    }

    #[test]
    fn the_guard_keeps_requests_in_scope() {
        let scope = Scope {
            excluded_path_prefixes: vec!["/admin".into()],
            ..Scope::for_host("127.0.0.1")
        };
        for allowed in [
            "http://127.0.0.1:8080/",
            "https://127.0.0.1/app?x=1",
            "data:text/plain,hi",
            "blob:http://127.0.0.1:8080/7f0c",
        ] {
            assert!(guard_allows(&scope, "GET", allowed), "{allowed}");
        }
        // Destructive requests: any DELETE, and any other non-GET to a URL that reads as
        // destructive. A GET is the crawl's business (a start URL such as /checkout/ must load).
        for (method, url, allowed) in [
            ("DELETE", "http://127.0.0.1/items/7", false),
            ("delete", "http://127.0.0.1/api/things?id=1", false),
            ("POST", "http://127.0.0.1/account/delete?id=7", false),
            ("PUT", "http://127.0.0.1/cart/checkout", false),
            ("GET", "http://127.0.0.1/account/delete?id=7", true),
            ("GET", "http://127.0.0.1/checkout/", true),
            ("POST", "http://127.0.0.1/api/search", true),
            ("PUT", "http://127.0.0.1/api/profile", true),
        ] {
            assert_eq!(guard_allows(&scope, method, url), allowed, "{method} {url}");
        }
        for blocked in [
            "http://localhost:8080/",
            "http://evil.test/",
            "http://127.0.0.1:8080/logout",
            "http://127.0.0.1/account?action=sign-out",
            "http://127.0.0.1/admin/users",
            "file:///etc/passwd",
            "ftp://127.0.0.1/",
            "chrome://settings",
            "",
        ] {
            assert!(!guard_allows(&scope, "GET", blocked), "{blocked}");
        }
    }

    #[test]
    fn requests_the_guard_fails_are_recorded_as_blocked() {
        let scope = Scope::for_host("a.test");
        let event = |method: &str, url: &str| {
            json!({
                "requestId": "1",
                "type": "Fetch",
                "request": { "url": url, "method": method, "headers": {} },
            })
        };
        let (delete, _) =
            captured_from_network(&event("DELETE", "http://a.test/items/7"), &scope).unwrap();
        assert!(delete.blocked);
        let (post, _) =
            captured_from_network(&event("POST", "http://a.test/account/remove"), &scope).unwrap();
        assert!(post.blocked);
        let (search, _) =
            captured_from_network(&event("POST", "http://a.test/api/search"), &scope).unwrap();
        assert!(!search.blocked);
    }

    #[test]
    fn the_socket_guard_carries_the_scope() {
        let scope = Scope {
            excluded_hosts: vec![".cdn.test".into()],
            path_prefixes: vec!["/app".into()],
            excluded_path_prefixes: vec!["/app/admin".into()],
            ..Scope::for_host("a.test")
        };
        let script = socket_guard_script(&scope);
        assert!(!script.contains("/*SCOPE*/"), "placeholder left in the script");
        let line = script
            .lines()
            .find(|line| line.contains("const scope = "))
            .unwrap();
        let settings: Value = serde_json::from_str(
            line.trim()
                .trim_start_matches("const scope = ")
                .trim_end_matches(';'),
        )
        .unwrap();
        assert_eq!(settings["hosts"], json!(["a.test"]));
        assert_eq!(settings["includeSubdomains"], json!(true));
        assert_eq!(settings["excludedHosts"], json!([".cdn.test"]));
        assert_eq!(settings["pathPrefixes"], json!(["/app"]));
        assert_eq!(settings["excludedPathPrefixes"], json!(["/app/admin"]));
        assert_eq!(settings["logoutWords"], json!(LOGOUT_WORDS));
    }

    #[test]
    fn attached_targets_get_a_role() {
        let role = |kind: &str, url: &str, id: &str, waiting: bool| {
            target_role(
                &json!({ "type": kind, "url": url, "targetId": id }),
                waiting,
                "OWN",
            )
        };
        use TargetRole::*;
        assert_eq!(role("page", "http://a.test/", "OWN", false), Own);
        // The kinds the browser-wide auto-attach reports in headless Chromium.
        assert_eq!(role("page", "about:blank", "T1", false), Guarded);
        assert_eq!(
            role(
                "browser_ui",
                "chrome://omnibox-popup.top-chrome/",
                "T2",
                false
            ),
            Internal
        );
        assert_eq!(
            role(
                "service_worker",
                "chrome-extension://abc/background.js",
                "T3",
                false
            ),
            Internal
        );
        assert_eq!(role("page", "chrome://newtab/", "T4", true), Internal);
        assert_eq!(role("other", "", "T5", true), Internal);
        // What the app starts.
        assert_eq!(role("page", "", "T6", true), NewWindow);
        assert_eq!(role("page", "http://a.test/next", "T7", true), NewWindow);
        assert_eq!(
            role("worker", "blob:http://a.test/7f0c", "T8", true),
            Worker
        );
        assert_eq!(role("iframe", "https://b.test/frame", "T9", true), Guarded);
        assert_eq!(
            role("service_worker", "http://a.test/sw.js", "T10", true),
            Guarded
        );
        assert_eq!(
            role("shared_worker", "http://a.test/shared.js", "T11", true),
            Guarded
        );
    }

    #[test]
    fn only_in_scope_documents_xhr_and_fetch_are_captured() {
        let scope = Scope::for_host("a.test");
        let event = |kind: &str, url: &str, extra: Value| {
            let mut request = json!({
                "url": url,
                "method": "POST",
                "headers": { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" },
            });
            for (key, value) in extra.as_object().unwrap() {
                request[key] = value.clone();
            }
            json!({ "requestId": "1", "type": kind, "request": request })
        };
        let (xhr, missing) = captured_from_network(
            &event(
                "XHR",
                "http://a.test/api",
                json!({ "postData": "{\"q\":1}", "hasPostData": true }),
            ),
            &scope,
        )
        .unwrap();
        assert!(!missing);
        assert_eq!(xhr.kind, RequestKind::Xhr);
        assert_eq!(xhr.method, "POST");
        assert_eq!(xhr.body.as_deref(), Some("{\"q\":1}"));
        assert_eq!(xhr.header("x-requested-with"), Some("XMLHttpRequest"));
        let (fetch, missing) = captured_from_network(
            &event("Fetch", "http://a.test/api", json!({ "hasPostData": true })),
            &scope,
        )
        .unwrap();
        assert!(missing, "the body must be fetched");
        assert_eq!((fetch.kind, fetch.body), (RequestKind::Fetch, None));
        let (document, _) =
            captured_from_network(&event("Document", "http://a.test/", json!({})), &scope).unwrap();
        assert_eq!(document.kind, RequestKind::Document);
        for (kind, url) in [
            ("Image", "http://a.test/a.png"),
            ("Script", "http://a.test/a.js"),
            ("XHR", "http://b.test/api"),
            ("Fetch", "http://a.test/logout"),
            ("Document", "data:text/html,hi"),
        ] {
            assert!(
                captured_from_network(&event(kind, url, json!({})), &scope).is_none(),
                "{kind} {url}"
            );
        }
    }
}
