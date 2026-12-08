//! The JavaScript crawl's page driver against a real headless Chromium and a fixture SPA on
//! loopback. Gated like the other browser tests: set `GULPSUITE_TEST_CHROMIUM` and run with
//! `--include-ignored`.

use gulpsuite::browser::{BrowserInstall, DevToolsBrowser, LaunchConfig};
use gulpsuite::proxy::Proxy;
use gulpsuite::scanner::crawler::injection_points_for_request;
use gulpsuite::scanner::js_crawl::capture::{self, RequestKind};
use gulpsuite::scanner::js_crawl::page::{self, Snapshot};
use gulpsuite::scanner::profile::InsertionKind;
use gulpsuite::scanner::Scope;
use serde_json::json;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SPA: &str = r##"<!doctype html><html><head><title>spa</title></head><body>
<div id="app"></div>
<script>
// A form-associated custom element that looks like a text field, as some UI kits make them.
customElements.define('gulp-field', class extends HTMLElement {
  static formAssociated = true;
  constructor() { super(); this.attachInternals(); }
  get name() { return this.getAttribute('name'); }
  get type() { return 'text'; }
});
const app = document.getElementById('app');
app.innerHTML = `
  <nav><a href="/js-link">JS link</a> <a href="#top">Top</a></nav>
  <button id="more">Load more</button>
  <button id="deleteAccount">Delete account</button>
  <span role="button" aria-label="Sign out">bye</span>
  <form id="search" action="/submit" method="get">
    <input name="q">
    <input type="email" name="email">
    <input type="number" name="n">
    <select name="s"><option value="first">First</option><option value="second">Second</option></select>
    <input type="checkbox" name="c" value="ticked">
    <object name="o"></object>
    <gulp-field name="custom"></gulp-field>
    <button type="submit">Go</button>
  </form>`;
document.getElementById('more').addEventListener('click', () => {
  const done = document.createElement('a');
  done.id = 'done';
  done.href = '/done';
  done.textContent = 'Done';
  document.body.appendChild(done);
});
</script></body></html>"##;

const POLLING: &str = r#"<!doctype html><html><body>polling
<script>setInterval(() => fetch('/poll?' + Date.now()), 200);</script>
</body></html>"#;

/// Tries to leave the scope (`localhost:<other>`, where `other` comes from the query) by a
/// link, by scripts and by a new window.
const SCOPE: &str = r#"<!doctype html><html><body>
<a id="away" href="/">Away</a>
<button id="script">Script</button>
<button id="window">Window</button>
<script>
const target = 'http://localhost:' + new URLSearchParams(location.search).get('other') + '/';
document.getElementById('away').href = target + 'link';
document.getElementById('script').addEventListener('click', () => {
  fetch(target + 'fetch').catch(() => {});
  new Image().src = target + 'image';
  // A WebSocket handshake is not a request the Fetch domain pauses.
  const ws = target.replace(/^http/, 'ws');
  try { new WebSocket(ws + 'ws'); } catch (e) {}
  // A worker is attached as its own target; it runs, and is guarded too.
  const code = `fetch('${location.origin}/worker-ok'); fetch('${target}worker').catch(() => {});
    try { new WebSocket('${ws}worker-ws'); } catch (e) {}`;
  new Worker(URL.createObjectURL(new Blob([code], { type: 'text/javascript' })));
});
document.getElementById('window').addEventListener('click', () => window.open(target + 'window'));
</script></body></html>"#;

const LOGOUT: &str = r#"<!doctype html><html><body>
<button id="ping">Ping</button>
<a id="bye" href="/user/logout?next=/">bye</a>
<script>
document.getElementById('ping').addEventListener('click', () => {
  fetch('/logout', { method: 'POST' }).catch(() => {});
  fetch('/still-here');
});
</script></body></html>"#;

const API: &str = r#"<!doctype html><html><body>
<button id="search">Search</button>
<script>
document.getElementById('search').addEventListener('click', () =>
  fetch('/api/search', { method: 'POST', body: JSON.stringify({ q: 'x', page: 1 }) }));
</script></body></html>"#;

const POPUP: &str = r#"<!doctype html><html><body>
<button id="open">Open</button>
<script>
document.getElementById('open').addEventListener('click', () => window.open('/popup-target?from=button'));
</script></body></html>"#;

/// Serves the fixture pages and records every request target it sees.
async fn fixture() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&head);
                let target = head.split_whitespace().nth(1).unwrap_or_default();
                // The proxy may forward the absolute form; keep only path and query.
                let target = match target.split_once("://") {
                    Some((_, rest)) => rest.find('/').map_or("/", |at| &rest[at..]),
                    None => target,
                }
                .to_string();
                log.lock().unwrap().push(target.clone());
                let body = match target.split('?').next().unwrap_or_default() {
                    "/spa" => SPA,
                    "/polling" => POLLING,
                    "/scope" => SCOPE,
                    "/session-page" => LOGOUT,
                    "/api-page" => API,
                    "/popup-page" => POPUP,
                    _ => "<!doctype html><html><body>ok</body></html>",
                };
                let _ = stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    (port, seen)
}

struct Harness {
    browser: Option<DevToolsBrowser>,
    proxy: Proxy,
    origin: u16,
    seen: Arc<Mutex<Vec<String>>>,
    root: PathBuf,
}

impl Harness {
    async fn start(name: &str) -> Harness {
        let executable = PathBuf::from(
            std::env::var("GULPSUITE_TEST_CHROMIUM").expect("set GULPSUITE_TEST_CHROMIUM"),
        );
        assert!(executable.is_absolute() && executable.is_file());
        let install = BrowserInstall {
            executable,
            revision: "test".into(),
        };
        let (origin, seen) = fixture().await;
        let (proxy, _) = Proxy::new();
        proxy.set_intercept(false);
        let proxy_port = proxy.ensure_started(0).await.unwrap();
        let root = std::env::temp_dir().join(format!(
            "gulp-js-crawl-e2e-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let config = LaunchConfig {
            proxy_port,
            ca_spki: proxy.browser_ca_pin().unwrap(),
            profile_dir: root.join("profile"),
            target: "about:blank".into(),
            dom_invader: false,
            dom_invader_canary: String::new(),
        };
        let browser = install
            .launch_devtools(config)
            .await
            .expect("launch DevTools browser");
        Harness {
            browser: Some(browser),
            proxy,
            origin,
            seen,
            root,
        }
    }

    fn browser(&self) -> &DevToolsBrowser {
        self.browser.as_ref().unwrap()
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.origin)
    }

    async fn navigate(&self, path: &str) {
        let b = self.browser();
        b.cdp
            .call(
                Some(&b.page_session),
                "Page.navigate",
                json!({ "url": self.url(path) }),
            )
            .await
            .expect("navigate");
    }

    /// Navigates and waits for the page to settle, which a quiet page does.
    async fn open(&self, path: &str) {
        self.navigate(path).await;
        assert!(page::settle(self.browser()).await, "{path} never settled");
    }

    async fn finish(mut self) {
        let browser = self.browser.take();
        // Dropping the browser reaps Chromium and removes its profile; keep that off the runtime.
        tokio::task::spawn_blocking(move || drop(browser))
            .await
            .unwrap();
        self.proxy.stop().await;
        assert!(self.root.starts_with(std::env::temp_dir()));
        let _ = std::fs::remove_dir_all(&self.root); // only this test's own folder
    }
}

fn label_of<'a>(snapshot: &'a Snapshot, label: &str) -> Option<&'a page::Clickable> {
    snapshot.clickables.iter().find(|c| c.label == label)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn snapshot_sees_links_buttons_and_forms_rendered_by_js() {
    let h = Harness::start("snapshot").await;
    h.open("/spa").await;
    let snapshot = page::snapshot(h.browser()).await.expect("snapshot");
    assert_eq!(snapshot.url, h.url("/spa"));
    assert!(
        snapshot.links.contains(&h.url("/js-link")),
        "links: {:?}",
        snapshot.links
    );
    let more = label_of(&snapshot, "Load more").expect("the Load more button");
    assert!(more.x > 0.0 && more.y > 0.0, "{more:?}");
    // Destructive and logout controls are never offered.
    assert!(
        label_of(&snapshot, "Delete account").is_none(),
        "{snapshot:?}"
    );
    assert!(
        !snapshot
            .clickables
            .iter()
            .any(|c| c.label.contains("Sign out") || c.label == "bye"),
        "{snapshot:?}"
    );
    // A form's own submit button is the form's business, not a click.
    assert!(label_of(&snapshot, "Go").is_none(), "{snapshot:?}");
    let form = snapshot.forms.first().expect("the search form");
    assert_eq!(form.action, h.url("/submit"));
    for field in [
        ("q", "text"),
        ("email", "email"),
        ("n", "number"),
        ("s", "select-one"),
        ("c", "checkbox"),
    ] {
        assert!(
            form.fields
                .contains(&(field.0.to_string(), field.1.to_string())),
            "{field:?} in {:?}",
            form.fields
        );
    }
    assert_ne!(snapshot.fingerprint, 0);
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn click_triggers_the_handler() {
    let h = Harness::start("click").await;
    h.open("/spa").await;
    let before = page::snapshot(h.browser()).await.expect("snapshot");
    assert!(!before.links.contains(&h.url("/done")));
    let more = label_of(&before, "Load more")
        .expect("the Load more button")
        .clone();
    page::click(h.browser(), &more).await.expect("click");
    let after = page::snapshot(h.browser()).await.expect("snapshot");
    assert!(
        after.links.contains(&h.url("/done")),
        "links after click: {:?}",
        after.links
    );
    assert_ne!(before.fingerprint, after.fingerprint);
    // A selector that no longer resolves is an error, not a click somewhere else.
    let gone = page::Clickable {
        selector: "#no-such-element".into(),
        ..more
    };
    assert!(page::click(h.browser(), &gone).await.is_err());
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn fill_and_submit_sends_safe_values() {
    let h = Harness::start("fill").await;
    h.open("/spa").await;
    let snapshot = page::snapshot(h.browser()).await.expect("snapshot");
    let form = snapshot.forms.first().expect("the search form").clone();
    page::fill_and_submit(h.browser(), &form)
        .await
        .expect("fill and submit");
    let submitted = h
        .seen
        .lock()
        .unwrap()
        .iter()
        .find(|target| target.starts_with("/submit?"))
        .cloned()
        .expect("the form was submitted");
    for pair in [
        "q=gulp",
        "email=test%40example.com",
        "n=1",
        "s=first",
        "c=ticked",
    ] {
        assert!(
            submitted.split(['?', '&']).any(|p| p == pair),
            "{pair} in {submitted}"
        );
    }
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn settle_gives_up_on_endless_polling() {
    let h = Harness::start("polling").await;
    h.navigate("/polling").await;
    let started = Instant::now();
    let settled = page::settle(h.browser()).await;
    let took = started.elapsed();
    assert!(!settled, "settled despite endless polling");
    assert!(took <= Duration::from_secs(11), "took {took:?}");
    assert!(took >= Duration::from_secs(9), "gave up early: {took:?}");
    h.finish().await;
}

/// A listener that only counts the connections it accepts.
async fn counting_listener() -> (u16, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (port, accepted)
}

fn by_selector(selector: &str) -> page::Clickable {
    page::Clickable {
        selector: selector.into(),
        label: selector.into(),
        ..Default::default()
    }
}

/// The scope a crawl of the fixture gets: its host, whatever the port.
fn fixture_scope() -> Scope {
    Scope::for_host("127.0.0.1")
}

/// The ids of the browser's page targets.
async fn page_targets(b: &DevToolsBrowser) -> Vec<String> {
    let targets = b
        .cdp
        .call(None, "Target.getTargets", json!({}))
        .await
        .expect("Target.getTargets");
    targets["targetInfos"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["type"] == "page")
        .map(|t| t["targetId"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn out_of_scope_navigation_is_blocked() {
    let h = Harness::start("scope").await;
    let (other, accepted) = counting_listener().await;
    // A WebSocket goes to the proxy as `CONNECT localhost:<other>`; passing that host through
    // untouched lets the listener see the attempt, which TLS interception would otherwise hide.
    h.proxy.set_tls_passthrough(vec!["localhost".into()], false);
    let _guard = capture::enable_scope_guard(h.browser(), fixture_scope())
        .await
        .expect("scope guard");
    h.open(&format!("/scope?other={other}")).await;
    for control in ["#script", "#window", "#away"] {
        page::click(h.browser(), &by_selector(control))
            .await
            .expect(control);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let seen = h.seen.lock().unwrap().clone();
    assert!(
        seen.iter().any(|t| t.starts_with("/scope?")),
        "the in-scope page must still load: {seen:?}"
    );
    assert!(
        seen.iter().any(|t| t == "/worker-ok"),
        "the worker must still run: {seen:?}"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "the out-of-scope host was contacted"
    );
    // The socket guard refuses out-of-scope and logout WebSockets and leaves in-scope ones be.
    h.open(&format!("/scope?other={other}")).await;
    let b = h.browser();
    for (url, refused) in [
        (format!("ws://localhost:{other}/ws"), true),
        (format!("ws://127.0.0.1:{}/logout", h.origin), true),
        (format!("ws://127.0.0.1:{}/live", h.origin), false),
        ("/relative-live".to_string(), false),
    ] {
        let expression = format!(
            "(() => {{ try {{ new WebSocket({}).close(); return 'made'; }} catch (e) {{ return e.name; }} }})()",
            json!(url)
        );
        let reply = b
            .cdp
            .call(
                Some(&b.page_session),
                "Runtime.evaluate",
                json!({ "expression": expression, "returnByValue": true }),
            )
            .await
            .expect("evaluate");
        let expected = if refused { "SecurityError" } else { "made" };
        assert_eq!(reply["result"]["value"], expected, "{url}");
    }
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn logout_request_is_blocked() {
    let h = Harness::start("logout").await;
    let _guard = capture::enable_scope_guard(h.browser(), fixture_scope())
        .await
        .expect("scope guard");
    h.open("/session-page").await;
    page::click(h.browser(), &by_selector("#ping"))
        .await
        .expect("ping");
    page::click(h.browser(), &by_selector("#bye"))
        .await
        .expect("bye");
    let seen = h.seen.lock().unwrap().clone();
    assert!(seen.iter().any(|t| t == "/still-here"), "{seen:?}");
    assert!(
        !seen.iter().any(|t| t.contains("logout")),
        "a logout URL was requested: {seen:?}"
    );
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn xhr_json_call_is_captured() {
    let h = Harness::start("capture").await;
    let _guard = capture::enable_scope_guard(h.browser(), fixture_scope())
        .await
        .expect("scope guard");
    let recorder = capture::Recorder::start(h.browser(), fixture_scope());
    h.open("/api-page").await;
    for _ in 0..2 {
        page::click(h.browser(), &by_selector("#search"))
            .await
            .expect("search");
    }
    let captured = recorder.drain();
    let documents: Vec<&str> = captured
        .iter()
        .filter(|r| r.kind == RequestKind::Document)
        .map(|r| r.url.as_str())
        .collect();
    assert_eq!(documents, vec![h.url("/api-page")], "{captured:?}");
    let calls: Vec<&capture::CapturedRequest> = captured
        .iter()
        .filter(|r| r.kind != RequestKind::Document)
        .collect();
    assert_eq!(
        calls.len(),
        1,
        "two clicks, one request shape: {captured:?}"
    );
    let call = calls[0];
    assert_eq!(call.kind, RequestKind::Fetch);
    assert_eq!(call.method, "POST");
    assert_eq!(call.url, h.url("/api/search"));
    let body = call.body.as_deref().expect("the request body");
    assert!(body.contains(r#""q":"x""#), "{body}");
    let points = injection_points_for_request(call, &[InsertionKind::Json].into());
    let q = points
        .iter()
        .find(|p| p.name == "q")
        .expect("a JSON point for q");
    assert_eq!(q.siblings, vec![("page".to_string(), "1".to_string())]);
    assert!(recorder.drain().is_empty(), "drain clears");
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn new_window_click_is_recorded_not_followed() {
    let h = Harness::start("popup").await;
    let _guard = capture::enable_scope_guard(h.browser(), fixture_scope())
        .await
        .expect("scope guard");
    let recorder = capture::Recorder::start(h.browser(), fixture_scope());
    h.open("/popup-page").await;
    // Headless Chromium keeps a blank tab of its own next to ours.
    let ours = page_targets(h.browser()).await;
    page::click(h.browser(), &by_selector("#open"))
        .await
        .expect("open");
    let wanted = h.url("/popup-target?from=button");
    let mut captured = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        captured.extend(recorder.drain());
        if captured.iter().any(|r| r.url == wanted) && page_targets(h.browser()).await == ours {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let popup = captured
        .iter()
        .find(|r| r.url == wanted)
        .unwrap_or_else(|| panic!("the new window's URL was not recorded: {captured:?}"));
    assert_eq!(
        (popup.kind, popup.method.as_str()),
        (RequestKind::Document, "GET")
    );
    assert_eq!(
        page_targets(h.browser()).await,
        ours,
        "the new window was not closed"
    );
    let seen = h.seen.lock().unwrap().clone();
    assert!(
        !seen.iter().any(|t| t.starts_with("/popup-target")),
        "the new window was followed: {seen:?}"
    );
    let snapshot = page::snapshot(h.browser()).await.expect("snapshot");
    assert_eq!(snapshot.url, h.url("/popup-page"));
    h.finish().await;
}
