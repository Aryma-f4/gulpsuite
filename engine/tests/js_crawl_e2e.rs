//! The JavaScript crawl's page driver against a real headless Chromium and a fixture SPA on
//! loopback. Gated like the other browser tests: set `GULPSUITE_TEST_CHROMIUM` and run with
//! `--include-ignored`.

use gulpsuite::browser::{BrowserInstall, DevToolsBrowser, LaunchConfig};
use gulpsuite::proxy::Proxy;
use gulpsuite::scanner::crawler::injection_points_for_request;
use gulpsuite::scanner::js_crawl::capture::{self, RequestKind};
use gulpsuite::scanner::js_crawl::page::{self, Snapshot};
use gulpsuite::scanner::js_crawl::{crawl_page, js_crawl, JsCoverage};
use gulpsuite::scanner::pause::PauseGate;
use gulpsuite::scanner::profile::{InsertionKind, ScanProfile, Tier};
use gulpsuite::scanner::session::{LoginMethod, ScanSession};
use gulpsuite::scanner::Scope;
use gulpsuite::ui::panels::scanner::{run_scan, CrawlItem, FoundBy, ScanJob, ScanUpdate};
use serde_json::json;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod common;
use common::login_fixture::start_login_origin;

/// The browser tests in this file run one at a time: several headless Chromiums at once slow
/// each other down enough to push settle timings out of their windows on CI.
static BROWSER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const XSS: &str = "Cross-site scripting (reflected)";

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

/// Polls like [`POLLING`], and has a control to click, so the crawl comes back to the page.
const POLLING_APP: &str = r#"<!doctype html><html><body>polling
<button id="next">Next</button>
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

/// A single-page app with a hash router. `#/search` renders a search box whose button posts JSON
/// to `/api/search`; the same view has controls that must never be used (delete, unsubscribe, a
/// form that removes the account), and the nav has a logout link.
const HASH_APP: &str = r##"<!doctype html><html><head><title>app</title></head><body>
<nav id="nav"><a href="#/">Home</a> <a href="#/search">Search</a> <a href="/logout">Log out</a>
<a href="/account/delete?id=7">Close account</a></nav>
<div id="view"></div>
<script>
// `?other=<port>` adds a link to another host, which is out of the scan's scope.
const other = new URLSearchParams(location.search).get('other');
if (other) {
  document.getElementById('nav').insertAdjacentHTML('beforeend',
    ` <a href="http://localhost:${other}/away">Partner</a>`);
}
function render() {
  const route = location.hash.slice(1) || '/';
  const view = document.getElementById('view');
  if (route === '/search') {
    view.innerHTML = `
      <input id="q" value="shoes">
      <button id="go">Find</button>
      <button id="wipe">Delete everything</button>
      <button id="unsub">Unsubscribe</button>
      <form id="remove" action="/account/remove" method="post"><input name="id" value="7"></form>
      <div id="out"></div>`;
    document.getElementById('go').addEventListener('click', () =>
      fetch('/api/search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ q: document.getElementById('q').value, page: 1 }),
      }).then((r) => r.text()).then((t) => { document.getElementById('out').textContent = t; }));
    document.getElementById('wipe').addEventListener('click', () => fetch('/api/delete', { method: 'POST' }));
    document.getElementById('unsub').addEventListener('click', () => fetch('/api/unsubscribe', { method: 'POST' }));
  } else {
    view.innerHTML = '<p>home</p>';
  }
}
addEventListener('hashchange', render);
render();
</script></body></html>"##;

/// Links to three pages; the test kills the browser when the crawl asks for the second.
const DISCONNECT: &str = r#"<!doctype html><html><body>
<a href="/first">First</a> <a href="/kill-me">Kill</a> <a href="/never">Never</a>
</body></html>"#;

/// A server-rendered page with one link, for the HTTP crawl.
const PLAIN: &str = r#"<!doctype html><html><body><a href="/plain-next">Next</a></body></html>"#;

/// Forms whose action reads as harmless but which destroy data or spend money: a Rails
/// `button_to "Delete"` (a POST carrying `_method=delete`), submit controls labelled
/// "Deactivate account", "Pay now" and "Remove" (the last one outside its form, tied to it by
/// `form=`), and a `_method=patch` update. Only the search form is safe to submit.
const FORMS: &str = r#"<!doctype html><html><body>
<form class="button_to" method="post" action="/items/5"><input type="hidden" name="_method" value="delete"><button type="submit">Delete</button><input type="hidden" name="authenticity_token" value="t0k3n"></form>
<form method="post" action="/profile"><input name="nick"><button>Deactivate account</button></form>
<form method="post" action="/cart"><input name="qty"><input type="submit" value="Pay now"></form>
<form method="post" action="/widgets/3"><input type="hidden" name="_method" value="patch"><input name="title"><button>Save</button></form>
<form id="far" method="post" action="/orders/9"><input name="note"></form>
<button form="far" type="submit">Remove</button>
<form method="get" action="/find"><input name="q"><button>Find</button></form>
</body></html>"#;

/// The endpoints behind [`FORMS`]' destructive forms.
const FORM_TARGETS: [&str; 5] = ["/items/5", "/profile", "/cart", "/widgets/3", "/orders/9"];

/// Icon-only buttons, whose labels say nothing: one deletes with `fetch(…, {method:'DELETE'})`,
/// the other posts to a URL that reads as destructive.
const TRASH: &str = r#"<!doctype html><html><body>
<button id="trash" class="btn"><i class="fa-x"></i></button>
<button id="close" class="btn"><i class="fa-y"></i></button>
<script>
document.getElementById('trash').addEventListener('click', () => fetch('/items/7', { method: 'DELETE' }).catch(() => {}));
document.getElementById('close').addEventListener('click', () => fetch('/account/delete?id=7', { method: 'POST' }).catch(() => {}));
</script></body></html>"#;

/// Opens an alert as it loads (which would block every script the crawl runs until it is
/// answered), and guards an action with `confirm()`.
const DIALOGS: &str = r#"<!doctype html><html><body>
<a href="/after-alert">Next</a>
<button id="archive">Archive</button>
<script>
document.getElementById('archive').addEventListener('click', () => {
  if (confirm('Archive everything?')) fetch('/confirmed', { method: 'POST' });
});
alert('Welcome');
</script></body></html>"#;

/// The file name `/file.bin` is served as an attachment under.
const DOWNLOAD_NAME: &str = "gulpsuite-e2e-crawl-download.bin";

/// Links to a file served as an attachment, then to a page after it.
const DOWNLOAD: &str = r#"<!doctype html><html><body>
<a href="/file.bin">Get the file</a> <a href="/after-download">Next</a>
</body></html>"#;

/// A page that sets cookies, one of them named like the user's own.
const COOKIE_PAGE: &str = r#"<!doctype html><html><body>cookies</body></html>"#;

/// The answer of `POST /api/search`: JSON that carries HTML, served as HTML, with `q` put in
/// unescaped (a reflected XSS through a JSON API).
fn search_answer(body: &str) -> String {
    let q = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v["q"].as_str().map(str::to_string))
        .unwrap_or_default();
    format!(r#"{{"query":"{q}","html":"<p>results for {q}</p>"}}"#)
}

/// Serves the fixture pages and records every request target it sees.
async fn fixture() -> (u16, Arc<Mutex<Vec<String>>>) {
    let f = fixture_full().await;
    (f.port, f.seen)
}

/// The fixture server and what it saw.
struct Fixture {
    port: u16,
    /// The target (path and query) of every request.
    seen: Arc<Mutex<Vec<String>>>,
    /// The head (request line and headers) of every request.
    heads: Arc<Mutex<Vec<String>>>,
}

impl Fixture {
    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    /// The request lines of the requests sent with `method`.
    fn with_method(&self, method: &str) -> Vec<String> {
        self.heads
            .lock()
            .unwrap()
            .iter()
            .filter_map(|head| head.lines().next())
            .filter(|line| line.split_whitespace().next() == Some(method))
            .map(str::to_string)
            .collect()
    }
}

async fn fixture_full() -> Fixture {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let heads = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let head_log = heads.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let log = log.clone();
            let head_log = head_log.clone();
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buf = [0; 4096];
                let at = loop {
                    if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at;
                    }
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => data.extend_from_slice(&buf[..n]),
                    }
                };
                let length = String::from_utf8_lossy(&data[..at])
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                while data.len() < at + 4 + length {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => data.extend_from_slice(&buf[..n]),
                    }
                }
                let request = String::from_utf8_lossy(&data).into_owned();
                let (head, rest) = request.split_at(at);
                let request_body = &rest[4..];
                let method = head.split_whitespace().next().unwrap_or_default();
                let target = head.split_whitespace().nth(1).unwrap_or_default();
                // The proxy may forward the absolute form; keep only path and query.
                let target = match target.split_once("://") {
                    Some((_, rest)) => rest.find('/').map_or("/", |at| &rest[at..]),
                    None => target,
                }
                .to_string();
                log.lock().unwrap().push(target.clone());
                head_log.lock().unwrap().push(head.to_string());
                let dynamic;
                let path = target.split('?').next().unwrap_or_default();
                let body = match path {
                    "/api/search" if method == "POST" => {
                        dynamic = search_answer(request_body);
                        dynamic.as_str()
                    }
                    "/app" => HASH_APP,
                    "/disconnect" => DISCONNECT,
                    "/plain" => PLAIN,
                    "/spa" => SPA,
                    "/polling" => POLLING,
                    "/polling-app" => POLLING_APP,
                    "/scope" => SCOPE,
                    "/session-page" => LOGOUT,
                    "/api-page" => API,
                    "/popup-page" => POPUP,
                    "/forms" => FORMS,
                    "/trash" => TRASH,
                    "/dialogs" => DIALOGS,
                    "/download-page" => DOWNLOAD,
                    "/cookie-page" => COOKIE_PAGE,
                    "/file.bin" => "binary payload",
                    _ => "<!doctype html><html><body>ok</body></html>",
                };
                let extra = match path {
                    "/file.bin" => {
                        format!("Content-Disposition: attachment; filename=\"{DOWNLOAD_NAME}\"\r\n")
                    }
                    "/cookie-page" => {
                        "Set-Cookie: user=overwritten; Path=/\r\nSet-Cookie: planted=1; Path=/\r\n"
                            .to_string()
                    }
                    _ => String::new(),
                };
                let content_type = if path == "/file.bin" {
                    "application/octet-stream"
                } else {
                    "text/html"
                };
                let _ = stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n{extra}Cache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    Fixture { port, seen, heads }
}

/// The Chromium named by `GULPSUITE_TEST_CHROMIUM`.
fn test_install() -> BrowserInstall {
    let executable = PathBuf::from(
        std::env::var("GULPSUITE_TEST_CHROMIUM").expect("set GULPSUITE_TEST_CHROMIUM"),
    );
    assert!(executable.is_absolute() && executable.is_file());
    BrowserInstall {
        executable,
        revision: "test".into(),
    }
}

struct Harness {
    browser: Option<DevToolsBrowser>,
    proxy: Proxy,
    origin: u16,
    seen: Arc<Mutex<Vec<String>>>,
    root: PathBuf,
    _serial: tokio::sync::MutexGuard<'static, ()>,
}

impl Harness {
    async fn start(name: &str) -> Harness {
        let serial = BROWSER.lock().await;
        let install = test_install();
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
        // A fallback to an installed browser would test some other Chromium.
        assert_eq!(
            browser.executable(),
            install.executable,
            "the browser started is not the Chromium under test"
        );
        Harness {
            browser: Some(browser),
            proxy,
            origin,
            seen,
            root,
            _serial: serial,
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
    // The settle limit is 10 s. The upper bound leaves room for a slow CI runner; well past it
    // would mean settle hangs rather than gives up.
    assert!(took <= Duration::from_secs(13), "took {took:?}");
    assert!(took >= Duration::from_secs(9), "gave up early: {took:?}");
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn the_browser_is_the_chromium_under_test() {
    let h = Harness::start("which-chromium").await;
    let given = test_install().executable;
    let b = h.browser();
    eprintln!(
        "Chromium under test: {} (pid {})",
        b.executable().display(),
        b.pid()
    );
    assert_eq!(b.executable(), given.as_path());
    // What the kernel says is running, not only what was asked for.
    #[cfg(target_os = "linux")]
    assert_eq!(
        std::fs::canonicalize(format!("/proc/{}/exe", b.pid())).expect("the browser's executable"),
        std::fs::canonicalize(&given).unwrap(),
        "a different Chromium is running"
    );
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
    let _guard = capture::enable_scope_guard(h.browser(), fixture_scope(), PauseGate::new())
        .await
        .expect("scope guard");
    h.open(&format!("/scope?other={other}")).await;
    for control in ["#script", "#window", "#away"] {
        page::click(h.browser(), &by_selector(control))
            .await
            .expect(control);
    }
    // Give the blocked attempts time to reach the listener if they were going to, and wait for
    // the worker's in-scope request, which a slow runner can deliver late.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && !h.seen.lock().unwrap().iter().any(|t| t == "/worker-ok") {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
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
        (format!("ws://127.0.0.1:{}/users/sign_out", h.origin), true),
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
    let _guard = capture::enable_scope_guard(h.browser(), fixture_scope(), PauseGate::new())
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
    let _guard = capture::enable_scope_guard(h.browser(), fixture_scope(), PauseGate::new())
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
    let _guard = capture::enable_scope_guard(h.browser(), fixture_scope(), PauseGate::new())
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

// ---------------------------------------------------------------------------------------------
// The crawl loop and its wiring into the scan.
// ---------------------------------------------------------------------------------------------

/// A proxy for a crawl, started on an ephemeral port, with its port and certificate pin.
async fn crawl_proxy() -> (Proxy, u16, String) {
    let (proxy, _) = Proxy::new();
    proxy.set_intercept(false);
    let port = proxy.ensure_started(0).await.unwrap();
    let pin = proxy.browser_ca_pin().unwrap();
    (proxy, port, pin)
}

/// Collects the crawl's items.
fn item_log() -> (
    Arc<Mutex<Vec<CrawlItem>>>,
    impl Fn(CrawlItem) + Send + Sync + 'static,
) {
    let items = Arc::new(Mutex::new(Vec::new()));
    let sink = items.clone();
    (items, move |item: CrawlItem| {
        sink.lock().unwrap().push(item)
    })
}

/// A crawl-and-audit scan of the fixture through the browser crawl, as the launcher sets it up:
/// one host in scope, the Fast tier (which probes JSON bodies), only the reflected XSS rule.
fn browser_job(
    start: String,
    proxy: &Arc<Proxy>,
    browser: Result<BrowserInstall, String>,
) -> ScanJob {
    let mut scope = fixture_scope();
    scope.max_depth = 2;
    scope.max_pages = 20;
    let mut job = ScanJob::new(
        vec![start],
        scope,
        ScanProfile::for_tier(Tier::Fast),
        LoginMethod::None,
        proxy.clone(),
        PauseGate::new(),
    );
    job.enabled_checks = [XSS.to_string()].into_iter().collect();
    job.browser_crawl = Some(browser);
    job
}

/// The findings of a finished scan, and every progress line it logged.
fn scan_outcome(
    rx: &std::sync::mpsc::Receiver<ScanUpdate>,
) -> (
    Vec<gulpsuite::scanner::Finding>,
    Vec<(String, u16)>,
    Vec<String>,
) {
    let mut progress = Vec::new();
    for update in rx.try_iter() {
        match update {
            ScanUpdate::Progress(text) => progress.push(text),
            ScanUpdate::Done { findings, pages } => return (findings, pages, progress),
            _ => {}
        }
    }
    panic!("the scan never reported Done; progress: {progress:?}");
}

/// The endpoints behind the fixture app's logout link, destructive buttons, destructive form and
/// destructive link.
const FORBIDDEN: [&str; 5] = [
    "/logout",
    "/api/delete",
    "/api/unsubscribe",
    "/account/remove",
    "/account/delete",
];

/// Requests the fixture saw whose path starts with one of `forbidden`.
fn forbidden_hits(seen: &[String], forbidden: &[&str]) -> Vec<String> {
    seen.iter()
        .filter(|t| forbidden.iter().any(|bad| t.starts_with(bad)))
        .cloned()
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn spa_api_endpoint_is_found_and_audited() {
    let _serial = BROWSER.lock().await;
    let (origin, seen) = fixture().await;
    let (other, other_hits) = counting_listener().await;
    let proxy = Arc::new(Proxy::new().0);
    // The operator has Intercept on (requests and responses): the crawl must neither wait on it
    // nor fill its queue, and must not leave a listener of the scan's running.
    proxy.set_intercept(true);
    proxy.set_intercept_response(true);
    let job = browser_job(
        format!("http://127.0.0.1:{origin}/app?other={other}"),
        &proxy,
        Ok(test_install()),
    );
    let (tx, rx) = std::sync::mpsc::channel();
    tokio::time::timeout(Duration::from_secs(300), run_scan(job, tx))
        .await
        .expect("the scan finished in time");
    let (findings, _, progress) = scan_outcome(&rx);
    assert!(
        proxy.held().await.is_empty(),
        "the crawl filled the Intercept queue"
    );
    assert_eq!(
        proxy.bound_port().await,
        None,
        "the scan left a listener running"
    );
    assert_eq!(
        other_hits.load(Ordering::SeqCst),
        0,
        "the out-of-scope host was contacted"
    );
    assert!(
        !progress
            .iter()
            .any(|p| p.starts_with("Browser crawl unavailable")),
        "{progress:?}"
    );
    // The XSS sits behind a JSON API only the app's own script calls; no page links to it.
    let xss = findings.iter().find(|f| {
        f.name == XSS && f.url.contains("/api/search") && f.parameter.as_deref() == Some("q")
    });
    assert!(
        xss.is_some(),
        "no reflected XSS on /api/search q: {:#?}",
        findings
            .iter()
            .map(|f| (&f.name, &f.url, &f.parameter))
            .collect::<Vec<_>>()
    );
    // Neither the crawl nor the audit used the logout link, the destructive buttons, link or form
    // (the audit reads the `/account/remove` form in the app's script, and must skip it).
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        forbidden_hits(&seen, &FORBIDDEN),
        Vec::<String>::new(),
        "{seen:?}"
    );
    assert!(
        progress.iter().any(|p| p.contains("/account/remove")),
        "the skipped form is logged: {progress:?}"
    );
    proxy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn logout_and_delete_endpoints_are_never_hit() {
    let _serial = BROWSER.lock().await;
    let (origin, seen) = fixture().await;
    let (proxy, port, pin) = crawl_proxy().await;
    let session = ScanSession::new(proxy.clone(), LoginMethod::None, PauseGate::new());
    let mut scope = fixture_scope();
    scope.max_depth = 3;
    scope.max_pages = 20;
    let (items, on_item) = item_log();
    let app = format!("http://127.0.0.1:{origin}/app");
    let coverage: JsCoverage = tokio::time::timeout(
        Duration::from_secs(240),
        js_crawl(
            &[app.clone()],
            &scope,
            &session,
            &test_install(),
            port,
            pin,
            &on_item,
            &PauseGate::new(),
        ),
    )
    .await
    .expect("the crawl finished in time")
    .expect("the browser crawl ran");
    // The crawl did reach the view with the dangerous controls and used the safe one.
    let api = format!("http://127.0.0.1:{origin}/api/search");
    assert!(
        coverage
            .requests
            .iter()
            .any(|r| r.method == "POST" && r.url == api && r.kind == RequestKind::Fetch),
        "{:?}",
        coverage.requests
    );
    let items = items.lock().unwrap().clone();
    assert!(
        items
            .iter()
            .any(|i| i.url == format!("{app}#/search") && i.found_by == FoundBy::Link),
        "the hash route is a state of its own: {items:?}"
    );
    assert!(
        items
            .iter()
            .any(|i| i.url == api && i.method == "POST" && i.found_by == FoundBy::Fetch),
        "{items:?}"
    );
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        forbidden_hits(&seen, &FORBIDDEN),
        Vec::<String>::new(),
        "{seen:?}"
    );
    proxy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn browser_crawl_uses_the_logged_in_session() {
    let _serial = BROWSER.lock().await;
    let fixture = start_login_origin();
    let seed = format!("http://127.0.0.1:{}/spa", fixture.port);
    let mut scope = fixture_scope();
    scope.max_depth = 2;
    scope.max_pages = 10;
    let logged_in = LoginMethod::Credentials {
        login_url: None,
        username: "alice".into(),
        password: "s3cret".into(),
    };
    for (label, method, expect) in [
        ("logged in", logged_in, true),
        ("logged out", LoginMethod::None, false),
    ] {
        let (proxy, port, pin) = crawl_proxy().await;
        let session = ScanSession::new(proxy.clone(), method, PauseGate::new());
        session
            .login(&scope, std::slice::from_ref(&seed))
            .await
            .expect("login");
        let (_items, on_item) = item_log();
        let coverage = tokio::time::timeout(
            Duration::from_secs(240),
            js_crawl(
                std::slice::from_ref(&seed),
                &scope,
                &session,
                &test_install(),
                port,
                pin,
                &on_item,
                &PauseGate::new(),
            ),
        )
        .await
        .expect("the crawl finished in time")
        .expect("the browser crawl ran");
        let found = coverage
            .requests
            .iter()
            .any(|r| r.method == "POST" && r.url.ends_with("/api/search"));
        assert_eq!(found, expect, "{label}: {:?}", coverage.requests);
        proxy.stop().await;
    }
    assert!(fixture.logins.load(Ordering::SeqCst) >= 1);
    assert_eq!(
        fixture.logout_hits.load(Ordering::SeqCst),
        0,
        "the crawl requested the logout URL"
    );
}

/// No browser needed: the install points nowhere, so the scan falls back to the HTTP crawl.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_browser_falls_back_to_http_crawl() {
    let (origin, _seen) = fixture().await;
    let proxy = Arc::new(Proxy::new().0);
    let bogus = BrowserInstall {
        executable: std::env::temp_dir()
            .join("gulpsuite-no-such-chromium")
            .join("chrome"),
        revision: "missing".into(),
    };
    let mut job = browser_job(
        format!("http://127.0.0.1:{origin}/plain"),
        &proxy,
        Ok(bogus),
    );
    job.run_active = false;
    let (tx, rx) = std::sync::mpsc::channel();
    tokio::time::timeout(Duration::from_secs(120), run_scan(job, tx))
        .await
        .expect("the scan finished in time");
    let (_, pages, progress) = scan_outcome(&rx);
    let fallback = progress
        .iter()
        .find(|p| p.starts_with("Browser crawl unavailable: "))
        .unwrap_or_else(|| panic!("no fallback message: {progress:?}"));
    assert!(fallback.ends_with(". Using the HTTP crawl."), "{fallback}");
    // The HTTP crawl followed the server-rendered link.
    for path in ["/plain", "/plain-next"] {
        let url = format!("http://127.0.0.1:{origin}{path}");
        assert!(pages.iter().any(|(u, _)| *u == url), "{url} in {pages:?}");
    }
    proxy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn stopping_the_scan_kills_the_browser() {
    let _serial = BROWSER.lock().await;
    let (origin, seen) = fixture().await;
    let proxy = Arc::new(Proxy::new().0);
    let job = browser_job(
        format!("http://127.0.0.1:{origin}/polling"),
        &proxy,
        Ok(test_install()),
    );
    let gate = job.pause_gate.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let scan = tokio::spawn(run_scan(job, tx));
    let polls = || {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|t| t.starts_with("/poll?"))
            .count()
    };
    // The page is polling, so it is still settling.
    let deadline = Instant::now() + Duration::from_secs(60);
    while polls() < 3 {
        assert!(Instant::now() < deadline, "the page never started polling");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    gate.stop();
    let stopped = Instant::now();
    // Within 2 s of the stop the browser is gone: its page (still settling, since it never stops
    // polling) polls no more.
    tokio::time::sleep(Duration::from_secs(2).saturating_sub(stopped.elapsed())).await;
    let after = polls();
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert_eq!(
        polls(),
        after,
        "the page kept polling: the browser is still running"
    );
    // The stopped scan ends without auditing.
    tokio::time::timeout(Duration::from_secs(10), scan)
        .await
        .expect("the scan ended after the stop")
        .unwrap();
    let (_, _, _) = scan_outcome(&rx);
    proxy.stop().await;
}

/// No browser needed: an HTTP crawl and audit, paused mid-audit and then stopped. The probes held
/// at the pause must never go out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_scan_sends_nothing_more() {
    let (origin, seen) = fixture().await;
    let proxy = Arc::new(Proxy::new().0);
    let mut job = browser_job(
        format!("http://127.0.0.1:{origin}/plain?a=1&b=2&c=3&d=4"),
        &proxy,
        Err("not used".into()),
    );
    job.browser_crawl = None;
    // Slow probes, so the audit is still running when it is paused.
    job.delay_ms = 150;
    let gate = job.pause_gate.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let scan = tokio::spawn(run_scan(job, tx));
    let requests = || seen.lock().unwrap().len();
    // The crawl fetches the two pages; anything past a few requests is the audit's probes.
    let deadline = Instant::now() + Duration::from_secs(60);
    while requests() < 6 {
        assert!(
            Instant::now() < deadline,
            "the audit never started: {:?}",
            seen.lock().unwrap()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    gate.pause();
    // Probes already past the gate finish; the rest wait at it.
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    let at_stop = requests();
    gate.stop();
    tokio::time::timeout(Duration::from_secs(20), scan)
        .await
        .expect("the stopped scan ended")
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after: Vec<String> = seen.lock().unwrap()[at_stop..].to_vec();
    assert_eq!(after, Vec::<String>::new(), "requests sent after the stop");
    let (_, _, _) = scan_outcome(&rx);
    proxy.stop().await;
}

/// Ends the browser process the way a crash would.
fn kill(pid: u32) {
    #[cfg(unix)]
    let status = std::process::Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status();
    #[cfg(windows)]
    let status = std::process::Command::new("taskkill")
        .args(["/F", "/T", "/PID", &pid.to_string()])
        .status();
    assert!(status.expect("kill the browser").success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn cdp_disconnect_ends_crawl_cleanly() {
    let h = Harness::start("disconnect").await;
    let session = ScanSession::new(h.proxy.clone(), LoginMethod::None, PauseGate::new());
    let pid = h.browser().pid();
    let seen = h.seen.clone();
    let killer = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(120);
        while Instant::now() < deadline {
            if seen.lock().unwrap().iter().any(|t| t == "/kill-me") {
                kill(pid);
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    });
    let (_items, on_item) = item_log();
    let mut scope = fixture_scope();
    scope.max_depth = 2;
    let coverage = tokio::time::timeout(
        Duration::from_secs(120),
        crawl_page(
            h.browser(),
            &[h.url("/disconnect")],
            &scope,
            &session,
            &on_item,
            &PauseGate::new(),
        ),
    )
    .await
    .expect("the crawl ended once the browser was gone")
    .expect("a lost connection is not an error");
    assert!(killer.await.unwrap(), "the crawl never asked for /kill-me");
    assert!(
        coverage.ended_early.is_some(),
        "the lost browser is reported as the reason the crawl ended"
    );
    let pages: Vec<&str> = coverage
        .coverage
        .pages
        .iter()
        .map(|(u, _)| u.as_str())
        .collect();
    for path in ["/disconnect", "/first"] {
        assert!(pages.contains(&h.url(path).as_str()), "{path} in {pages:?}");
    }
    assert!(!pages.contains(&h.url("/never").as_str()), "{pages:?}");
    h.finish().await;
}

// ---------------------------------------------------------------------------------------------
// Destructive actions: never submitted, sent, followed, audited or re-fetched.
// ---------------------------------------------------------------------------------------------

/// Runs a browser crawl (and audit, when `run_active`) of `start` the way the launcher does, and
/// returns its progress lines and crawl items.
async fn browser_scan(start: String, run_active: bool) -> (Vec<String>, Vec<CrawlItem>) {
    browser_scan_with(Arc::new(Proxy::new().0), start, run_active).await
}

/// [`browser_scan`] through `proxy`.
async fn browser_scan_with(
    proxy: Arc<Proxy>,
    start: String,
    run_active: bool,
) -> (Vec<String>, Vec<CrawlItem>) {
    let mut job = browser_job(start, &proxy, Ok(test_install()));
    job.run_active = run_active;
    let (tx, rx) = std::sync::mpsc::channel();
    tokio::time::timeout(Duration::from_secs(300), run_scan(job, tx))
        .await
        .expect("the scan finished in time");
    let updates: Vec<ScanUpdate> = rx.try_iter().collect();
    let mut progress = Vec::new();
    let mut items = Vec::new();
    let mut done = false;
    for update in updates {
        match update {
            ScanUpdate::Progress(text) => progress.push(text),
            ScanUpdate::CrawlItem(item) => items.push(item),
            ScanUpdate::Done { .. } => done = true,
            _ => {}
        }
    }
    assert!(done, "the scan never reported Done; progress: {progress:?}");
    proxy.stop().await;
    (progress, items)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn destructive_forms_are_never_submitted() {
    let _serial = BROWSER.lock().await;
    let f = fixture_full().await;
    let (progress, _) = browser_scan(f.url("/forms"), true).await;
    let seen = f.seen.lock().unwrap().clone();
    // Neither the crawl (which fills and submits forms) nor the audit (which fuzzes them) used a
    // form whose submit control or hidden fields read as destructive.
    assert_eq!(
        forbidden_hits(&seen, &FORM_TARGETS),
        Vec::<String>::new(),
        "{seen:?}\n{progress:?}"
    );
    assert!(
        seen.iter().any(|t| t == "/find?q=gulp"),
        "the safe form is still submitted: {seen:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn an_icon_only_delete_button_sends_no_delete() {
    let _serial = BROWSER.lock().await;
    let f = fixture_full().await;
    let (_, items) = browser_scan(f.url("/trash"), true).await;
    // The crawl did click the buttons: the app's requests were recorded.
    assert!(
        items
            .iter()
            .any(|i| i.method == "DELETE" && i.url == f.url("/items/7")),
        "{items:?}"
    );
    // But the browser never sent them, and the audit never replayed them.
    assert_eq!(f.with_method("DELETE"), Vec::<String>::new());
    let seen = f.seen.lock().unwrap().clone();
    assert_eq!(
        forbidden_hits(&seen, &["/account/delete", "/items/7"]),
        Vec::<String>::new(),
        "{seen:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn a_start_url_with_a_destructive_stem_is_crawled() {
    let _serial = BROWSER.lock().await;
    let f = fixture_full().await;
    let (proxy, port, pin) = crawl_proxy().await;
    let session = ScanSession::new(proxy.clone(), LoginMethod::None, PauseGate::new());
    let (_items, on_item) = item_log();
    let seed = f.url("/checkout/");
    let coverage = tokio::time::timeout(
        Duration::from_secs(120),
        js_crawl(
            std::slice::from_ref(&seed),
            &fixture_scope(),
            &session,
            &test_install(),
            port,
            pin,
            &on_item,
            &PauseGate::new(),
        ),
    )
    .await
    .expect("the crawl finished in time")
    .expect("the browser crawl ran");
    assert!(
        f.seen.lock().unwrap().iter().any(|t| t == "/checkout/"),
        "the start URL the user gave was not visited"
    );
    assert!(
        coverage.coverage.pages.iter().any(|(u, _)| *u == seed),
        "{:?}",
        coverage.coverage.pages
    );
    proxy.stop().await;
}

/// No browser needed: the HTTP crawl skips destructive links, and a start URL it skips is not
/// reported as unreachable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_http_crawl_never_follows_destructive_links() {
    let f = fixture_full().await;
    let (proxy, mut events) = Proxy::new();
    let proxy = Arc::new(proxy);
    let mut job = browser_job(f.url("/app"), &proxy, Err("not used".into()));
    job.browser_crawl = None;
    job.run_active = false;
    job.start_urls.push(f.url("/logout"));
    let (tx, rx) = std::sync::mpsc::channel();
    tokio::time::timeout(Duration::from_secs(120), run_scan(job, tx))
        .await
        .expect("the scan finished in time");
    let (_, pages, _) = scan_outcome(&rx);
    assert!(pages.iter().any(|(u, _)| *u == f.url("/app")), "{pages:?}");
    let seen = f.seen.lock().unwrap().clone();
    assert_eq!(
        forbidden_hits(&seen, &FORBIDDEN),
        Vec::<String>::new(),
        "{seen:?}"
    );
    let mut unreachable = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let gulpsuite::proxy::Event::Tx {
            target, status: 0, ..
        } = event
        {
            unreachable.push(target);
        }
    }
    assert_eq!(
        unreachable,
        Vec::<String>::new(),
        "a skipped start URL is not unreachable"
    );
    proxy.stop().await;
}

/// No browser needed: the CVE-2025-29927 probe and the Deep stored-XSS re-fetch leave destructive
/// pages alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destructive_pages_are_never_probed_or_refetched() {
    use gulpsuite::scanner::active::{audit_origin_cve_probes, MarkerLog, StoredMarker};
    let f = fixture_full().await;
    let proxy = Proxy::new().0;
    let gate = PauseGate::new();
    let session = Arc::new(ScanSession::new(
        proxy.clone(),
        LoginMethod::None,
        gate.clone(),
    ));
    let bad = f.url("/account/delete?id=7");
    let pages = vec![(bad.clone(), 403), (f.url("/plain"), 403)];
    audit_origin_cve_probes(&f.url("/"), &pages, &session, &gate).await;
    let markers: MarkerLog = Arc::new(Mutex::new(vec![StoredMarker {
        token: "gsx-test".into(),
        url: f.url("/plain"),
        parameter: "q".into(),
        payload: "<b>gsx-test</b>".into(),
        active: "<b>gsx-test</b>".into(),
    }]));
    let (tx, _rx) = std::sync::mpsc::channel();
    let ctx = gulpsuite::scanner::AuditCtx {
        proxy: &proxy,
        session: &session,
        pause_gate: &gate,
        concurrency: 1,
        delay_ms: 0,
        tx: &tx,
        markers: Some(&markers),
    };
    let refetch = vec![(bad.clone(), 200), (f.url("/plain"), 200)];
    gulpsuite::scanner::refetch_for_stored_markers(&ctx, &refetch, &markers).await;
    let seen = f.seen.lock().unwrap().clone();
    assert_eq!(
        seen.iter().filter(|t| *t == "/plain").count(),
        2,
        "both passes ran: {seen:?}"
    );
    assert_eq!(
        forbidden_hits(&seen, &["/account/delete"]),
        Vec::<String>::new(),
        "{seen:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// Browser hygiene: dialogs, downloads, pauses.
// ---------------------------------------------------------------------------------------------

/// A browser crawl of `seeds` through a fresh proxy, with no login, as the tests above run it.
async fn crawl_fixture(seeds: Vec<String>, gate: PauseGate) -> JsCoverage {
    let (proxy, port, pin) = crawl_proxy().await;
    let session = ScanSession::new(proxy.clone(), LoginMethod::None, gate.clone());
    let (_items, on_item) = item_log();
    let mut scope = fixture_scope();
    scope.max_depth = 2;
    scope.max_pages = 10;
    let coverage = tokio::time::timeout(
        Duration::from_secs(240),
        js_crawl(
            &seeds,
            &scope,
            &session,
            &test_install(),
            port,
            pin,
            &on_item,
            &gate,
        ),
    )
    .await
    .expect("the crawl finished in time")
    .expect("the browser crawl ran");
    proxy.stop().await;
    coverage
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn javascript_dialogs_do_not_stall_the_crawl() {
    let _serial = BROWSER.lock().await;
    let f = fixture_full().await;
    let started = Instant::now();
    crawl_fixture(vec![f.url("/dialogs")], PauseGate::new()).await;
    let took = started.elapsed();
    let seen = f.seen.lock().unwrap().clone();
    // The alert shown on load is dismissed, so the page's link is read and followed.
    assert!(seen.iter().any(|t| t == "/after-alert"), "{seen:?}");
    // The confirm() is dismissed too, which cancels the action it guards.
    assert!(!seen.iter().any(|t| t == "/confirmed"), "{seen:?}");
    // An unanswered dialog blocks every script the crawl runs for 30 s at a time.
    assert!(took < Duration::from_secs(25), "the crawl took {took:?}");
}

/// The user's downloads folder, where a browser saves files by default.
fn downloads_folder() -> Option<PathBuf> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })?;
    Some(PathBuf::from(home).join("Downloads"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn downloads_are_refused_and_the_crawl_goes_on() {
    let _serial = BROWSER.lock().await;
    let f = fixture_full().await;
    let landed = downloads_folder().map(|dir| dir.join(DOWNLOAD_NAME));
    if let Some(path) = &landed {
        let _ = std::fs::remove_file(path); // only this test's own file name
    }
    crawl_fixture(vec![f.url("/download-page")], PauseGate::new()).await;
    // Give a download that was started the time to land.
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    let seen = f.seen.lock().unwrap().clone();
    assert!(seen.iter().any(|t| t == "/after-download"), "{seen:?}");
    if let Some(path) = &landed {
        let written = path.exists();
        let _ = std::fs::remove_file(path);
        assert!(!written, "the crawl saved a download to {}", path.display());
    }
    // The browser may name a partial download differently; nothing of it may be left either.
    if let Some(dir) = downloads_folder() {
        let partial: Vec<_> = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .contains("gulpsuite-e2e-crawl-download")
            })
            .map(|e| e.path())
            .collect();
        for path in &partial {
            let _ = std::fs::remove_file(path);
        }
        assert!(partial.is_empty(), "{partial:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn a_paused_crawl_sends_nothing() {
    let _serial = BROWSER.lock().await;
    let f = fixture_full().await;
    let gate = PauseGate::new();
    let crawl = tokio::spawn(crawl_fixture(vec![f.url("/polling-app")], gate.clone()));
    let seen = f.seen.clone();
    let polls = move || {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|t| t.starts_with("/poll?"))
            .count()
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    while polls() < 3 {
        assert!(Instant::now() < deadline, "the page never started polling");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    gate.pause();
    // A request already on its way may still arrive; after that, nothing.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let at_pause = polls();
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    assert_eq!(
        polls(),
        at_pause,
        "the page kept polling while the scan was paused"
    );
    // Resumed, the crawl picks up where it was: the page is loaded again and polls again.
    gate.resume();
    let deadline = Instant::now() + Duration::from_secs(30);
    while polls() <= at_pause {
        assert!(Instant::now() < deadline, "the crawl never resumed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    gate.stop();
    tokio::time::timeout(Duration::from_secs(30), crawl)
        .await
        .expect("the stopped crawl ended")
        .unwrap();
}

// ---------------------------------------------------------------------------------------------
// The scan's own proxy listener: the scope is enforced there, and the user's cookie jar is not
// used.
// ---------------------------------------------------------------------------------------------

/// Sends `request` to the proxy on `port` and returns the status line it answers with.
async fn proxy_status(port: u16, request: String) -> String {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await;
    String::from_utf8_lossy(&response)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_scan_listener_refuses_what_the_scope_refuses() {
    let f = fixture_full().await;
    let (other, accepted) = counting_listener().await;
    let (proxy, _) = Proxy::new();
    // Passed through, a tunnel to `localhost` would reach the counting listener.
    proxy.set_tls_passthrough(vec!["localhost".into()], false);
    let listener = proxy.start_scan_listener(fixture_scope()).await.unwrap();
    let port = listener.port();
    let origin = f.port;
    for (request, refused) in [
        (format!("CONNECT localhost:{other} HTTP/1.1\r\nHost: localhost:{other}\r\n\r\n"), true),
        (format!("GET http://localhost:{other}/ HTTP/1.1\r\nHost: localhost:{other}\r\nConnection: close\r\n\r\n"), true),
        // An origin-form request names its host in `Host`.
        (format!("GET /hidden HTTP/1.1\r\nHost: localhost:{other}\r\nConnection: close\r\n\r\n"), true),
        (format!("GET http://127.0.0.1:{origin}/logout HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\nConnection: close\r\n\r\n"), true),
        (format!("GET http://127.0.0.1:{origin}/users/sign_out HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\nConnection: close\r\n\r\n"), true),
        (format!("GET http://127.0.0.1:{origin}/in-scope HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\nConnection: close\r\n\r\n"), false),
    ] {
        let status = proxy_status(port, request.clone()).await;
        let first = request.lines().next().unwrap_or_default();
        if refused {
            assert!(status.contains(" 403 "), "{first} was answered {status:?}");
        } else {
            assert!(status.contains(" 200 "), "{first} was answered {status:?}");
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "an out-of-scope host was contacted"
    );
    let seen = f.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        ["/in-scope"],
        "only the in-scope request reaches the origin"
    );
    listener.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn the_socket_guard_hands_out_no_unguarded_constructor() {
    let h = Harness::start("socket-proto").await;
    let (other, accepted) = counting_listener().await;
    // Passed through, so the listener sees an attempt that got past the guard.
    h.proxy.set_tls_passthrough(vec!["localhost".into()], false);
    let _guard = capture::enable_scope_guard(h.browser(), fixture_scope(), PauseGate::new())
        .await
        .expect("scope guard");
    h.open("/").await;
    let b = h.browser();
    let url = json!(format!("ws://localhost:{other}/proto"));
    let expression = format!(
        "(() => {{
            const out = [WebSocket.OPEN, WebSocket.CLOSED];
            for (const make of [
                () => new (Object.getPrototypeOf(WebSocket))({url}),
                () => new (Object.getPrototypeOf(WebSocket).prototype.constructor)({url}),
                () => Reflect.construct(Object.getPrototypeOf(WebSocket), [{url}]),
            ]) {{
                try {{ const s = make(); if (s && s.close) s.close(); out.push('made'); }}
                catch (e) {{ out.push(e.name); }}
            }}
            return out;
        }})()"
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
    let values = reply["result"]["value"].clone();
    assert_eq!(values[0], 1, "WebSocket.OPEN is still there: {reply}");
    assert_eq!(values[1], 3, "WebSocket.CLOSED is still there: {reply}");
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "a WebSocket got past the guard: {values}"
    );
    h.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the pinned bundled Chromium; set GULPSUITE_TEST_CHROMIUM"]
async fn a_crawl_neither_uses_nor_changes_the_proxy_cookie_jar() {
    let _serial = BROWSER.lock().await;
    let f = fixture_full().await;
    let proxy = Arc::new(Proxy::new().0);
    // The user's own session in the proxy, which a scan without a login must not use.
    proxy.cookies().store("127.0.0.1", "user=secret; Path=/");
    browser_scan_with(proxy.clone(), f.url("/cookie-page"), false).await;
    let heads = f.heads.lock().unwrap().clone();
    assert!(
        heads
            .iter()
            .any(|head| head.contains("/cookie-page HTTP/1.1")),
        "the crawl loaded the page: {heads:?}"
    );
    assert!(
        !heads.iter().any(|head| head.contains("user=secret")),
        "the crawl sent the proxy's cookie: {heads:?}"
    );
    let jar: Vec<String> = proxy
        .cookies()
        .all()
        .iter()
        .map(|cookie| format!("{}={}", cookie.name, cookie.value))
        .collect();
    assert_eq!(
        jar,
        ["user=secret"],
        "the crawl changed the proxy's cookie jar"
    );
}
