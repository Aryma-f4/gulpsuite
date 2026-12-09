//! A tiny origin with a CSRF-protected login, shared by the logged-in-scan e2e tests.
//!
//! * `GET /login` serves a form with a fresh CSRF token on every request.
//! * `POST /login` with a live token and `alice` / `s3cret` answers `302 /home` and sets `sid`;
//!   anything else re-renders the form with "Invalid credentials".
//! * `GET /home` shows `Welcome alice` and a link to the search below for a valid `sid`, and
//!   otherwise answers `302 /login`.
//! * `GET /home/search?q=...` reflects `q` unescaped for a valid `sid` (a reflected XSS only a
//!   logged-in scan can reach) and otherwise answers `302 /login`.
//! * `GET /start` sets a `tracker` cookie and links to `/login`.
//! * `GET /logout` counts the hit and ends every session.
//! * Any request with `?expire_after=N` makes the sessions die once, on the first authenticated
//!   `/home` or `/home/search` hit after N of them (the first such request wins). Later sessions
//!   live on.
//! * While `reject_logins` is set, every `POST /login` fails as if the credentials were wrong.
//! * `GET /profile` is a second logged-in page (`Profile of alice`) and `GET /account` a third
//!   (`Account of alice`); both answer `302 /login` without a valid `sid`. [`Holds`] can stall
//!   their replies so a test can line up two workers deterministically.
//! * `GET /news` is a public page whose header carries the login form, as many sites do.
//! * `GET /?q=...` is a public search page that reflects `q` unescaped and also carries the login
//!   form (useful with a form that posts to `/`).
//! * `GET /spa` is a logged-in single-page app (`302 /login` without a valid `sid`): its
//!   `#/search` route renders a button that sends `fetch POST /api/search` with a JSON body.
//!   `POST /api/search` answers for a valid `sid` and is `401` otherwise.
//! * `requests` counts every request the origin receives.
//! * [`start_login_origin_posting_to`] serves the same site with a login form that posts to
//!   another path: `GET /login` shows it and `POST <action>` logs in.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

pub struct LoginFixture {
    pub port: u16,
    /// Successful `POST /login` count.
    pub logins: Arc<AtomicUsize>,
    /// `GET /logout` count.
    pub logout_hits: Arc<AtomicUsize>,
    /// Every `POST /login`, successful or not.
    pub login_attempts: Arc<AtomicUsize>,
    /// Makes every later `POST /login` fail.
    pub reject_logins: Arc<AtomicBool>,
    pub holds: Arc<Holds>,
    /// Every request received, whatever its path.
    pub requests: Arc<AtomicUsize>,
}

/// Switches that stall `/profile` and `/account` replies until the test releases them.
#[derive(Default)]
pub struct Holds {
    state: Mutex<HoldState>,
    changed: Condvar,
}

#[derive(Default)]
struct HoldState {
    /// The next `/profile` with a valid session waits until `release_profile`.
    hold_next_profile: bool,
    profile_held: bool,
    /// `/profile` requests that carried a valid session.
    valid_profiles: usize,
    /// `/account` replies wait while this is set.
    hold_account: bool,
    /// `/account` requests received.
    accounts: usize,
}

impl Holds {
    fn update<T>(&self, change: impl FnOnce(&mut HoldState) -> T) -> T {
        let mut state = self.state.lock().unwrap();
        let out = change(&mut state);
        self.changed.notify_all();
        out
    }

    fn wait_while(&self, blocked: impl Fn(&HoldState) -> bool) {
        let state = self.state.lock().unwrap();
        drop(self.changed.wait_while(state, |s| blocked(s)).unwrap());
    }

    /// Stalls the next `/profile` that carries a valid session.
    pub fn hold_next_profile(&self) {
        self.update(|s| s.hold_next_profile = true);
    }

    pub fn release_profile(&self) {
        self.update(|s| s.profile_held = false);
    }

    pub fn profile_held(&self) -> bool {
        self.update(|s| s.profile_held)
    }

    pub fn valid_profiles(&self) -> usize {
        self.update(|s| s.valid_profiles)
    }

    /// Stalls every `/account` reply (its session is judged on arrival) until released.
    pub fn hold_account(&self) {
        self.update(|s| s.hold_account = true);
    }

    pub fn release_account(&self) {
        self.update(|s| s.hold_account = false);
    }

    pub fn accounts(&self) -> usize {
        self.update(|s| s.accounts)
    }
}

/// The counters and switches the request handler shares with the test.
struct Shared {
    logins: Arc<AtomicUsize>,
    logouts: Arc<AtomicUsize>,
    attempts: Arc<AtomicUsize>,
    reject: Arc<AtomicBool>,
    holds: Arc<Holds>,
    requests: Arc<AtomicUsize>,
    /// Path the login form posts to.
    action: &'static str,
}

#[derive(Default)]
struct State {
    tokens: HashSet<String>,
    sessions: HashSet<String>,
    expire_after: Option<usize>,
    /// The one expiry `expire_after` asks for has happened.
    expired: bool,
    home_hits: usize,
    serial: usize,
}

impl State {
    /// Counts a logged-in page hit (ending every session once when `expire_after` says so) and
    /// tells whether `sid` is still a live session.
    fn home_hit(&mut self, sid: Option<&str>) -> bool {
        let valid = sid.is_some_and(|s| self.sessions.contains(s));
        if valid {
            self.home_hits += 1;
            if !self.expired && self.expire_after.is_some_and(|n| self.home_hits > n) {
                self.sessions.clear();
                self.expired = true;
            }
        }
        valid && sid.is_some_and(|s| self.sessions.contains(s))
    }

    fn fresh(&mut self, prefix: &str) -> String {
        self.serial += 1;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        format!("{prefix}{:x}{:x}", nanos, self.serial)
    }
}

pub fn start_login_origin() -> LoginFixture {
    start_login_origin_posting_to("/login")
}

/// The login origin with a form that posts to `action` instead of back to `/login`.
pub fn start_login_origin_posting_to(action: &'static str) -> LoginFixture {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind login fixture");
    let port = listener.local_addr().unwrap().port();
    let fixture = LoginFixture {
        port,
        logins: Arc::new(AtomicUsize::new(0)),
        logout_hits: Arc::new(AtomicUsize::new(0)),
        login_attempts: Arc::new(AtomicUsize::new(0)),
        reject_logins: Arc::new(AtomicBool::new(false)),
        holds: Arc::new(Holds::default()),
        requests: Arc::new(AtomicUsize::new(0)),
    };
    let shared = Arc::new(Shared {
        logins: fixture.logins.clone(),
        logouts: fixture.logout_hits.clone(),
        attempts: fixture.login_attempts.clone(),
        reject: fixture.reject_logins.clone(),
        holds: fixture.holds.clone(),
        requests: fixture.requests.clone(),
        action,
    });
    let state = Arc::new(Mutex::new(State::default()));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            let (state, shared) = (state.clone(), shared.clone());
            std::thread::spawn(move || handle(stream, &state, &shared));
        }
    });
    fixture
}

fn read_request(stream: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&data).to_string();
        if let Some(at) = text.find("\r\n\r\n") {
            let length = text[..at]
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            if data.len() >= at + 4 + length {
                break;
            }
        }
    }
    String::from_utf8_lossy(&data).to_string()
}

/// Minimal percent-decoding, enough for the payloads a scan sends.
fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn form_value(body: &str, name: &str) -> Option<String> {
    body.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == name).then(|| v.replace('+', " "))
    })
}

fn login_page(action: &str, token: &str, note: &str) -> String {
    format!(
        "<html><body>{note}<form action=\"{action}\" method=\"post\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{token}\">\
         <input type=\"text\" name=\"username\"><input type=\"password\" name=\"password\">\
         </form></body></html>"
    )
}

/// The logged-in single-page app behind `GET /spa`: a hash router whose `#/search` view posts
/// JSON to `/api/search`, and a logout link the crawl must leave alone.
const SPA: &str = r##"<!doctype html><html><body>
<nav><a href="#/">Home</a> <a href="#/search">Search</a> <a href="/logout">Log out</a></nav>
<div id="view"></div>
<script>
function render() {
  const view = document.getElementById('view');
  if (location.hash === '#/search') {
    view.innerHTML = '<button id="go">Find</button>';
    document.getElementById('go').addEventListener('click', () =>
      fetch('/api/search', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ q: 'shoes' }) }));
  } else {
    view.innerHTML = '<p>Welcome alice</p>';
  }
}
addEventListener('hashchange', render);
render();
</script></body></html>"##;

fn reply(stream: &mut TcpStream, status: &str, extra: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}

fn handle(mut stream: TcpStream, state: &Mutex<State>, shared: &Shared) {
    let request = read_request(&mut stream);
    shared.requests.fetch_add(1, Ordering::SeqCst);
    let mut parts = request.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/");
    // A proxy may forward the absolute form; keep only path and query.
    let target = match target.split_once("://") {
        Some((_, rest)) => rest.find('/').map_or("/", |at| &rest[at..]),
        None => target,
    }
    .to_string();
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let body = request.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    let cookie = request
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
        .unwrap_or("")
        .to_string();
    let sid = cookie
        .split([':', ';'])
        .filter_map(|p| p.trim().strip_prefix("sid="))
        .next()
        .map(str::to_string);

    let mut st = state.lock().unwrap();
    if st.expire_after.is_none() {
        if let Some(n) = form_value(query, "expire_after").and_then(|v| v.parse().ok()) {
            st.expire_after = Some(n);
        }
    }
    match (method.as_str(), path) {
        ("GET", "/login") => {
            let token = st.fresh("csrf");
            st.tokens.insert(token.clone());
            drop(st);
            reply(
                &mut stream,
                "200 OK",
                "",
                &login_page(shared.action, &token, ""),
            );
        }
        ("POST", p) if p == shared.action => {
            shared.attempts.fetch_add(1, Ordering::SeqCst);
            let token_ok = form_value(body, "csrf").is_some_and(|t| st.tokens.remove(&t));
            let creds_ok = form_value(body, "username").as_deref() == Some("alice")
                && form_value(body, "password").as_deref() == Some("s3cret")
                && !shared.reject.load(Ordering::SeqCst);
            if token_ok && creds_ok {
                let sid = st.fresh("sid");
                st.sessions.insert(sid.clone());
                st.home_hits = 0;
                drop(st);
                shared.logins.fetch_add(1, Ordering::SeqCst);
                let cookie =
                    format!("Set-Cookie: sid={sid}; Path=/; HttpOnly\r\nLocation: /home\r\n");
                reply(&mut stream, "302 Found", &cookie, "");
            } else {
                let token = st.fresh("csrf");
                st.tokens.insert(token.clone());
                drop(st);
                reply(
                    &mut stream,
                    "200 OK",
                    "",
                    &login_page(shared.action, &token, "Invalid credentials"),
                );
            }
        }
        ("GET", "/home") => {
            let still = st.home_hit(sid.as_deref());
            drop(st);
            if still {
                reply(
                    &mut stream,
                    "200 OK",
                    "",
                    "<html><body>Welcome alice <a href=\"/home/search?q=hello\">Search</a> \
                     <a href=\"/logout\">Log out</a></body></html>",
                );
            } else {
                reply(&mut stream, "302 Found", "Location: /login\r\n", "");
            }
        }
        ("GET", "/home/search") => {
            let still = st.home_hit(sid.as_deref());
            drop(st);
            if still {
                let q = percent_decode(&form_value(query, "q").unwrap_or_default());
                let page = format!("<html><body><p>results for {q}</p></body></html>");
                reply(&mut stream, "200 OK", "", &page);
            } else {
                reply(&mut stream, "302 Found", "Location: /login\r\n", "");
            }
        }
        ("GET", "/profile") => {
            let valid = sid.as_ref().is_some_and(|s| st.sessions.contains(s));
            drop(st);
            if valid {
                let hold = shared.holds.update(|h| {
                    h.valid_profiles += 1;
                    let hold = std::mem::take(&mut h.hold_next_profile);
                    h.profile_held |= hold;
                    hold
                });
                if hold {
                    shared.holds.wait_while(|h| h.profile_held);
                }
                reply(
                    &mut stream,
                    "200 OK",
                    "",
                    "<html><body>Profile of alice</body></html>",
                );
            } else {
                reply(&mut stream, "302 Found", "Location: /login\r\n", "");
            }
        }
        ("GET", "/account") => {
            let valid = sid.as_ref().is_some_and(|s| st.sessions.contains(s));
            drop(st);
            shared.holds.update(|h| h.accounts += 1);
            shared.holds.wait_while(|h| h.hold_account);
            if valid {
                reply(
                    &mut stream,
                    "200 OK",
                    "",
                    "<html><body>Account of alice</body></html>",
                );
            } else {
                reply(&mut stream, "302 Found", "Location: /login\r\n", "");
            }
        }
        ("GET", "/spa") => {
            let valid = sid.as_ref().is_some_and(|s| st.sessions.contains(s));
            drop(st);
            if valid {
                reply(&mut stream, "200 OK", "", SPA);
            } else {
                reply(&mut stream, "302 Found", "Location: /login\r\n", "");
            }
        }
        ("POST", "/api/search") => {
            let valid = sid.as_ref().is_some_and(|s| st.sessions.contains(s));
            drop(st);
            if valid {
                reply(&mut stream, "200 OK", "", "{\"results\":[]}");
            } else {
                reply(&mut stream, "401 Unauthorized", "", "{}");
            }
        }
        ("GET", "/news") => {
            let token = st.fresh("csrf");
            st.tokens.insert(token.clone());
            drop(st);
            let page = login_page(shared.action, &token, "<a href=\"/home\">Home</a>");
            reply(&mut stream, "200 OK", "", &page);
        }
        ("GET", "/") => {
            let token = st.fresh("csrf");
            st.tokens.insert(token.clone());
            drop(st);
            let q = percent_decode(&form_value(query, "q").unwrap_or_default());
            let page = login_page(shared.action, &token, &format!("<p>results for {q}</p>"));
            reply(&mut stream, "200 OK", "", &page);
        }
        ("GET", "/start") => {
            drop(st);
            let body = "<html><body><a href=\"/login\">Sign in</a></body></html>";
            reply(
                &mut stream,
                "200 OK",
                "Set-Cookie: tracker=1; Path=/\r\n",
                body,
            );
        }
        ("GET", "/logout") => {
            st.sessions.clear();
            drop(st);
            shared.logouts.fetch_add(1, Ordering::SeqCst);
            reply(&mut stream, "200 OK", "", "bye");
        }
        _ => {
            drop(st);
            reply(&mut stream, "404 Not Found", "", "not found");
        }
    }
}
