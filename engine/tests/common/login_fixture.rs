//! A tiny origin with a CSRF-protected login, shared by the logged-in-scan e2e tests.
//!
//! * `GET /login` serves a form with a fresh CSRF token on every request.
//! * `POST /login` with a live token and `alice` / `s3cret` answers `302 /home` and sets `sid`;
//!   anything else re-renders the form with "Invalid credentials".
//! * `GET /home` shows `Welcome alice` for a valid `sid` and otherwise answers `302 /login`.
//! * `GET /start` sets a `tracker` cookie and links to `/login`.
//! * `GET /logout` counts the hit and ends every session.
//! * Any request with `?expire_after=N` makes sessions die after N authenticated `/home` hits
//!   (the first such request wins).

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub struct LoginFixture {
    pub port: u16,
    /// Successful `POST /login` count.
    pub logins: Arc<AtomicUsize>,
    /// `GET /logout` count.
    pub logout_hits: Arc<AtomicUsize>,
}

#[derive(Default)]
struct State {
    tokens: HashSet<String>,
    sessions: HashSet<String>,
    expire_after: Option<usize>,
    home_hits: usize,
    serial: usize,
}

impl State {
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
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind login fixture");
    let port = listener.local_addr().unwrap().port();
    let logins = Arc::new(AtomicUsize::new(0));
    let logout_hits = Arc::new(AtomicUsize::new(0));
    let state = Arc::new(Mutex::new(State::default()));
    let (l, o) = (logins.clone(), logout_hits.clone());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            let (state, l, o) = (state.clone(), l.clone(), o.clone());
            std::thread::spawn(move || handle(stream, &state, &l, &o));
        }
    });
    LoginFixture {
        port,
        logins,
        logout_hits,
    }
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

fn form_value(body: &str, name: &str) -> Option<String> {
    body.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == name).then(|| v.replace('+', " "))
    })
}

fn login_page(token: &str, note: &str) -> String {
    format!(
        "<html><body>{note}<form action=\"/login\" method=\"post\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{token}\">\
         <input type=\"text\" name=\"username\"><input type=\"password\" name=\"password\">\
         </form></body></html>"
    )
}

fn reply(stream: &mut TcpStream, status: &str, extra: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}

fn handle(
    mut stream: TcpStream,
    state: &Mutex<State>,
    logins: &AtomicUsize,
    logouts: &AtomicUsize,
) {
    let request = read_request(&mut stream);
    let mut parts = request.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();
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
            reply(&mut stream, "200 OK", "", &login_page(&token, ""));
        }
        ("POST", "/login") => {
            let token_ok = form_value(body, "csrf").is_some_and(|t| st.tokens.remove(&t));
            let creds_ok = form_value(body, "username").as_deref() == Some("alice")
                && form_value(body, "password").as_deref() == Some("s3cret");
            if token_ok && creds_ok {
                let sid = st.fresh("sid");
                st.sessions.insert(sid.clone());
                st.home_hits = 0;
                drop(st);
                logins.fetch_add(1, Ordering::SeqCst);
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
                    &login_page(&token, "Invalid credentials"),
                );
            }
        }
        ("GET", "/home") => {
            let valid = sid.as_ref().is_some_and(|s| st.sessions.contains(s));
            if valid {
                st.home_hits += 1;
                if st.expire_after.is_some_and(|n| st.home_hits > n) {
                    st.sessions.clear();
                }
            }
            let still = valid && sid.as_ref().is_some_and(|s| st.sessions.contains(s));
            drop(st);
            if still {
                reply(
                    &mut stream,
                    "200 OK",
                    "",
                    "<html><body>Welcome alice <a href=\"/logout\">Log out</a></body></html>",
                );
            } else {
                reply(&mut stream, "302 Found", "Location: /login\r\n", "");
            }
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
            logouts.fetch_add(1, Ordering::SeqCst);
            reply(&mut stream, "200 OK", "", "bye");
        }
        _ => {
            drop(st);
            reply(&mut stream, "404 Not Found", "", "not found");
        }
    }
}
