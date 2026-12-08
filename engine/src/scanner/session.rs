//! Per-scan session: its own cookie jar plus optional static headers, applied to every request a
//! scan sends. The jar is separate from the proxy's so a scan never leaks into, or reads from,
//! the user's browsing session.

use crate::cookies::{parse_set_cookie_headers, set_header, CookieJar};
use crate::proxy::Proxy;
use crate::scanner::pause::PauseGate;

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

pub struct ScanSession {
    proxy: Proxy,
    jar: CookieJar,
    method: LoginMethod,
    pause: PauseGate,
}

impl ScanSession {
    pub fn new(proxy: Proxy, method: LoginMethod, pause: PauseGate) -> Self {
        Self {
            proxy,
            jar: CookieJar::new(),
            method,
            pause,
        }
    }

    pub fn jar(&self) -> &CookieJar {
        &self.jar
    }

    pub fn state(&self) -> SessionState {
        match self.method {
            LoginMethod::None => SessionState::NotUsed,
            _ => SessionState::LoggedIn,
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
                head = set_header(&head, "Cookie", &value);
            }
        }
        format!("{head}{rest}")
    }

    /// Sends a request through the session and stores any cookies the response sets.
    pub async fn send(
        &self,
        host: &str,
        port: u16,
        raw: &str,
        secure: bool,
        timeout_ms: u64,
    ) -> Result<(u16, String), String> {
        self.pause.wait().await;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn session(method: LoginMethod) -> ScanSession {
        let (proxy, _events) = Proxy::new();
        ScanSession::new(proxy, method, PauseGate::new())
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
}
