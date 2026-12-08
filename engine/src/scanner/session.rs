//! Per-scan session: its own cookie jar plus optional static headers, applied to every request a
//! scan sends. The jar is separate from the proxy's so a scan never leaks into, or reads from,
//! the user's browsing session.

use std::sync::Mutex;

use crate::cookies::{parse_set_cookie_headers, set_header, CookieJar};
use crate::proxy::Proxy;
use crate::scanner::pause::PauseGate;
use crate::scanner::{crawler, http, login_form, Scope};

/// Redirects followed while logging in.
const MAX_REDIRECTS: usize = 5;
/// Linked pages searched for a login form when no login URL is given.
const MAX_LINKED_PAGES: usize = 20;

/// What the last login learned, for the session check and re-login.
#[derive(Default)]
struct LoginInfo {
    cookie_names: Vec<String>,
    login_url: Option<String>,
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

pub struct ScanSession {
    proxy: Proxy,
    jar: CookieJar,
    method: LoginMethod,
    pause: PauseGate,
    info: Mutex<LoginInfo>,
}

impl ScanSession {
    pub fn new(proxy: Proxy, method: LoginMethod, pause: PauseGate) -> Self {
        Self {
            proxy,
            jar: CookieJar::new(),
            method,
            pause,
            info: Mutex::new(LoginInfo::default()),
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
                // `set_header` ends the head with a line break; the body separator is still in `rest`.
                head = set_header(&head, "Cookie", &value)
                    .trim_end_matches("\r\n")
                    .to_string();
            }
        }
        format!("{head}{rest}")
    }

    /// Sends a request through the session and stores any cookies the response sets.
    /// Logs in with the configured method, before the crawl. `None` and `StaticHeaders` need
    /// nothing; `CurrentSession` copies the proxy's in-scope cookies; `Credentials` and `Recorded`
    /// send requests through [`ScanSession::send`] so every hop's cookies land in the jar.
    pub async fn login(&self, scope: &Scope, start_urls: &[String]) -> Result<(), String> {
        {
            let mut info = self.info.lock().expect("login info is not poisoned");
            info.cookie_names.clear();
        }
        match &self.method {
            LoginMethod::None | LoginMethod::StaticHeaders(_) => Ok(()),
            LoginMethod::CurrentSession => {
                self.copy_proxy_cookies(scope);
                Ok(())
            }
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

    fn copy_proxy_cookies(&self, scope: &Scope) {
        let mut names = Vec::new();
        for cookie in self.proxy.cookies().all() {
            let host = cookie.domain.trim_start_matches('.').to_string();
            if !scope.allows(&format!("http://{host}/")) {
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
        self.info
            .lock()
            .expect("login info is not poisoned")
            .cookie_names = names;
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
            let (status, response) = self.send(&host, port, &raw, secure, 15_000).await?;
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
    /// responses; a recorded `Cookie` header is dropped so the live jar's cookies apply instead,
    /// unless it carries markers of its own.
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
                .send(&host, port, &request, secure, 15_000)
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
        Ok(())
    }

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
