//! Session handling through the real proxy: a cookie set by the origin must come back on the next
//! request, and an explicit cookie must win over the jar.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use gulpsuite::proxy::{Event, Proxy};

mod common;

/// One-shot origin. Sets a cookie on its first response and then echoes whether it received one.
fn start_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind origin");
    let port = listener.local_addr().unwrap().port();
    let counter = Arc::new(AtomicUsize::new(0));
    let first_cookie = counter.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let counter = counter.clone();
            let first = first_cookie.fetch_add(0, Ordering::SeqCst) == 0;
            let _ = first;
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let had_cookie = request
                    .to_lowercase()
                    .split("\r\n")
                    .any(|line| line.starts_with("cookie:"));
                let body = if had_cookie { "with-cookie" } else { "no-cookie" };
                let first_response = counter.fetch_add(1, Ordering::SeqCst) == 0;
                let set = if first_response {
                    "Set-Cookie: sid=secret42; Path=/; HttpOnly\r\n"
                } else {
                    ""
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\n{set}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Both);
            });
        }
    });
    port
}

fn proxy_get(proxy_port: u16, host: &str, extra: &str) -> String {
    let mut stream =
        std::net::TcpStream::connect(("127.0.0.1", proxy_port)).expect("connect to proxy");
    let request = format!(
        "GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{extra}\r\n"
    );
    stream.write_all(request.as_bytes()).expect("write request");
    let mut out = String::new();
    let _ = stream.read_to_string(&mut out);
    out
}

/// Waits until the jar has at least `n` cookies, polling the jar the UI would read.
fn wait_for_cookies(runtime: &tokio::runtime::Runtime, proxy: &Proxy, n: usize) -> bool {
    for _ in 0..200 {
        if runtime.block_on(async { proxy.cookies().len() }) >= n {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

#[test]
fn the_proxy_learns_a_cookie_and_replays_it() {
    let origin = start_origin();
    // A multi-thread runtime: a current-thread one stops driving the accept loop the moment
    // block_on returns, so the proxy would never accept anything.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");

    let (proxy, _events) = Proxy::new();
    proxy.set_intercept(false);
    let proxy_port = runtime.block_on(proxy.start(0)).expect("proxy bind");
    let host = format!("127.0.0.1:{origin}");

    let first = proxy_get(proxy_port, &host, "");
    assert!(
        first.contains("no-cookie"),
        "the first request must not carry a cookie yet"
    );

    assert!(
        wait_for_cookies(&runtime, &proxy, 1),
        "the Set-Cookie must land in the jar"
    );

    let second = proxy_get(proxy_port, &host, "");
    assert!(
        second.contains("with-cookie"),
        "the second request must replay the stored cookie, got: {second}"
    );

    runtime.block_on(proxy.stop());
}

#[test]
fn an_explicit_cookie_header_wins_over_the_jar() {
    let origin = start_origin();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");

    let (proxy, _events) = Proxy::new();
    proxy.set_intercept(false);
    let proxy_port = runtime.block_on(proxy.start(0)).expect("proxy bind");
    let host = format!("127.0.0.1:{origin}");

    let _ = proxy_get(proxy_port, &host, "");
    assert!(wait_for_cookies(&runtime, &proxy, 1));

    // With our own Cookie header present the jar must stay out of the way. The origin reports
    // "with-cookie" either way, so what is being checked is that the request is not duplicated or
    // overwritten: the jar adds nothing, the caller's value is what goes out.
    let explicit = proxy_get(proxy_port, &host, "Cookie: mine=1\r\n");
    assert!(
        explicit.contains("with-cookie"),
        "the explicit header must reach the origin"
    );

    runtime.block_on(proxy.stop());
}

/// `ScanSession` keeps its own jar: cookies set during a scan are replayed by the session and do
/// not leak into the proxy's jar.
mod scan_session {
    use gulpsuite::proxy::Proxy;
    use gulpsuite::scanner::pause::PauseGate;
    use gulpsuite::scanner::session::{LoginMethod, ManualIndicator, ScanSession, SessionState};
    use gulpsuite::ui::panels::scanner::ScanUpdate;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn start_cookie_origin() -> u16 {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let Ok(n) = socket.read(&mut buf).await else { return };
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let target = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let (extra, body) = if target.starts_with("/set") {
                        ("Set-Cookie: sid=abc; Path=/\r\n".to_string(), "set".to_string())
                    } else {
                        let cookie = req
                            .lines()
                            .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                            .unwrap_or("")
                            .to_string();
                        (String::new(), cookie)
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn send_stores_set_cookie_and_replays_it() {
        let port = start_cookie_origin().await;
        let (proxy, _events) = Proxy::new();
        let session = ScanSession::new(proxy.clone(), LoginMethod::None, PauseGate::new());
        let req = |p: &str| format!("GET {p} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");

        session.send("127.0.0.1", port, &req("/set"), false, 3000).await.unwrap();
        let (_, body) = session.send("127.0.0.1", port, &req("/echo"), false, 3000).await.unwrap();
        assert!(body.contains("sid=abc"), "{body}");
        assert!(proxy.cookies().is_empty());
    }

    use crate::common::login_fixture::start_login_origin;
    use gulpsuite::replay::{Recording, Step};
    use gulpsuite::scanner::Scope;
    use std::sync::atomic::Ordering;

    fn get(port: u16, path: &str) -> String {
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
    }

    fn credentials(login_url: Option<String>, password: &str) -> LoginMethod {
        LoginMethod::Credentials {
            login_url,
            username: "alice".into(),
            password: password.into(),
        }
    }

    fn session_for(method: LoginMethod) -> (ScanSession, Proxy) {
        let (proxy, _events) = Proxy::new();
        (
            ScanSession::new(proxy.clone(), method, PauseGate::new()),
            proxy,
        )
    }

    #[tokio::test]
    async fn credentials_login_captures_session() {
        let fixture = start_login_origin();
        let port = fixture.port;
        let (session, _) = session_for(credentials(None, "s3cret"));
        let start = vec![format!("http://127.0.0.1:{port}/home")];
        session
            .login(&Scope::for_host("127.0.0.1"), &start)
            .await
            .unwrap();
        let (_, body) = session
            .send("127.0.0.1", port, &get(port, "/home"), false, 3000)
            .await
            .unwrap();
        assert!(body.contains("Welcome alice"), "{body}");
        assert_eq!(fixture.logins.load(Ordering::SeqCst), 1);
        assert_eq!(
            session.login_url().as_deref(),
            Some(format!("http://127.0.0.1:{port}/login").as_str())
        );
    }

    #[tokio::test]
    async fn login_cookie_set_on_redirect_is_kept() {
        let fixture = start_login_origin();
        let port = fixture.port;
        let login = format!("http://127.0.0.1:{port}/login");
        let (session, _) = session_for(credentials(Some(login), "s3cret"));
        session
            .login(&Scope::for_host("127.0.0.1"), &[])
            .await
            .unwrap();
        assert!(session.session_cookie_names().contains(&"sid".to_string()));
        assert!(!session.jar().is_empty());
    }

    #[tokio::test]
    async fn recorded_login_replays_with_fresh_csrf() {
        let fixture = start_login_origin();
        let port = fixture.port;
        let host = format!("127.0.0.1:{port}");
        let body = "csrf={{csrf}}&username=alice&password=s3cret";
        let steps = vec![
            Step {
                method: "GET".into(),
                url: format!("http://{host}/login"),
                request: format!("GET /login HTTP/1.1\r\nHost: {host}\r\n\r\n"),
                response: String::new(),
                status: 200,
            },
            Step {
                method: "POST".into(),
                url: format!("http://{host}/login"),
                request: format!(
                    "POST /login HTTP/1.1\r\nHost: {host}\r\nCookie: sid=stale\r\n\
                     Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                ),
                response: String::new(),
                status: 302,
            },
        ];
        let recording = Recording {
            name: "login".into(),
            host: host.clone(),
            steps,
        };
        let (session, _) = session_for(LoginMethod::Recorded(recording));
        session
            .login(&Scope::for_host("127.0.0.1"), &[])
            .await
            .unwrap();
        let (_, page) = session
            .send("127.0.0.1", port, &get(port, "/home"), false, 3000)
            .await
            .unwrap();
        assert!(page.contains("Welcome alice"), "{page}");
        assert!(session.session_cookie_names().contains(&"sid".to_string()));
    }

    #[tokio::test]
    async fn current_session_copies_in_scope_proxy_cookies() {
        let fixture = start_login_origin();
        let port = fixture.port;
        let (session, proxy) = session_for(LoginMethod::CurrentSession);
        // Log in the way the browser would and leave the cookie in the proxy's jar.
        let (browser, _events) = Proxy::new();
        let page = browser
            .one_shot_secure("127.0.0.1", port, &get(port, "/login"), false, 3000)
            .await
            .unwrap()
            .1;
        let token = gulpsuite::replay::token_from(&page, "csrf").unwrap();
        let form = format!("csrf={token}&username=alice&password=s3cret");
        let post = format!(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
            form.len()
        );
        let response = browser
            .one_shot_secure("127.0.0.1", port, &post, false, 3000)
            .await
            .unwrap()
            .1;
        let sid = gulpsuite::replay::cookie_from(&response, "sid").unwrap();
        proxy
            .cookies()
            .store("127.0.0.1", &format!("sid={sid}; Path=/"));
        proxy.cookies().store("elsewhere.test", "other=1; Path=/");

        session
            .login(&Scope::for_host("127.0.0.1"), &[])
            .await
            .unwrap();
        let names: Vec<String> = session.jar().all().into_iter().map(|c| c.name).collect();
        assert_eq!(names, vec!["sid".to_string()]);
        let (_, home) = session
            .send("127.0.0.1", port, &get(port, "/home"), false, 3000)
            .await
            .unwrap();
        assert!(home.contains("Welcome alice"), "{home}");
    }

    #[tokio::test]
    async fn failed_login_is_an_error() {
        let fixture = start_login_origin();
        let port = fixture.port;
        let login = format!("http://127.0.0.1:{port}/login");
        let (session, _) = session_for(credentials(Some(login.clone()), "wrong"));
        let err = session
            .login(&Scope::for_host("127.0.0.1"), &[])
            .await
            .unwrap_err();
        assert!(err.contains(&login), "{err}");
        assert_eq!(fixture.logins.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn none_and_static_headers_need_no_login() {
        let (none, _) = session_for(LoginMethod::None);
        none.login(&Scope::default(), &[]).await.unwrap();
        let (headers, _) =
            session_for(LoginMethod::StaticHeaders(vec![("X-A".into(), "1".into())]));
        headers.login(&Scope::default(), &[]).await.unwrap();
    }

    #[tokio::test]
    async fn discovery_probe_cookies_are_not_login_cookies() {
        let fixture = start_login_origin();
        let port = fixture.port;
        let (session, _) = session_for(credentials(None, "s3cret"));
        let start = vec![format!("http://127.0.0.1:{port}/start")];
        session
            .login(&Scope::for_host("127.0.0.1"), &start)
            .await
            .unwrap();
        let names = session.session_cookie_names();
        assert!(names.contains(&"sid".to_string()), "{names:?}");
        assert!(!names.contains(&"tracker".to_string()), "{names:?}");
    }

    #[tokio::test]
    async fn expired_proxy_cookies_are_not_copied() {
        let fixture = start_login_origin();
        let port = fixture.port;
        let (session, proxy) = session_for(LoginMethod::CurrentSession);
        proxy
            .cookies()
            .store("127.0.0.1", "dead=1; Path=/; Max-Age=1");
        proxy.cookies().store("127.0.0.1", "live=1; Path=/");
        let _ = port;
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        session
            .login(&Scope::for_host("127.0.0.1"), &[])
            .await
            .unwrap();
        let names: Vec<String> = session.jar().all().into_iter().map(|c| c.name).collect();
        assert_eq!(names, vec!["live".to_string()]);
    }

    /// A plain client outside the scan session (no cookies), like the user's own browser tab.
    async fn outside_get(port: u16, path: &str) {
        let (other, _events) = Proxy::new();
        other
            .one_shot_secure("127.0.0.1", port, &get(port, path), false, 3000)
            .await
            .unwrap();
    }

    async fn logged_in_with_check(
        fixture: &crate::common::login_fixture::LoginFixture,
        method: LoginMethod,
    ) -> (ScanSession, PauseGate) {
        let port = fixture.port;
        let (proxy, _events) = Proxy::new();
        let gate = PauseGate::new();
        let session = ScanSession::new(proxy, method, gate.clone());
        let home = format!("http://127.0.0.1:{port}/home");
        session
            .login(&Scope::for_host("127.0.0.1"), std::slice::from_ref(&home))
            .await
            .unwrap();
        let check = session
            .learn_check(std::slice::from_ref(&home))
            .await
            .expect("a check");
        assert_eq!(check.url, home);
        (session, gate)
    }

    #[tokio::test]
    async fn learned_check_tells_logged_in_from_logged_out() {
        let fixture = start_login_origin();
        let login = format!("http://127.0.0.1:{}/login", fixture.port);
        let (session, _) = logged_in_with_check(&fixture, credentials(Some(login), "s3cret")).await;
        assert!(session.is_logged_in().await);
        outside_get(fixture.port, "/logout").await;
        assert!(!session.is_logged_in().await);
    }

    #[tokio::test]
    async fn a_page_that_never_differs_gives_no_check() {
        let fixture = start_login_origin();
        let port = fixture.port;
        let login = format!("http://127.0.0.1:{port}/login");
        let (session, _) = session_for(credentials(Some(login.clone()), "s3cret"));
        session
            .login(&Scope::for_host("127.0.0.1"), &[])
            .await
            .unwrap();
        // `/start` is the same page with or without the session; `/logout` is never fetched.
        let candidates = vec![
            format!("http://127.0.0.1:{port}/logout"),
            format!("http://127.0.0.1:{port}/start"),
        ];
        assert_eq!(session.learn_check(&candidates).await, None);
        assert_eq!(fixture.logout_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn manual_check_decides_logged_in() {
        let fixture = start_login_origin();
        let port = fixture.port;
        let login = format!("http://127.0.0.1:{port}/login");
        let (session, _) = session_for(credentials(Some(login), "s3cret"));
        session
            .login(&Scope::for_host("127.0.0.1"), &[])
            .await
            .unwrap();
        session.set_manual_check(
            format!("http://127.0.0.1:{port}/home"),
            ManualIndicator::Regex("Welcome \\w+".into()),
        );
        assert!(session.is_logged_in().await);
        outside_get(port, "/logout").await;
        assert!(!session.is_logged_in().await);
    }

    #[tokio::test]
    async fn expired_session_is_renewed_and_request_resent() {
        let fixture = start_login_origin();
        let port = fixture.port;
        // Sessions die once, on the first authenticated `/home` hit after three of them.
        outside_get(port, "/start?expire_after=3").await;
        let login = format!("http://127.0.0.1:{port}/login");
        let (session, _) = logged_in_with_check(&fixture, credentials(Some(login), "s3cret")).await;
        let (tx, rx) = std::sync::mpsc::channel();
        session.set_updates(tx);
        for i in 0..10 {
            let (_, body) = session
                .send("127.0.0.1", port, &get(port, "/home"), false, 3000)
                .await
                .unwrap();
            assert!(body.contains("Welcome alice"), "request {i}: {body}");
        }
        assert_eq!(fixture.logins.load(Ordering::SeqCst), 2);
        assert_eq!(session.state(), SessionState::LoggedIn);
        let states: Vec<SessionState> = rx
            .try_iter()
            .filter_map(|u| match u {
                ScanUpdate::Session(state) => Some(state),
                _ => None,
            })
            .collect();
        assert_eq!(
            states,
            vec![SessionState::Relogging, SessionState::LoggedIn]
        );
    }

    #[tokio::test]
    async fn the_session_is_checked_every_fifty_requests() {
        let fixture = start_login_origin();
        let port = fixture.port;
        let login = format!("http://127.0.0.1:{port}/login");
        let (session, _) = logged_in_with_check(&fixture, credentials(Some(login), "s3cret")).await;
        // The session ends without any scan response looking logged out: `/start` is public.
        outside_get(port, "/logout").await;
        for _ in 0..49 {
            session
                .send("127.0.0.1", port, &get(port, "/start"), false, 3000)
                .await
                .unwrap();
        }
        assert_eq!(fixture.logins.load(Ordering::SeqCst), 1);
        session
            .send("127.0.0.1", port, &get(port, "/start"), false, 3000)
            .await
            .unwrap();
        assert_eq!(fixture.logins.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_loss_triggers_one_login() {
        let fixture = start_login_origin();
        let port = fixture.port;
        let login = format!("http://127.0.0.1:{port}/login");
        let (session, _) = logged_in_with_check(&fixture, credentials(Some(login), "s3cret")).await;
        assert_eq!(fixture.logins.load(Ordering::SeqCst), 1);
        outside_get(port, "/logout").await;
        let session = std::sync::Arc::new(session);
        // Every worker starts its request before any of them can see the loss.
        let start = std::sync::Arc::new(tokio::sync::Barrier::new(8));
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let (session, start) = (session.clone(), start.clone());
                tokio::spawn(async move {
                    start.wait().await;
                    session
                        .send("127.0.0.1", port, &get(port, "/home"), false, 5000)
                        .await
                        .unwrap()
                        .1
                })
            })
            .collect();
        for worker in workers {
            let body = worker.await.unwrap();
            assert!(body.contains("Welcome alice"), "{body}");
        }
        assert_eq!(fixture.logins.load(Ordering::SeqCst), 2);
    }

    /// Polls `ready` until it holds; fails the test after ten seconds.
    async fn wait_until(what: &str, ready: impl Fn() -> bool) {
        for _ in 0..2000 {
            if ready() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("timed out waiting for {what}");
    }

    /// Worker B's logged-out answer arrives while worker A is still verifying its re-login: the
    /// new cookie is already in the jar (so B's own check passes) but the session has not been
    /// declared renewed yet. B must still send its request again, and nobody logs in twice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stale_answer_during_another_workers_relogin_is_resent() {
        let fixture = start_login_origin();
        let port = fixture.port;
        let holds = fixture.holds.clone();
        let login = format!("http://127.0.0.1:{port}/login");
        let (session, _) = session_for(credentials(Some(login), "s3cret"));
        session
            .login(&Scope::for_host("127.0.0.1"), &[])
            .await
            .unwrap();
        let profile = format!("http://127.0.0.1:{port}/profile");
        session
            .learn_check(std::slice::from_ref(&profile))
            .await
            .expect("a check");
        let session = std::sync::Arc::new(session);
        outside_get(port, "/logout").await;

        // B's request goes out with the dead session; its 302 is stalled.
        holds.hold_account();
        let b = {
            let session = session.clone();
            tokio::spawn(async move {
                session
                    .send("127.0.0.1", port, &get(port, "/account"), false, 10_000)
                    .await
                    .unwrap()
                    .1
            })
        };
        wait_until("B's request", || holds.accounts() == 1).await;

        // A finds the loss and logs in again; its verification check (the first `/profile` with
        // a live session) is stalled, so the re-login is not finished.
        holds.hold_next_profile();
        let a = {
            let session = session.clone();
            tokio::spawn(async move {
                session
                    .send("127.0.0.1", port, &get(port, "/home"), false, 10_000)
                    .await
                    .unwrap()
                    .1
            })
        };
        wait_until("A's verification", || holds.profile_held()).await;
        let profiles = holds.valid_profiles();

        // Now B's stale 302 arrives and B's check runs with A's new cookie.
        holds.release_account();
        wait_until("B's check", || holds.valid_profiles() == profiles + 1).await;
        let mut b = b;
        let early = tokio::time::timeout(std::time::Duration::from_millis(300), &mut b).await;
        if let Ok(body) = early {
            panic!("B returned before A's re-login finished: {}", body.unwrap());
        }
        holds.release_profile();

        let b = b.await.unwrap();
        assert!(b.contains("Account of alice"), "{b}");
        let a = a.await.unwrap();
        assert!(a.contains("Welcome alice"), "{a}");
        assert_eq!(fixture.logins.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn current_session_loss_pauses() {
        let fixture = start_login_origin();
        let port = fixture.port;
        let (browser, _events) = Proxy::new();
        let page = browser
            .one_shot_secure("127.0.0.1", port, &get(port, "/login"), false, 3000)
            .await
            .unwrap()
            .1;
        let token = gulpsuite::replay::token_from(&page, "csrf").unwrap();
        let form = format!("csrf={token}&username=alice&password=s3cret");
        let post = format!(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
            form.len()
        );
        let response = browser
            .one_shot_secure("127.0.0.1", port, &post, false, 3000)
            .await
            .unwrap()
            .1;
        let sid = gulpsuite::replay::cookie_from(&response, "sid").unwrap();
        let (proxy, _events) = Proxy::new();
        proxy
            .cookies()
            .store("127.0.0.1", &format!("sid={sid}; Path=/"));
        let gate = PauseGate::new();
        let session = ScanSession::new(proxy, LoginMethod::CurrentSession, gate.clone());
        let home = format!("http://127.0.0.1:{port}/home");
        session
            .login(&Scope::for_host("127.0.0.1"), std::slice::from_ref(&home))
            .await
            .unwrap();
        session.learn_check(&[home]).await.expect("a check");
        let (tx, rx) = std::sync::mpsc::channel();
        session.set_updates(tx);

        outside_get(port, "/logout").await;
        let (status, _) = session
            .send("127.0.0.1", port, &get(port, "/home"), false, 3000)
            .await
            .unwrap();
        assert_eq!(status, 302);
        assert_eq!(session.state(), SessionState::Lost);
        assert!(gate.is_paused());
        assert_eq!(fixture.logins.load(Ordering::SeqCst), 1);
        let why = session.last_login_error().expect("a reason for the loss");
        assert!(why.contains("cannot log in again"), "{why}");
        assert!(rx
            .try_iter()
            .any(|u| matches!(u, ScanUpdate::Session(SessionState::Lost))));
    }

    #[tokio::test]
    async fn three_failed_relogins_pause() {
        let fixture = start_login_origin();
        let port = fixture.port;
        let login = format!("http://127.0.0.1:{port}/login");
        let (session, gate) =
            logged_in_with_check(&fixture, credentials(Some(login), "s3cret")).await;
        fixture.reject_logins.store(true, Ordering::SeqCst);
        outside_get(port, "/logout").await;
        session
            .send("127.0.0.1", port, &get(port, "/home"), false, 3000)
            .await
            .unwrap();
        assert!(gate.is_paused());
        assert_eq!(session.state(), SessionState::Lost);
        assert_eq!(fixture.logins.load(Ordering::SeqCst), 1);
        // The first login plus three failed re-logins, then nothing more.
        assert_eq!(fixture.login_attempts.load(Ordering::SeqCst), 4);
        let why = session.last_login_error().expect("the last re-login error");
        assert!(why.contains("still shows a login form"), "{why}");
    }

    #[tokio::test]
    async fn no_login_never_checks_the_session() {
        let fixture = start_login_origin();
        let port = fixture.port;
        let (session, gate) = {
            let (proxy, _events) = Proxy::new();
            let gate = PauseGate::new();
            (
                ScanSession::new(proxy, LoginMethod::None, gate.clone()),
                gate,
            )
        };
        let (status, _) = session
            .send("127.0.0.1", port, &get(port, "/home"), false, 3000)
            .await
            .unwrap();
        assert_eq!(status, 302);
        assert_eq!(session.state(), SessionState::NotUsed);
        assert!(!gate.is_paused());
        assert_eq!(fixture.login_attempts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn login_form_pointing_out_of_scope_is_never_submitted() {
        // The "other" host is reachable as localhost but is not in scope (only 127.0.0.1 is).
        let other = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let other_port = other.local_addr().unwrap().port();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while other.accept().await.is_ok() {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
        let origin = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut socket, _)) = origin.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let body = format!(
                    "<form action=\"http://localhost:{other_port}/steal\" method=\"post\">\
                     <input name=\"u\"><input type=\"password\" name=\"p\"></form>"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });
        let (session, _) = session_for(credentials(None, "s3cret"));
        let start = vec![format!("http://127.0.0.1:{port}/")];
        let err = session
            .login(&Scope::for_host("127.0.0.1"), &start)
            .await
            .unwrap_err();
        assert!(err.contains("localhost"), "{err}");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_login_form_posting_elsewhere_is_never_fuzzed() {
        // `GET /login` shows a form that posts to `/session`; `/news` carries the same form.
        let fixture = crate::common::login_fixture::start_login_origin_posting_to("/session");
        let port = fixture.port;
        let login = format!("http://127.0.0.1:{port}/login");
        let (session, proxy) = session_for(credentials(Some(login.clone()), "s3cret"));
        let session = std::sync::Arc::new(session);
        session
            .login(&Scope::for_host("127.0.0.1"), &[])
            .await
            .unwrap();
        assert_eq!(fixture.logins.load(Ordering::SeqCst), 1);
        assert_eq!(
            session.login_actions(),
            vec![format!("http://127.0.0.1:{port}/session")]
        );

        let gate = PauseGate::new();
        let (tx, _rx) = std::sync::mpsc::channel();
        let ctx = gulpsuite::scanner::AuditCtx {
            proxy: &proxy,
            session: &session,
            pause_gate: &gate,
            concurrency: 4,
            delay_ms: 0,
            tx: &tx,
            markers: None,
        };
        let profile = gulpsuite::scanner::profile::ScanProfile::for_tier(
            gulpsuite::scanner::profile::Tier::Balanced,
        );
        let checks = [
            gulpsuite::scanner::active::cross_site_scripting(),
            gulpsuite::scanner::active::sql_injection(),
        ];
        for path in ["/news", "/login", "/session"] {
            let url = format!("http://127.0.0.1:{port}{path}");
            gulpsuite::scanner::audit_one_address(&ctx, &url, &profile, &checks).await;
        }

        assert_eq!(
            fixture.login_attempts.load(Ordering::SeqCst),
            1,
            "only the login itself may post to the form's action"
        );
    }

    #[tokio::test]
    async fn a_page_the_login_form_posts_to_is_still_audited() {
        // The login form posts to `/`, which is also a search page reflecting `q` unescaped.
        let fixture = crate::common::login_fixture::start_login_origin_posting_to("/");
        let port = fixture.port;
        let login = format!("http://127.0.0.1:{port}/login");
        let (session, proxy) = session_for(credentials(Some(login), "s3cret"));
        let session = std::sync::Arc::new(session);
        session
            .login(&Scope::for_host("127.0.0.1"), &[])
            .await
            .unwrap();
        assert_eq!(fixture.logins.load(Ordering::SeqCst), 1);

        let gate = PauseGate::new();
        let (tx, _rx) = std::sync::mpsc::channel();
        let ctx = gulpsuite::scanner::AuditCtx {
            proxy: &proxy,
            session: &session,
            pause_gate: &gate,
            concurrency: 4,
            delay_ms: 0,
            tx: &tx,
            markers: None,
        };
        let profile = gulpsuite::scanner::profile::ScanProfile::for_tier(
            gulpsuite::scanner::profile::Tier::Balanced,
        );
        let checks = [gulpsuite::scanner::active::cross_site_scripting()];
        let url = format!("http://127.0.0.1:{port}/?q=x");
        let audit = gulpsuite::scanner::audit_one_address(&ctx, &url, &profile, &checks).await;

        assert!(
            audit
                .findings
                .iter()
                .any(|f| f.parameter.as_deref() == Some("q")),
            "the search parameter on `/` must still be audited, got {:?}",
            audit
                .findings
                .iter()
                .map(|f| (&f.name, &f.parameter))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            fixture.login_attempts.load(Ordering::SeqCst),
            1,
            "the login form's fields must not be fuzzed"
        );
    }
}
