//! Logged-in scans end to end, through [`run_scan`], the entry the Scan launcher uses: log in, crawl
//! and audit as the user, find a reflected XSS that only a logged-in user can reach, survive a
//! session that expires mid-scan, and pause (sending nothing) when a browser session is lost.

use std::sync::atomic::Ordering;
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use gulpsuite::proxy::Proxy;
use gulpsuite::replay::{Recording, Step};
use gulpsuite::scanner::pause::PauseGate;
use gulpsuite::scanner::profile::{ScanProfile, Tier};
use gulpsuite::scanner::session::{LoginMethod, SessionState};
use gulpsuite::scanner::{Finding, Scope};
use gulpsuite::ui::panels::scanner::{run_scan, ScanJob, ScanUpdate};

mod common;
use common::login_fixture::{start_login_origin, LoginFixture};

/// How long a whole scan may take before the test gives up (Windows CI is slow).
const SCAN_DEADLINE: Duration = Duration::from_secs(180);
const XSS: &str = "Cross-site scripting (reflected)";

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("runtime")
}

/// A scan of `start` on the fixture, set up as the launcher would: one host in scope, the
/// Lightweight tier, and only the reflected XSS rule so the test stays quick.
fn job(port: u16, start: &str, login: LoginMethod, proxy: &Arc<Proxy>) -> ScanJob {
    let mut scope = Scope::for_host("127.0.0.1");
    scope.max_depth = 2;
    scope.max_pages = 50;
    let mut job = ScanJob::new(
        vec![format!("http://127.0.0.1:{port}{start}")],
        scope,
        ScanProfile::for_tier(Tier::Lightweight),
        login,
        proxy.clone(),
        PauseGate::new(),
    );
    job.enabled_checks = [XSS.to_string()].into_iter().collect();
    job
}

/// Runs `job` on its own thread, like the launcher does, and hands back its updates.
fn spawn(job: ScanJob) -> Receiver<ScanUpdate> {
    let (tx, rx) = channel();
    std::thread::spawn(move || runtime().block_on(run_scan(job, tx)));
    rx
}

/// What a finished scan reported.
struct Outcome {
    findings: Vec<Finding>,
    states: Vec<SessionState>,
    login_failed: Option<String>,
}

/// Reads updates until the scan is done.
fn finish(rx: &Receiver<ScanUpdate>, mut states: Vec<SessionState>) -> Outcome {
    let deadline = Instant::now() + SCAN_DEADLINE;
    let mut login_failed = None;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(ScanUpdate::Done { findings, .. }) => {
                return Outcome {
                    findings,
                    states,
                    login_failed,
                }
            }
            Ok(ScanUpdate::Session(state)) => states.push(state),
            Ok(ScanUpdate::LoginFailed(why)) => login_failed = Some(why),
            Ok(_) => {}
            Err(e) => panic!("the scan did not finish in time: {e:?}"),
        }
    }
}

fn get(port: u16, path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
}

/// Logs in the way the user does in the built-in browser and returns the new `sid`.
fn browser_login(port: u16) -> String {
    runtime().block_on(async {
        let (browser, _events) = Proxy::new();
        let page = browser
            .one_shot_secure("127.0.0.1", port, &get(port, "/login"), false, 5_000)
            .await
            .expect("login page")
            .1;
        let token = gulpsuite::replay::token_from(&page, "csrf").expect("csrf token");
        let form = format!("csrf={token}&username=alice&password=s3cret");
        let post = format!(
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
            form.len()
        );
        let response = browser
            .one_shot_secure("127.0.0.1", port, &post, false, 5_000)
            .await
            .expect("login post")
            .1;
        gulpsuite::replay::cookie_from(&response, "sid").expect("sid cookie")
    })
}

/// A recording of the login: fetch the form, then post it with the live CSRF token.
fn recorded_login(port: u16) -> Recording {
    let host = format!("127.0.0.1:{port}");
    let body = "csrf={{csrf}}&username=alice&password=s3cret";
    Recording {
        name: "login".into(),
        host: host.clone(),
        steps: vec![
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
                    "POST /login HTTP/1.1\r\nHost: {host}\r\n\
                     Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                ),
                response: String::new(),
                status: 302,
            },
        ],
    }
}

fn credentials() -> LoginMethod {
    LoginMethod::Credentials {
        login_url: None,
        username: "alice".into(),
        password: "s3cret".into(),
    }
}

/// The reflected XSS on `/home/search`, parameter `q`, if the scan reported it.
fn search_xss(findings: &[Finding]) -> Option<&Finding> {
    findings.iter().find(|f| {
        f.name == XSS && f.url.contains("/home/search") && f.parameter.as_deref() == Some("q")
    })
}

fn assert_finds_search_xss(label: &str, fixture: &LoginFixture, outcome: &Outcome) {
    assert!(
        outcome.login_failed.is_none(),
        "{label}: login failed: {:?}",
        outcome.login_failed
    );
    assert!(
        search_xss(&outcome.findings).is_some(),
        "{label}: no reflected XSS on /home/search q: {:#?}",
        outcome
            .findings
            .iter()
            .map(|f| (&f.name, &f.url, &f.parameter))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        fixture.logout_hits.load(Ordering::SeqCst),
        0,
        "{label}: the scan requested the logout URL"
    );
}

#[test]
fn xss_behind_login_is_found_with_each_login_method() {
    // Username and password: the login form is found from the start URL (which redirects to it).
    {
        let fixture = start_login_origin();
        let (proxy, _events) = Proxy::new();
        let proxy = Arc::new(proxy);
        let outcome = finish(
            &spawn(job(fixture.port, "/home", credentials(), &proxy)),
            vec![],
        );
        assert_finds_search_xss("Username and password", &fixture, &outcome);
        assert!(fixture.logins.load(Ordering::SeqCst) >= 1);
    }

    // Recorded login: replayed with a fresh CSRF token.
    {
        let fixture = start_login_origin();
        let (proxy, _events) = Proxy::new();
        let proxy = Arc::new(proxy);
        let method = LoginMethod::Recorded(recorded_login(fixture.port));
        let outcome = finish(&spawn(job(fixture.port, "/home", method, &proxy)), vec![]);
        assert_finds_search_xss("Recorded login", &fixture, &outcome);
        assert!(fixture.logins.load(Ordering::SeqCst) >= 1);
    }

    // Static headers: a Cookie header with a live session.
    {
        let fixture = start_login_origin();
        let sid = browser_login(fixture.port);
        let (proxy, _events) = Proxy::new();
        let proxy = Arc::new(proxy);
        let method = LoginMethod::StaticHeaders(vec![("Cookie".into(), format!("sid={sid}"))]);
        let outcome = finish(&spawn(job(fixture.port, "/home", method, &proxy)), vec![]);
        assert_finds_search_xss("Static headers", &fixture, &outcome);
    }

    // Current session: the browser's cookie sits in the proxy jar.
    {
        let fixture = start_login_origin();
        let sid = browser_login(fixture.port);
        let (proxy, _events) = Proxy::new();
        let proxy = Arc::new(proxy);
        proxy
            .cookies()
            .store("127.0.0.1", &format!("sid={sid}; Path=/"));
        let outcome = finish(
            &spawn(job(
                fixture.port,
                "/home",
                LoginMethod::CurrentSession,
                &proxy,
            )),
            vec![],
        );
        assert_finds_search_xss("Current session", &fixture, &outcome);
        // The scan's own jar is separate: the browser's cookie is not replaced or joined.
        let names: Vec<String> = proxy.cookies().all().into_iter().map(|c| c.name).collect();
        assert_eq!(names, vec!["sid".to_string()]);
    }
}

#[test]
fn scan_survives_session_expiry() {
    let fixture = start_login_origin();
    let (proxy, _events) = Proxy::new();
    let proxy = Arc::new(proxy);
    let outcome = finish(
        &spawn(job(
            fixture.port,
            "/home?expire_after=5",
            credentials(),
            &proxy,
        )),
        vec![],
    );
    assert_finds_search_xss("Session expiry", &fixture, &outcome);
    assert!(
        fixture.logins.load(Ordering::SeqCst) >= 2,
        "the session expired, so the scan must have logged in again"
    );
    assert!(
        outcome.states.contains(&SessionState::Relogging),
        "{:?}",
        outcome.states
    );
    assert!(
        !outcome.states.contains(&SessionState::Lost),
        "{:?}",
        outcome.states
    );
    assert_eq!(fixture.logout_hits.load(Ordering::SeqCst), 0);
}

#[test]
fn current_session_expiry_pauses_the_scan() {
    let fixture = start_login_origin();
    let port = fixture.port;
    let sid = browser_login(port);
    let (proxy, _events) = Proxy::new();
    let proxy = Arc::new(proxy);
    proxy
        .cookies()
        .store("127.0.0.1", &format!("sid={sid}; Path=/"));
    let mut job = job(
        port,
        "/home?expire_after=5",
        LoginMethod::CurrentSession,
        &proxy,
    );
    // One request at a time, so nothing is in flight once the session is reported lost.
    job.concurrency = 1;
    let gate = job.pause_gate.clone();
    let session = job.session();
    let rx = spawn(job);

    // Wait for the session to be lost.
    let deadline = Instant::now() + SCAN_DEADLINE;
    let mut states = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(ScanUpdate::Session(state)) => {
                states.push(state);
                if state == SessionState::Lost {
                    break;
                }
            }
            Ok(ScanUpdate::Done { .. }) => panic!("the scan ended without losing its session"),
            Ok(_) => {}
            Err(e) => panic!("the session was never reported lost: {e:?}"),
        }
    }
    assert!(gate.is_paused(), "a lost browser session pauses the scan");

    // Paused: nothing reaches the origin.
    let paused_at = fixture.requests.load(Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(1_500));
    assert_eq!(
        fixture.requests.load(Ordering::SeqCst),
        paused_at,
        "requests reached the origin while the scan was paused"
    );
    // The rule that saw the logged-out answer may still report on it, but the scan cannot finish.
    let mut pending = Vec::new();
    while let Ok(update) = rx.try_recv() {
        assert!(
            !matches!(update, ScanUpdate::Done { .. }),
            "the scan finished while paused"
        );
        pending.push(update);
    }
    for update in pending {
        if let ScanUpdate::Session(state) = update {
            states.push(state);
        }
    }

    // The user logs in again in the browser and resumes, as the Dashboard's Resume does.
    let sid = browser_login(port);
    proxy
        .cookies()
        .store("127.0.0.1", &format!("sid={sid}; Path=/"));
    runtime()
        .block_on(session.renew())
        .expect("renew copies the browser session again");
    let resumed_at = fixture.requests.load(Ordering::SeqCst);
    gate.resume();

    let outcome = finish(&rx, states);
    assert!(
        fixture.requests.load(Ordering::SeqCst) > resumed_at,
        "the resumed scan sent no more requests"
    );
    assert!(
        outcome
            .states
            .ends_with(&[SessionState::Lost, SessionState::LoggedIn]),
        "{:?}",
        outcome.states
    );
    assert_eq!(fixture.logout_hits.load(Ordering::SeqCst), 0);
}
