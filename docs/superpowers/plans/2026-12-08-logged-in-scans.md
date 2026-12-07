# Logged-in Scans Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Scans crawl and audit as a signed-in user, keep checking the session, and log in again (or pause) when it is lost.

**Architecture:** A new `scanner::session::ScanSession` owns a per-scan cookie jar, static headers, the login method and the session check. Every crawl and audit request goes through `ScanSession::send`, which replaces the direct `Proxy::one_shot_secure` calls. Login runs before the crawl; the old after-crawl `POST /login` is removed.

**Tech Stack:** Rust 2021, tokio, egui 0.33 / egui_kittest; existing `cookies::CookieJar`, `replay.rs`, `scanner::pause::PauseGate`.

**Spec:** `docs/superpowers/specs/2026-12-07-logged-in-scans-and-js-crawl-design.md` (Part 1). Read it before starting.

All paths below are relative to the repo root; Rust paths are under `engine/`. Run cargo from `engine/`.

## Global Constraints

- MIT code only. Never copy or translate code from other scanners (ZAP, open-source suites under AGPL); reimplement behaviour.
- No new crates.
- `ScanSession::send(&self, host: &str, port: u16, raw: &str, secure: bool, timeout_ms: u64) -> Result<(u16, String), String>`: same arguments and result as `Proxy::one_shot_secure`.
- Each scan has its own cookie jar; scan traffic never writes to `Proxy::cookies()`.
- A header the request already carries wins over the jar and the static headers.
- Session check runs every **50** scan requests and immediately after a logged-out-looking response.
- Automatic check: up to **5** in-scope candidate pages, start URLs first.
- Re-login: one at a time (lock); re-send the detecting request **once**; **3** failed re-logins in a row pause the scan.
- Logout pattern (case-insensitive): `logout|log-out|signout|sign-out|logoff|log-off|signoff|endsession|end-session`.
- Banner copy: `Session lost. Log in again in the browser, then resume.`
- Session states shown on the task Summary: `Logged in`, `Re-logging in`, `Lost (paused)`, `Not used`.
- Tests must pass on Linux, macOS and Windows (`cross-platform-tests.yml`).

## Review Focus

1. A site that sets a session cookie with `Path=/app` or `Domain=.example.test`: the jar must replay it only where the browser would (covered by `CookieJar::for_request`; add `send_respects_cookie_path_and_domain` in Task 1).
2. Two audit workers detecting loss at the same moment: exactly one login runs (`concurrent_loss_triggers_one_login`, Task 3).
3. A login form whose username field is `type=email` or comes *after* a hidden CSRF input: detection still picks it (`login_form_with_email_field_and_leading_hidden_token`, Task 2).
4. A login that redirects (302 → `/dashboard`) and sets the cookie on the redirect response, not the final one: cookie captured (`login_cookie_set_on_redirect_is_kept`, Task 2).
5. Static headers with a `Cookie:` line plus jar cookies from the scan: one merged `Cookie` header, no duplicates (`static_cookie_and_jar_cookies_merge_into_one_header`, Task 1).

---

### Task 1: `ScanSession` core — jar, headers, `send`

**Files:**
- Create: `engine/src/scanner/session.rs`
- Modify: `engine/src/scanner/mod.rs:11-18` (add `pub mod session;`)
- Test: in-module `#[cfg(test)] mod tests` in `session.rs`, plus `engine/tests/session_e2e.rs`

**Interfaces:**
- Consumes: `Proxy::one_shot_secure`, `CookieJar::{new, store, header}`, `cookies::parse_set_cookie_headers`, `cookies::set_header`.
- Produces:
  ```rust
  pub enum LoginMethod {
      None,
      CurrentSession,
      Credentials { login_url: Option<String>, username: String, password: String },
      Recorded(crate::replay::Recording),
      StaticHeaders(Vec<(String, String)>),
  }
  pub enum SessionState { NotUsed, LoggedIn, Relogging, Lost }
  pub struct ScanSession { /* proxy: Proxy, jar: CookieJar, method, check, state, counters, relogin lock, pause: PauseGate, tx */ }
  impl ScanSession {
      pub fn new(proxy: Proxy, method: LoginMethod, pause: PauseGate) -> Self;
      pub fn jar(&self) -> &CookieJar;
      pub fn state(&self) -> SessionState;
      pub fn prepare(&self, raw: &str, host: &str, secure: bool) -> String; // pure: adds cookies + static headers
      pub async fn send(&self, host: &str, port: u16, raw: &str, secure: bool, timeout_ms: u64) -> Result<(u16, String), String>;
  }
  ```
  `send` in this task: `prepare` → `one_shot_secure` → store every `Set-Cookie` into the jar under `host`. Session check and re-login hooks are added in Task 3.

- [ ] **Step 1: Write failing unit tests** in `session.rs`:
  - `prepare_adds_jar_cookies_for_matching_host_and_path` — jar has `sid=1` for `app.test` path `/`; `prepare("GET /x HTTP/1.1\r\nHost: app.test\r\n\r\n", "app.test", false)` contains `Cookie: sid=1`.
  - `explicit_cookie_header_wins_over_jar` — raw already has `Cookie: probe=<x>`; result keeps `probe=<x>` and does not contain `sid=`.
  - `static_headers_are_added_unless_present` — `StaticHeaders([("Authorization","Bearer t")])` adds the line; a raw with its own `Authorization` keeps its own.
  - `static_cookie_and_jar_cookies_merge_into_one_header` — static `Cookie: a=1` + jar `sid=2` → exactly one `Cookie:` line containing both.
  - `send_respects_cookie_path_and_domain` — jar cookie `k=v; Path=/app`; `prepare` for `/other` has no `k=`, for `/app/x` has it.
- [ ] **Step 2: Run** `cargo test --lib scanner::session` — expect compile failure (module missing).
- [ ] **Step 3: Implement** `session.rs` per the Interfaces block; parse the request path from the request line for `CookieJar::header(host, path, secure)`.
- [ ] **Step 4: Write e2e** `engine/tests/session_e2e.rs::send_stores_set_cookie_and_replays_it` — a local tokio origin answers `/set` with `Set-Cookie: sid=abc` and `/echo` with the request's `Cookie` header in the body; two `send` calls; second body contains `sid=abc`; `Proxy::cookies().is_empty()` stays true.
- [ ] **Step 5: Run** `cargo test --lib scanner::session && cargo test --test session_e2e` — PASS.
- [ ] **Step 6: Commit** `feat(scanner): per-scan session with its own cookie jar`.

### Task 2: Login methods

**Files:**
- Modify: `engine/src/scanner/session.rs`
- Create: `engine/src/scanner/login_form.rs` (pure HTML login-form detection)
- Test: in-module tests in both files; `engine/tests/session_e2e.rs`

**Interfaces:**
- Consumes: Task 1; `crawler::forms_with_actions`/`attribute` helpers where they fit; `replay::{substitute, token_from, cookie_from}`; `Proxy::cookies().all()`; `Scope::allows`.
- Produces:
  ```rust
  // login_form.rs
  pub struct LoginForm { pub action: String, pub get: bool, pub username_field: String, pub password_field: String, pub fields: Vec<(String, String)> }
  pub fn find_login_form(page_url: &str, html: &str) -> Option<LoginForm>;
  // session.rs
  impl ScanSession {
      pub async fn login(&self, scope: &Scope, start_urls: &[String]) -> Result<(), String>;
      pub fn session_cookie_names(&self) -> Vec<String>; // cookies set by the last login
      pub fn login_url(&self) -> Option<String>;
  }
  ```
  Behaviour per method is the spec's "Login methods" table. `Credentials { login_url: None }` fetches each start URL (through `send`) and its in-scope links one level deep until `find_login_form` returns `Some`. Redirects are followed up to 5 hops, storing cookies from every hop. `CurrentSession` copies `Proxy::cookies().all()` whose domain is in scope. `None` → `Ok(())`, state `NotUsed`.

- [ ] **Step 1: Failing tests** in `login_form.rs`:
  - `finds_password_and_preceding_text_field` — `<form action="/login" method="post"><input name="user"><input type="password" name="pass"></form>` → `username_field == "user"`, `password_field == "pass"`, `get == false`, action resolved to absolute URL.
  - `login_form_with_email_field_and_leading_hidden_token` — hidden `csrf=t1` first, then `type=email name=email`, then password → username `email`, `fields` contains `("csrf","t1")`.
  - `page_without_password_field_has_no_login_form`.
- [ ] **Step 2: Failing e2e tests** in `session_e2e.rs` against one fixture origin, `start_login_origin() -> LoginFixture` in `engine/tests/common/login_fixture.rs` (used with `mod common;`; `LoginFixture { port, logins: Arc<AtomicUsize>, logout_hits: Arc<AtomicUsize> }`, query `?expire_after=N` on the first request sets expiry), so the later e2e files reuse it: `GET /login` serves a form with a per-request CSRF token; `POST /login` with right token + `alice`/`s3cret` answers `302 Location: /home` with `Set-Cookie: sid=<random>`; `/home` shows `Welcome alice` only with a valid `sid`, otherwise `302 /login`.
  - `credentials_login_captures_session` — after `login`, `send` of `/home` body contains `Welcome alice`.
  - `login_cookie_set_on_redirect_is_kept` — same fixture; `session_cookie_names()` contains `"sid"`.
  - `recorded_login_replays_with_fresh_csrf` — a `Recording` of GET `/login` + POST `/login` with a stale token; after `login`, `/home` is logged in.
  - `current_session_copies_in_scope_proxy_cookies` — put `sid` (valid) and `other=1` for an out-of-scope host into `Proxy::cookies()`; only `sid` lands in `session.jar()`.
  - `failed_login_is_an_error` — wrong password → `login` returns `Err` whose text names the login URL.
- [ ] **Step 3: Run** `cargo test --lib scanner::login_form && cargo test --test session_e2e` — FAIL.
- [ ] **Step 4: Implement** `find_login_form` and `ScanSession::login`. Recorded login substitutes `{{csrf}}` from the previous step's live response with `token_from` and `{{cookie:name}}` with `cookie_from`, matching `ui/panels/replayer.rs:230-300`.
- [ ] **Step 5: Run** both commands — PASS.
- [ ] **Step 6: Commit** `feat(scanner): log in with credentials, a recording, the browser session or headers`.

### Task 3: Session check, loss detection, re-login

**Files:**
- Modify: `engine/src/scanner/session.rs`
- Test: in-module tests; `engine/tests/session_e2e.rs`

**Interfaces:**
- Consumes: Tasks 1–2; `replay::looks_like_login` logic (apply its login-form heuristic to a single response body; extract a `pub fn body_has_login_form(body: &str) -> bool` in `login_form.rs` if needed).
- Produces:
  ```rust
  pub struct SessionCheck { pub url: String, pub logged_in: Signature, pub manual: Option<ManualIndicator> }
  pub struct Signature { pub status: u16, pub redirect: Option<String>, pub login_form: bool }
  pub enum ManualIndicator { Text(String), Regex(String) }
  impl ScanSession {
      pub async fn learn_check(&self, candidates: &[String]) -> Option<SessionCheck>; // stores it too
      pub fn set_manual_check(&self, url: String, indicator: ManualIndicator);
      pub fn looks_logged_out(&self, status: u16, response: &str) -> bool;
      pub async fn is_logged_in(&self) -> bool;
  }
  ```
  `send` now: count requests; after the response, if `looks_logged_out` or the count hits a multiple of 50, run `is_logged_in`; on `false` → re-login path (spec "On loss"). `Relogging` while the lock is held; `Lost` + `PauseGate::pause()` for methods that cannot log in again or after 3 failures. Emit state changes as `ScanUpdate::Session(SessionState)` (added in Task 5) through an optional `Sender` set with `pub fn set_updates(&self, tx: std::sync::mpsc::Sender<ScanUpdate>)`.
  `learn_check` picks the candidate with the strongest difference: status differs > redirect to login > login form only when logged out > largest body-length difference (must be > 10% of the larger body, otherwise `None`).

- [ ] **Step 1: Failing unit tests:**
  - `check_prefers_status_difference_over_length` / `no_difference_means_no_check` — pure scoring function `fn score(with: &Response, without: &Response) -> Option<u32>` over `scanner::http::parse_response` results.
  - `redirect_to_login_looks_logged_out` — after a check with `login_url = /login`, `looks_logged_out(302, "...Location: /login...")` is true; a 302 to `/home` is false.
  - `manual_regex_indicator_decides` — manual `Regex("Welcome \\w+")`.
- [ ] **Step 2: Failing e2e tests** (extend the fixture with `?expire_after=N`: the server drops `sid` after N authenticated requests):
  - `expired_session_is_renewed_and_request_resent` — credentials method, N=3, ten `send`s to `/home`: every body contains `Welcome alice`; fixture saw exactly 2 logins.
  - `concurrent_loss_triggers_one_login` — 8 concurrent `send`s after expiry → fixture saw one extra login.
  - `current_session_loss_pauses` — `CurrentSession`, expire → `state() == Lost`, `PauseGate::is_paused()`.
  - `three_failed_relogins_pause` — fixture rejects logins after the first → paused, `Lost`.
- [ ] **Step 3: Run** — FAIL. **Step 4: Implement.** **Step 5: Run** `cargo test --lib scanner::session && cargo test --test session_e2e` — PASS.
- [ ] **Step 6: Commit** `feat(scanner): check the scan session and log in again when it is lost`.

### Task 4: Protect the session — logout and session-token filters

**Files:**
- Modify: `engine/src/scanner/session.rs` (pure filters), `engine/src/scanner/crawler.rs` (`crawl` skip; `injection_points` filter), `engine/src/scanner/mod.rs` (audit skips login URL)
- Test: in-module tests

**Interfaces:**
- Produces (used again by the JavaScript crawl plan):
  ```rust
  pub fn is_logout_url(url: &str) -> bool;          // pattern from Global Constraints on path + query
  pub fn is_logout_text(text: &str) -> bool;        // same pattern, for link text / labels
  pub fn is_csrf_field(name: &str) -> bool;         // csrf|xsrf|_token|authenticity_token|__requestverificationtoken (case-insensitive)
  ```
  `crawl` skips links where `is_logout_url(url)` or the anchor text `is_logout_text` (report `Progress::Skipped { reason: "logout" }`). `injection_points` drops points named like a session cookie (`ScanSession::session_cookie_names`) or `is_csrf_field`, and drops POST forms whose action equals `ScanSession::login_url()`.

- [ ] **Step 1: Failing tests:** `logout_urls_are_recognised` (`/logout`, `/account/sign-out?x=1`, `/api/endSession` → true; `/blog/logging-in-tips`, `/catalog` → false), `csrf_fields_are_recognised`, `crawler_does_not_follow_logout_links` (existing crawler e2e fixture style in `tests/scanner_e2e.rs`: page links `/logout`; fixture records it is never requested), `session_cookie_is_not_an_insertion_point`.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Run** `cargo test --lib scanner && cargo test --test scanner_e2e` — PASS.
- [ ] **Step 5: Commit** `feat(scanner): never crawl logout links or fuzz the session`.

### Task 5: Route the crawl and audit through the session; login before the crawl

**Files:**
- Modify: `engine/src/scanner/crawler.rs:386-460` (`crawl` takes `&ScanSession`; send via `session.send`), `engine/src/scanner/mod.rs:277-287` (`AuditCtx.session: &'a ScanSession`) and send sites `:430`, `:508`, `:566`, `:664`, `:752`, `refetch_for_stored_markers`
- Modify: `engine/src/ui/panels/scanner.rs` — `start()` `:3619-3945` (build `ScanSession`, `login`, `learn_check`/manual check before crawl; remove the after-crawl `POST /login` at `:3884-3899`; baseline fetch, BChecks and stored-XSS refetch use `session.send`); `ScanUpdate` `:4242` gains `Session(SessionState)`
- Modify: `engine/src/ui/app.rs:1281-1350` (handle `ScanUpdate::Session`: store on `ScannerPanel.session_state`, Event log entry on `Relogging`/`Lost`)
- Modify: every caller of `crawl(...)` and `AuditCtx { .. }` in `engine/src`, `engine/tests`, `engine/examples` (pass `&ScanSession::new(proxy.clone(), LoginMethod::None, gate.clone())`)
- Test: existing `tests/scanner_e2e.rs` must keep passing; new test there.

**Interfaces:**
- Consumes: Tasks 1–4.
- Produces: `crawl(seed, scope, session: &ScanSession, on_progress, gate) -> Coverage` (the `proxy` parameter is replaced by `session`); `AuditCtx { proxy, session, pause_gate, concurrency, delay_ms, tx, markers }`; `ScannerPanel.session_state: SessionState`.
  Login failure: `start()` sends `ScanUpdate::Done { findings: vec![], pages: vec![] }` preceded by `ScanUpdate::Progress(format!("Login failed: {e}"))` and sends no audit traffic.

- [ ] **Step 1: Failing test** `tests/scanner_e2e.rs::a_cookie_set_on_first_visit_is_sent_on_later_requests` — origin sets `visited=1` on `/`, and `/next` reflects `q` only when `visited=1` is present; crawl + audit with `LoginMethod::None` finds the reflected XSS on `/next`.
- [ ] **Step 2: Run** `cargo test --test scanner_e2e a_cookie_set_on_first_visit` — FAIL.
- [ ] **Step 3: Implement** the signature changes and call-site updates; replace every scanner use of `one_shot_secure` (check with `grep -n one_shot_secure engine/src/scanner engine/src/ui/panels/scanner.rs` — only the session module may remain).
- [ ] **Step 4: Run** `cargo test` (whole workspace) — PASS.
- [ ] **Step 5: Commit** `feat(scanner): send every scan request through the scan session`.

### Task 6: Launcher and dashboard UI

**Files:**
- Modify: `engine/src/ui/panels/scanner.rs` — state `:861-869` and the Application login step `draw…` at `:2471-2608`; saved-launcher migration
- Modify: `engine/src/ui/panels/dashboard.rs` — task Summary (session state row), banner when `Lost`
- Test: `engine/tests/ui_parity.rs` (kittest)

**Interfaces:**
- Consumes: Task 5 (`ScannerPanel.session_state`), `project::SavedRecording`.
- Produces: `ScannerPanel` fields
  ```rust
  pub login_mode: LoginMode,            // enum LoginMode { None, CurrentSession, Credentials, Recorded, StaticHeaders }
  pub login_url: String, pub login_username: String, pub login_password: String,
  pub login_recording: Option<String>,  // SavedRecording.name
  pub static_headers: String,           // "Name: value" per line
  pub session_check_manual: bool, pub session_check_url: String, pub session_check_pattern: String, pub session_check_regex: bool,
  ```
  `fn login_method(&self, recordings: &[SavedRecording]) -> LoginMethod` builds Task 1's enum. Migration: a saved launcher with `use_login_credentials == true` and a first credential → `LoginMode::Credentials` with that username/password. Remove `use_login_credentials`, `login_credentials`, `recorded_logins` once migrated.
  UI: radio buttons labelled `No login`, `Use the browser's current session`, `Username and password`, `Recorded login`, `Headers or token`; a **Session check** group with `Automatic` / `Use this check` (URL field, text field, `Regex` checkbox). Summary row label `Session:` with the Global Constraints state strings; when `Lost`, a banner with the exact Global Constraints copy and a `Resume` button that re-copies the proxy jar (Current session) and calls `PauseGate::resume`.

- [ ] **Step 1: Failing kittest tests:** `login_step_offers_five_modes` (labels present), `static_headers_build_static_method` (`login_method()` parses two lines), `legacy_credentials_migrate_to_credentials_mode`, `lost_session_shows_banner_and_resume` (set `session_state = Lost`; banner text present; clicking `Resume` un-pauses the gate).
- [ ] **Step 2: Run** `cargo test --test ui_parity login_` — FAIL. **Step 3: Implement.** **Step 4: Run** `cargo test --test ui_parity` — PASS; refresh snapshots with `UPDATE_SNAPSHOTS=1` only for images that show the launcher's login step, and do not commit `*.old.png`.
- [ ] **Step 5: Commit** `feat(ui): choose how a scan logs in and see its session state`.

### Task 7: End-to-end proof and docs

**Files:**
- Create: `engine/tests/logged_in_scan_e2e.rs`
- Modify: `CHANGELOG.md` (Unreleased → Added), `docs/vulnerability-classes.md` or a new `docs/logged-in-scans.md` linked from README "What's New (Unreleased)"
- Modify: `.github/workflows/cross-platform-tests.yml` (add `--test session_e2e --test logged_in_scan_e2e`)

**Interfaces:**
- Consumes: everything above, through the same entry the UI uses: extract the body of `start()`'s scan thread into `pub async fn run_scan(job: ScanJob, tx: Sender<ScanUpdate>)` in `ui/panels/scanner.rs` if it is not callable from tests yet, with `ScanJob { start_urls, scope, profile, login: LoginMethod, check: Option<(String, ManualIndicator)> }`.

- [ ] **Step 1: Failing tests** (fixture: login with CSRF, `/home/search?q=` reflects `q` only when logged in, `/logout` counts hits, `?expire_after=N`):
  - `xss_behind_login_is_found_with_each_login_method` — four sub-cases (Credentials, Recorded, StaticHeaders `Cookie: sid=<valid>`, CurrentSession via proxy jar) each yield a reflected-XSS finding on `/home/search` with parameter `q`.
  - `scan_survives_session_expiry` — Credentials, `expire_after=5`: finding still reported; `/logout` hits == 0.
  - `current_session_expiry_pauses_the_scan` — a `ScanUpdate::Session(Lost)` arrives and no further requests reach the fixture until resumed.
- [ ] **Step 2: Run** `cargo test --test logged_in_scan_e2e` — FAIL. **Step 3: Implement** whatever wiring is missing. **Step 4: Run** `cargo test` — PASS.
- [ ] **Step 5: Docs** — CHANGELOG entry under `## Unreleased` → `### Added`: logged-in scans with the four methods, automatic session check and re-login, logout and session-token protection; the Application login fix under `### Fixed`.
- [ ] **Step 6: Commit** `test(scanner): prove logged-in scans end to end` and `docs: logged-in scans`; push; confirm `cross-platform-tests.yml` is green on all three OSes.
