# JavaScript Crawl Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A crawl that drives the bundled Chromium, clicks and submits like a user, stays in scope, and turns every request the app makes (including JSON API calls) into audit targets, shown live in a **Crawl paths** tab.

**Architecture:** A minimal Chrome DevTools Protocol client (`engine/src/cdp.rs`) over the existing `ws.rs` codec talks to a headless Chromium started with `--remote-debugging-port=0`. `scanner::js_crawl` runs the state-by-state crawl, uses the logged-in-scans `ScanSession` for cookies and session checks, blocks out-of-scope requests with the CDP `Fetch` domain and records requests from `Network` events.

**Tech Stack:** Rust 2021, tokio, `serde_json`, `ws.rs`; bundled Chromium pinned by `packaging/chromium-lock.json`.

**Spec:** `docs/superpowers/specs/2026-12-07-logged-in-scans-and-js-crawl-design.md` (Part 2). **Depends on:** `docs/superpowers/plans/2026-12-08-logged-in-scans.md` being complete (`ScanSession`, `is_logout_url`, `is_logout_text`, `ScanUpdate::Session`, `crawl(.., &ScanSession, ..)`).

## Global Constraints

- No new crates (no `chromiumoxide`, `tungstenite`, `headless_chrome`).
- Never disable the Chromium sandbox (`--no-sandbox` is forbidden). Reuse `LaunchConfig::arguments()` for proxy, certificate pin and hardening flags; add `--headless=new` and `--remote-debugging-port=0`.
- The DevTools endpoint is loopback only; the browser runs in the existing process group / Windows Job object and is killed when the crawl ends or the scan stops.
- Settle = no in-flight requests for **500 ms**, at most **10 s**.
- At most **20** clicks per state.
- Safe form values: text `gulp`, email `test@example.com`, number `1`, first `<select>` option, checkboxes ticked.
- Never-click pattern: the logout pattern (`is_logout_text`) or `delete|remove|destroy|unsubscribe|deactivate|pay|purchase|checkout|buy`, matched against text, `id`, `name`, `class`, `href`, `aria-label`, `title`.
- States capped by the tier's page cap and depth (`apply_preset`: 1/25, 2/60, 3/150, 5/500).
- Runs when `ScannerPanel.use_browser_for_crawl` is on and the scan type includes a crawl; on launch/CDP failure fall back to the HTTP crawl and log the reason.
- New tab label **Crawl paths**, between **Summary** and **Audit items**. Found-by labels: `link`, `click "<label>"`, `form`, `XHR`, `fetch`, `redirect`, `sitemap`, `robots`.
- Tests pass on Linux, macOS and Windows; the JS crawl e2e test runs with the bundled Chromium on all three.

## Review Focus

1. A page that never stops polling (`setInterval(fetch, 200)`): settle must give up at 10 s, not hang (`settle_gives_up_on_endless_polling`, Task 3).
2. A click that opens a new tab/window (`target=_blank`, `window.open`): the crawl must stay on its one page target and still record the new URL as a state (`new_window_click_is_recorded_not_followed`, Task 4).
3. A click that navigates to an out-of-scope origin: blocked by `Fetch`, state unchanged, no request reaches the other origin (`out_of_scope_navigation_is_blocked`, Task 4).
4. Chromium crashes or the CDP socket closes mid-crawl: the crawl ends with what it has, reports the reason, and the audit still runs (`cdp_disconnect_ends_crawl_cleanly`, Task 1 unit + Task 5).
5. Scan stopped while a page is settling: the browser process is gone within 2 s (`stopping_the_scan_kills_the_browser`, Task 5).

---

### Task 1: CDP client

**Files:**
- Create: `engine/src/cdp.rs`; Modify: `engine/src/lib.rs` (`pub mod cdp;`)
- Test: in-module tests with an in-process fake DevTools server (tokio `TcpListener` + `ws::accept_for` handshake + `ws::Frame`)

**Interfaces:**
- Produces:
  ```rust
  pub struct Cdp { /* writer task, pending: HashMap<u64, oneshot::Sender<Result<Value,String>>>, events: broadcast */ }
  pub struct CdpEvent { pub method: String, pub params: serde_json::Value, pub session_id: Option<String> }
  impl Cdp {
      pub async fn connect(ws_url: &str) -> Result<Cdp, String>;               // ws://127.0.0.1:<port>/devtools/browser/<id>
      pub async fn call(&self, session_id: Option<&str>, method: &str, params: Value) -> Result<Value, String>; // 30 s timeout
      pub fn events(&self) -> tokio::sync::broadcast::Receiver<CdpEvent>;
      pub fn is_closed(&self) -> bool;
  }
  ```
  Client frames are masked; replies with `error` become `Err(message)`; on socket close every pending call resolves `Err("DevTools connection closed")`.

- [ ] **Step 1: Failing tests:** `call_matches_reply_by_id` (two concurrent calls answered in reverse order), `error_reply_is_err`, `events_are_broadcast_with_session_id`, `cdp_disconnect_ends_pending_calls` (server closes → pending `call` returns the exact error text, `is_closed()`).
- [ ] **Step 2: Run** `cargo test --lib cdp` — FAIL. **Step 3: Implement.** **Step 4: Run** — PASS.
- [ ] **Step 5: Commit** `feat(browser): minimal DevTools Protocol client`.

### Task 2: Headless browser with DevTools

**Files:**
- Modify: `engine/src/browser.rs` (new method next to `launch` `:414`)
- Test: `engine/tests/browser_e2e.rs` (gated like the existing tests on `GULPSUITE_TEST_CHROMIUM` / `--include-ignored`)

**Interfaces:**
- Consumes: Task 1; `LaunchConfig::arguments()`, `new_profile_dir()`, Windows `grant_app_container_access`, the Job object.
- Produces:
  ```rust
  pub struct DevToolsBrowser { pub cdp: Cdp, pub page_session: String, /* child + job + profile dir, killed and removed on Drop */ }
  impl BrowserInstall {
      pub async fn launch_devtools(&self, config: LaunchConfig) -> Result<DevToolsBrowser, String>;
  }
  ```
  Reads `<profile>/DevToolsActivePort` (line 1 port, line 2 path), polling every 50 ms for up to 10 s; creates one page with `Target.createTarget {url:"about:blank"}` and attaches with `flatten: true`; enables `Page`, `Network`, `Runtime`. `LaunchConfig.target` is `about:blank`.

- [ ] **Step 1: Failing test** `devtools_browser_loads_a_page_through_the_proxy` — loopback origin serves `<title>gulp-cdp</title>`; `Page.navigate` there; `Runtime.evaluate document.title` == `"gulp-cdp"`; proxy history has the request; after `drop`, the child has exited.
- [ ] **Step 2: Run** `GULPSUITE_TEST_CHROMIUM=<path> cargo test --test browser_e2e -- --include-ignored devtools` — FAIL. **Step 3: Implement.** **Step 4: Run** — PASS locally on macOS.
- [ ] **Step 5: Commit** `feat(browser): headless browser driven over DevTools`.

### Task 3: Page driver — settle, extract, click, fill

**Files:**
- Create: `engine/src/scanner/js_crawl/mod.rs`, `engine/src/scanner/js_crawl/page.rs`, `engine/src/scanner/js_crawl/extract.js` (included with `include_str!`)
- Modify: `engine/src/scanner/mod.rs` (`pub mod js_crawl;`)
- Test: pure tests in `page.rs`; e2e in `engine/tests/js_crawl_e2e.rs`

**Interfaces:**
- Consumes: Task 2 (`DevToolsBrowser`), `session::is_logout_text`.
- Produces:
  ```rust
  pub struct Snapshot { pub url: String, pub links: Vec<String>, pub clickables: Vec<Clickable>, pub forms: Vec<FormInfo>, pub fingerprint: u64 }
  pub struct Clickable { pub selector: String, pub label: String, pub x: f64, pub y: f64 }
  pub struct FormInfo { pub selector: String, pub action: String, pub fields: Vec<(String, String)> } // name, type
  pub async fn settle(b: &DevToolsBrowser) -> bool;                // false if it gave up at 10 s
  pub async fn snapshot(b: &DevToolsBrowser) -> Result<Snapshot, String>;
  pub async fn click(b: &DevToolsBrowser, c: &Clickable) -> Result<(), String>;
  pub async fn fill_and_submit(b: &DevToolsBrowser, f: &FormInfo) -> Result<(), String>;
  pub fn never_click(attrs: &str) -> bool;                         // Global Constraints pattern
  pub fn fingerprint(links: &[String], labels: &[String]) -> u64;  // order-independent
  ```
  `extract.js` returns JSON: absolute link URLs, clickables (selector unique via `:nth-of-type` path, centre coordinates after `scrollIntoView`, filtered by `never_click` equivalents done on the Rust side), forms with field names and types. Settle counts in-flight requests from `Network.requestWillBeSent` / `loadingFinished` / `loadingFailed`.

- [ ] **Step 1: Failing pure tests:** `fingerprint_ignores_order`, `never_click_matches_logout_and_destructive_controls` (`Log out`, `id="deleteAccount"`, `class="btn-buy"`, `aria-label="Sign out"` → true; `Search`, `Next page` → false).
- [ ] **Step 2: Failing e2e tests** (fixture SPA served on loopback): `snapshot_sees_links_buttons_and_forms_rendered_by_js`, `click_triggers_the_handler` (button appends `#done` element; snapshot after click sees it), `fill_and_submit_sends_safe_values` (fixture records `q=gulp`, `email=test@example.com`), `settle_gives_up_on_endless_polling` (returns `false` in ≤ 11 s).
- [ ] **Step 3: Run** `cargo test --lib scanner::js_crawl` and the e2e with Chromium — FAIL. **Step 4: Implement.** **Step 5: Run** — PASS.
- [ ] **Step 6: Commit** `feat(scanner): drive a page over DevTools — settle, read, click, fill`.

### Task 4: Scope blocking and request capture

**Files:**
- Create: `engine/src/scanner/js_crawl/capture.rs`
- Modify: `engine/src/scanner/active.rs:245-254` (`JsonField` keeps sibling properties)
- Modify: `engine/src/scanner/crawler.rs` (new `injection_points_for_request`)
- Test: pure tests in `capture.rs`, `active.rs`, `crawler.rs`; e2e in `js_crawl_e2e.rs`

**Interfaces:**
- Consumes: Tasks 1–3, `Scope::allows`, `session::is_logout_url`.
- Produces:
  ```rust
  pub struct CapturedRequest { pub method: String, pub url: String, pub headers: Vec<(String,String)>, pub body: Option<String>, pub kind: RequestKind }
  pub enum RequestKind { Document, Xhr, Fetch }
  pub async fn enable_scope_guard(b: &DevToolsBrowser, scope: Scope) -> Result<tokio::task::JoinHandle<()>, String>; // Fetch.enable + requestPaused loop
  pub struct Recorder { /* dedup by (method, path, sorted param names) */ }
  impl Recorder { pub fn start(b: &DevToolsBrowser, scope: Scope) -> Recorder; pub fn drain(&self) -> Vec<CapturedRequest>; }
  // crawler.rs
  pub fn injection_points_for_request(req: &CapturedRequest, kinds: &BTreeSet<InsertionKind>) -> Vec<InjectionPoint>;
  ```
  `injection_points_for_request`: query params → `Query`; `application/x-www-form-urlencoded` body → `Form` with siblings; JSON object body → one `JsonField` per top-level string/number/bool property, `siblings` = the other properties as `(name, raw JSON value)`. `InjectionPoint::request` for `JsonField` serialises siblings back verbatim plus the injected field (same order: siblings first in original order, injected field in its original position).

- [ ] **Step 1: Failing pure tests:** `json_field_request_keeps_siblings` (`{"q":"a","page":2,"safe":true}` → probe body contains `"page":2` and `"safe":true` and the escaped probe in `q`), `form_body_becomes_form_points`, `recorder_merges_same_shape_requests`.
- [ ] **Step 2: Failing e2e tests:** `out_of_scope_navigation_is_blocked` (click to `http://127.0.0.2:<other>/` — the other listener accepts zero connections), `logout_request_is_blocked`, `xhr_json_call_is_captured` (button → `fetch('/api/search',{method:'POST',body:JSON.stringify({q:'x',page:1})})` → one `CapturedRequest` with kind `Fetch`, body has `q`), `new_window_click_is_recorded_not_followed`.
- [ ] **Step 3: Run** — FAIL. **Step 4: Implement.** **Step 5: Run** `cargo test --lib scanner && cargo test --test js_crawl_e2e -- --include-ignored` — PASS.
- [ ] **Step 6: Commit** `feat(scanner): keep the browser crawl in scope and record the app's requests`.

### Task 5: Crawl loop, session, fallback, scan wiring

**Files:**
- Modify: `engine/src/scanner/js_crawl/mod.rs`
- Modify: `engine/src/ui/panels/scanner.rs` (`start()`/`run_scan`: choose browser crawl when `use_browser_for_crawl`; audit consumes `CapturedRequest`s through `injection_points_for_request` in addition to page-derived points)
- Test: `engine/tests/js_crawl_e2e.rs`

**Interfaces:**
- Consumes: Tasks 1–4; `ScanSession` (`jar().all()`, static headers, `is_logged_in`, `state`), `PauseGate::wait`, `crawler::Progress`.
- Produces:
  ```rust
  pub struct JsCoverage { pub coverage: Coverage, pub requests: Vec<CapturedRequest> }
  pub async fn js_crawl(seeds: &[String], scope: &Scope, session: &ScanSession, install: &BrowserInstall,
                        proxy_port: u16, ca_spki: String, on_item: &(dyn Fn(CrawlItem) + Send + Sync),
                        gate: &PauseGate) -> Result<JsCoverage, String>;   // Err only when the browser never started
  // in ui/panels/scanner.rs, next to ScanUpdate (rendered by Task 6):
  pub struct CrawlItem { pub url: String, pub method: String, pub found_by: FoundBy, pub depth: usize, pub status: Option<u16>, pub requests: usize }
  pub enum FoundBy { Link, Click(String), Form, Xhr, Fetch, Redirect, Sitemap, Robots }
  ```
  Breadth-first over states `(url, fingerprint)`; per state: `gate.wait()`, navigate, `settle`, `snapshot`, queue links, then up to 20 clicks (restore by navigating back to the state URL before each) and each form once. Cookies: `Network.setCookies` from `session.jar().all()` before the first navigation and after every re-login (watch `session.state()` going back to `LoggedIn`); static headers via `Network.setExtraHTTPHeaders`. `Set-Cookie` from `Network.responseReceivedExtraInfo` → `session.jar().store(host, value)`. Every 50 browser requests call `session.is_logged_in()`. Caps from `scope.max_pages` / `scope.max_depth`. `Err` → `start()` logs `Browser crawl unavailable: <reason>. Using the HTTP crawl.` and calls `crawler::crawl`.

- [ ] **Step 1: Failing e2e tests:** `spa_api_endpoint_is_found_and_audited` (hash-router SPA; JSON `POST /api/search` reflects `q` unescaped in a JSON-with-HTML response → reflected-XSS finding with parameter `q`), `logout_and_delete_endpoints_are_never_hit` (fixture counters stay 0), `browser_crawl_uses_the_logged_in_session` (SPA routes added to `start_login_origin()` from `engine/tests/common/login_fixture.rs`; finds `/api/search` only when logged in), `missing_browser_falls_back_to_http_crawl` (bogus `BrowserInstall` path → HTTP crawl result + fallback message), `stopping_the_scan_kills_the_browser`, `cdp_disconnect_ends_crawl_cleanly` (kill the child mid-crawl → `Ok` with partial coverage).
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Run** `cargo test --test js_crawl_e2e -- --include-ignored` and `cargo test` — PASS.
- [ ] **Step 5: Commit** `feat(scanner): browser-powered crawl for single-page apps`.

### Task 6: Crawl paths view

**Files:**
- Modify: `engine/src/ui/panels/scanner.rs` (`ScanUpdate::CrawlItem(CrawlItem)`, `ScannerPanel.crawl_items: Vec<CrawlItem>`, HTTP crawl progress → `CrawlItem`), `engine/src/ui/app.rs:1289` (store items), `engine/src/ui/panels/dashboard.rs:819-826` (new tab, index shift for Audit items and later tabs)
- Test: `engine/tests/ui_parity.rs`

**Interfaces:**
- Consumes: `CrawlItem`, `FoundBy` from Task 5.
- Produces:
  ```rust
  impl FoundBy { pub fn label(&self) -> String; } // Global Constraints labels; Click → `click "<label>"`
  ```
  Same URL + method updates its row in place (status, requests). Columns: URL, Found by, Method, Depth, Status, Requests.

- [ ] **Step 1: Failing kittest tests:** `crawl_paths_tab_sits_between_summary_and_audit_items`, `crawl_items_render_found_by_labels` (one item per `FoundBy` variant), `repeated_url_updates_its_row`.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Run** `cargo test --test ui_parity` — PASS; refresh affected snapshots, no `*.old.png` committed.
- [ ] **Step 5: Commit** `feat(ui): live Crawl paths view`.

### Task 7: CI on three platforms and docs

**Files:**
- Modify: `.github/workflows/linux-browser.yml`, `.github/workflows/windows-browser.yml` (run `--test js_crawl_e2e -- --include-ignored` with the staged Chromium), `.github/workflows/cross-platform-tests.yml` (macOS job: `python packaging/chromium.py stage --platform macos-arm64 --destination .build/browser-stage`, export `GULPSUITE_TEST_CHROMIUM`, run the same test); add `engine/src/cdp.rs` and `engine/src/scanner/js_crawl/**` to the browser workflows' `paths`.
- Modify: `CHANGELOG.md` (`## Unreleased` → `### Added`: JavaScript crawl, Crawl paths), README "What's New (Unreleased)", `docs/vulnerability-classes.md` (what the browser crawl does and never clicks).

- [ ] **Step 1:** Update workflows; push; confirm the JS crawl e2e passes on Linux (userns-restricted runner), Windows (default %TEMP% combo) and macOS.
- [ ] **Step 2:** Docs and CHANGELOG.
- [ ] **Step 3: Commit** `ci: run the JavaScript crawl end to end on Linux, macOS and Windows` and `docs: JavaScript crawl`; then comment progress on issue #5.
