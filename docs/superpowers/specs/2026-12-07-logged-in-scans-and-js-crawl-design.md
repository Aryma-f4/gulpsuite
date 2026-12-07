# Logged-in scans and JavaScript crawl (issue #5, stages 2 and 3)

Status: approved design, 2026-12-07. Tracks [#5](https://github.com/Aryma-f4/gulpsuite/issues/5).

Two features, built in this order because the second reuses the first:

1. **Logged-in scans** — scans that crawl and audit as a signed-in user, keep checking that the session is still valid, and log in again when it is lost.
2. **JavaScript crawl** — a crawl that drives the bundled Chromium, clicks and submits like a user, and records every request the application makes, including the JSON API calls that the HTTP crawl never sees.

## Where things stand today

- Every crawl and audit request is built from a URL alone (`InjectionPoint::baseline_request`, `active.rs:184`; `InjectionPoint::request`, `active.rs:195`) and sent with `proxy.one_shot_secure`. No cookies or auth headers are added, and `Set-Cookie` is ignored.
- The launcher's **Application login** step sends a fixed `POST /login` with `username`/`password` *after* the crawl (`scanner.rs:3884-3899`) and discards the response. It does not produce a session.
- Reusable pieces exist but are not connected to scans: the proxy `CookieJar` (`cookies.rs:172`), the login replayer (`replay.rs`: `substitute`, `token_from`, `cookie_from`, `looks_like_login`), saved recordings (`project::SavedRecording`), and `InjectionPoint::cookie` (`active.rs:174`, never produced).
- `ScannerPanel.use_browser_for_crawl` (`scanner.rs:860`, default on) is never read. The crawler (`crawler.rs:386`) is a breadth-first HTTP crawl that reads `href`/`src`/`action` attributes and runs no JavaScript.
- There is no Chrome DevTools Protocol (CDP) client. The bundled Chromium is launched by `browser.rs` with an isolated profile and the Gulpsuite proxy. `ws.rs` already implements RFC 6455 frames (`encode`, `decode`, `assemble`).

## Part 1 — Logged-in scans

### Scan session

A new `scanner::session::ScanSession`, shared (`Arc`) by the crawl, the audit and the JavaScript crawl, owns everything about identity for one scan:

- its **own cookie jar** (a `CookieJar`), so scan traffic never changes the user's browser session and a logout during a scan does not log the user out;
- **static headers** to add to every request;
- the **login method** and what it needs to log in again;
- the **session check** (check request and logged-in signature);
- a re-login lock, so concurrent audit workers wait for one re-login instead of each starting their own.

All scan traffic goes through one function:

```rust
impl ScanSession {
    /// Adds the session's cookies and headers to `raw`, sends it, stores Set-Cookie,
    /// and when the response shows the session was lost, logs in again and re-sends once.
    /// Same arguments and result as `Proxy::one_shot_secure`: (status, raw response).
    pub async fn send(&self, host: &str, port: u16, raw: &str, secure: bool, timeout_ms: u64)
        -> Result<(u16, String), String>;
}
```

The crawler (`crawler.rs:431`) and every audit send site (`mod.rs:430`, `:508`, `:566`, `:664`, `:752`, plus the baseline fetch, BChecks and the stored-XSS refetch in `scanner.rs`) call `session.send` instead of `proxy.one_shot_secure`. `AuditCtx` gains a `session: Arc<ScanSession>` field. A scan without login uses a `ScanSession` with no method, which only stores and replays cookies set during the scan; this also fixes scans of sites that set a cookie on the first visit.

Cookie handling: a header the request already carries wins over the jar, so the Cookie insertion point and probes that deliberately set a cookie are not overwritten. The injected header is merged into a single `Cookie` line.

### Login methods

Chosen in the launcher's **Application login** step, one per scan:

| Method | How the session is obtained | Can log in again |
|---|---|---|
| **Current session** | At scan start, copy the proxy jar's cookies for in-scope hosts (`Proxy::cookies()`). The user logs in in the built-in browser first. | No |
| **Username and password** | Fetch the login page (a URL the user gives, or the first in-scope form with a password field, found by a short pre-crawl of the start URLs). Fill the password field and the nearest preceding text or email field, keep all other fields including hidden ones (CSRF tokens), submit with the form's method and action, follow redirects, store cookies. | Yes |
| **Recorded login** | Replay a saved recording (`project::SavedRecording`) through `replay.rs`, substituting `{{csrf}}` and `{{cookie:name}}` from earlier responses; store cookies. The disabled checkbox at `scanner.rs:2564` becomes a picker of saved recordings. | Yes |
| **Static headers** | `Name: value` lines (for example `Authorization: Bearer …` or `Cookie: …`) added to every request. | No |

Login runs **before** the crawl. If the login fails (no form found, the session check still says logged out), the scan stops before sending any audit traffic and the task shows why.

The old after-crawl `POST /login` is removed. Saved launcher state that had `use_login_credentials` set maps to **Username and password** with the same credentials.

### Session check

- **Automatic** (default): after login, request up to five in-scope pages (the start URLs first) with and without the session. The check request is the one whose two responses differ most: a different status, a redirect to a login page, a login form (`replay::looks_like_login`) present only without the session, or, failing those, the largest body-length difference. The logged-in signature records the status, the redirect target and whether a login form is present. If no page differs, the session check is off and the task log says so.
- **Manual override**: a check URL plus text or a regex that must appear when logged in.
- **When it runs**: every 50 scan requests, and immediately after any response that looks logged out: `401`, a redirect whose target matches the login URL or a login-looking path, or a login form appearing in a page that did not have one in the logged-in signature.
- **On loss**:
  - Username and password, Recorded login: take the re-login lock, log in again, re-run the check, re-send the request that detected the loss once. Three failed re-logins in a row pause the scan.
  - Current session, Static headers: pause the scan through `PauseGate`, add an Event log entry, and show a banner on the task: "Session lost. Log in again in the browser, then resume." On resume, Current session re-copies the proxy jar.

### Protecting the session

- Never crawl or audit logout URLs: paths or link text matching `logout|log-out|signout|sign-out|logoff|log-off|signoff|endsession|end-session` (case-insensitive), plus the login URL itself during the audit.
- Never use the session cookies (every cookie the login produced) or CSRF token fields as insertion points.
- Never submit the login form as an audit target.

### UI

The **Application login** step shows the four methods as radio buttons with their fields, plus a **Session check** group: *Automatic* or *Use this check* (URL + text/regex). The task's Summary shows the session state: *Logged in*, *Re-logging in*, *Lost (paused)*, or *Not used*. Re-logins and losses are Event log entries.

## Part 2 — JavaScript crawl

### CDP client

A new `browser::cdp` module, built on `ws.rs` and tokio, with no new crate:

- Launch the bundled Chromium (or the installed fallback `browser.rs` already finds) with `--headless=new`, `--remote-debugging-port=0`, a fresh profile from `new_profile_dir()`, and the existing proxy, certificate-pin and hardening arguments from `LaunchConfig::arguments()`.
- Read the port from `DevToolsActivePort` in the profile folder, connect to `ws://127.0.0.1:<port>/devtools/browser/<id>` over loopback, then attach to one page target.
- Request/response matching by `id`, events delivered on a channel. Commands used: `Target.createTarget/attachToTarget`, `Page.enable/navigate/reload`, `Runtime.evaluate`, `Network.enable/setCookies/setExtraHTTPHeaders`, `Fetch.enable/continueRequest/failRequest`, `Input.dispatchMouseEvent`, `DOM.getDocument`.
- The browser runs in the existing process group (Windows Job object) and is killed when the crawl ends or the scan is stopped.

Rejected: the `chromiumoxide` crate (large dependency tree and generated types, slower builds, a bigger binary, and coupling to particular Chromium protocol versions while ours is pinned); `--dump-dom` without CDP (cannot interact).

### Crawl

Runs instead of the HTTP crawl when **Use browser for crawl** is on (default) and the scan type includes a crawl. `robots.txt` and `sitemap.xml` still seed the queue. If Chromium or CDP does not start, the scan falls back to the HTTP crawl and logs why.

- **Session**: the browser gets the `ScanSession` cookies with `Network.setCookies` and its static headers with `Network.setExtraHTTPHeaders`. Browser responses pass through the Gulpsuite proxy; their `Set-Cookie` values are copied into the scan jar from `Network.responseReceivedExtraInfo`. The session check runs on the same schedule as Part 1; after a re-login the cookies are pushed into the browser again.
- **State**: a URL (fragment included only for hash routers) plus a DOM fingerprint, a hash of the sorted link targets and clickable labels. Known states are not visited again.
- **Per state**: navigate; wait until settled (no in-flight requests for 500 ms, at most 10 s); collect links (`a[href]`, `area[href]`, `iframe[src]`, form `action`), clickable elements (`button`, `input[type=submit|button]`, `[onclick]`, `[role=button|link|tab|menuitem]`, `a[href^="#"]`, `a[href^="javascript:"]`) and forms.
- **Interaction**: up to 20 clickable elements per state. Before each, restore the state (navigate to its URL again); click with `Input.dispatchMouseEvent` at the element's centre; wait until settled. A changed URL (pushState or hash) or a new DOM fingerprint queues a new state at depth + 1. Forms are filled with safe values (text `gulp`, email `test@example.com`, numbers `1`, first `<select>` option, checkboxes ticked) and submitted.
- **Never clicked**: elements whose text, `id`, `name`, `class`, `href`, `aria-label` or `title` match the logout pattern of Part 1 or `delete|remove|destroy|unsubscribe|deactivate|pay|purchase|checkout|buy`.
- **Scope enforcement**: `Fetch.enable` pauses every request; out-of-scope requests and logout URLs are failed with `Fetch.failRequest`, the rest continue. The crawl cannot leave scope, even through scripts.
- **Capture**: `Network.requestWillBeSent` records every in-scope `Document`, `XHR` and `Fetch` request with its method, headers and body. They become audit targets with their real method and body, so JSON bodies of API calls get JSON insertion points. Duplicates are merged by method, path and parameter names.
- **Limits**: the number of states follows the tier's page cap and depth (`apply_preset`). `PauseGate` is checked before every navigation and click.

### Crawl paths view

A new Dashboard task tab, **Crawl paths**, between **Summary** and **Audit items**. One row per state or captured request: URL, how it was found (*link*, *click "label"*, *form*, *XHR*/*fetch*), method, depth, status and requests. It updates live through a new `ScanUpdate::CrawlItem`. The HTTP crawl reports its fetched URLs to the same view (found by *link*, *redirect*, *sitemap*, *robots*).

## Testing

Unit:
- `ScanSession`: cookie and header injection, explicit request headers win, Set-Cookie stored, re-login lock (concurrent `send` calls cause one login).
- Login form detection: the password field and its username field, hidden fields kept, GET and POST forms.
- Check-request selection, logged-out detection, logout URL and control filters, session cookies excluded from insertion points.
- CDP: command/response matching and event delivery against an in-process fake WebSocket server; state fingerprints; skip filters.

End to end (local fixture servers, as in `tests/scanner_e2e.rs`):
- A login with a CSRF token and a session cookie, and a reflected XSS reachable only when logged in. The scan finds it with Username and password, Recorded login, Static headers (a cookie header) and Current session (cookies placed in the proxy jar).
- A session that expires after N requests: the scan logs in again, keeps going and still finds the issue; the logout URL is never requested.
- A Current-session scan whose session expires pauses with the session-lost state.
- A single-page fixture with a hash router and a button that sends `fetch POST /api/search` with a JSON body: the JavaScript crawl finds the endpoint and its JSON insertion point; the fixture's logout and delete endpoints receive no requests; an out-of-scope link is never requested.

CI: the JavaScript crawl end-to-end test runs with the bundled Chromium on Linux (`linux-browser.yml`), Windows (`windows-browser.yml`) and macOS (`cross-platform-tests.yml`, which gains a Chromium staging step).

## Out of scope

- OAuth/OIDC and SSO automation beyond what Current session and Recorded login cover.
- Multi-factor authentication automation (use Current session).
- Running several user roles in one scan.
- Applying the scan session to Repeater or Intruder.
