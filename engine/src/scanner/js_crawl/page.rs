//! Drives one browser page over DevTools: wait for the network to settle, read what the rendered
//! page offers, click a control, fill and submit a form.

use crate::browser::DevToolsBrowser;
use crate::cdp::CdpEvent;
use crate::scanner::session::is_logout_text;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use tokio::sync::broadcast::{error::RecvError, Receiver};
use tokio::time::{Duration, Instant};

/// The network must be idle this long before a page counts as settled.
const QUIET: Duration = Duration::from_millis(500);
/// Settling gives up after this long (a page that polls forever never goes quiet).
const SETTLE_LIMIT: Duration = Duration::from_secs(10);

/// Reads links, clickables and forms; see the script's header for its result.
const EXTRACT_JS: &str = include_str!("extract.js");

/// Scrolls the element a selector names into view and returns its centre in viewport
/// coordinates, or `null` when the selector no longer resolves to a rendered element.
const LOCATE_JS: &str = r#"(selector) => {
  const element = document.querySelector(selector);
  if (!element) return null;
  element.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
  const box = element.getBoundingClientRect();
  if (box.width === 0 && box.height === 0) return null;
  return { x: box.left + box.width / 2, y: box.top + box.height / 2 };
}"#;

/// Fills the form a selector names with safe values, firing `input` and `change` as typing
/// would, then submits it as its submit button would. Returns `false` when there is no such
/// form. Values go through the prototype's `value` setter so frameworks that track it see the
/// change, and the submit methods come from the prototype because a field named `submit`
/// shadows the form's own.
const FILL_JS: &str = r#"(selector) => {
  const form = document.querySelector(selector);
  if (!(form instanceof HTMLFormElement)) return false;
  const fields = Array.from(Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'elements').get.call(form));
  const setValue = (field, value) => {
    const proto = field instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, 'value').set.call(field, value);
  };
  const text = new Set(['text', 'search', 'password', 'tel', 'textarea']);
  const radioGroups = new Set();
  for (const field of fields) {
    if (field.disabled || field.readOnly) continue;
    const type = (field.type || '').toLowerCase();
    if (field instanceof HTMLSelectElement) {
      if (field.options.length === 0) continue;
      field.selectedIndex = 0;
    } else if (!(field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement)) {
      // <object>, <output>, form-associated custom elements: no value setter of ours applies.
      continue;
    } else if (type === 'checkbox') {
      field.checked = true;
    } else if (type === 'radio') {
      // A required choice blocks submission; pick the first one only when none is chosen.
      if (radioGroups.has(field.name)) continue;
      radioGroups.add(field.name);
      if (fields.some((other) => other.type === 'radio' && other.name === field.name && other.checked)) continue;
      field.checked = true;
    } else if (type === 'email') {
      setValue(field, 'test@example.com');
    } else if (type === 'number' || type === 'range') {
      setValue(field, '1');
    } else if (type === 'url') {
      setValue(field, 'https://example.com/');
    } else if (text.has(type)) {
      setValue(field, 'gulp');
    } else {
      continue;
    }
    field.dispatchEvent(new Event('input', { bubbles: true }));
    field.dispatchEvent(new Event('change', { bubbles: true }));
  }
  if (typeof HTMLFormElement.prototype.requestSubmit === 'function') {
    HTMLFormElement.prototype.requestSubmit.call(form);
  } else {
    HTMLFormElement.prototype.submit.call(form);
  }
  return true;
}"#;

/// Stems of the words that mark a control as destructive or as spending money: the spec's
/// `delete|remove|destroy|unsubscribe|deactivate|pay|purchase|checkout|buy` with a trailing
/// `e` dropped, so `deletion`, `Removing` and `purchasing` match too.
const NEVER_CLICK_STEMS: [&str; 9] = [
    "delet",
    "remov",
    "destroy",
    "unsubscrib",
    "deactivat",
    "pay",
    "purchas",
    "checkout",
    "buy",
];

/// What the rendered page offers the crawler.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    /// The page's URL after any redirects and client-side routing.
    pub url: String,
    /// Absolute `http(s)` link targets, first occurrence order, without duplicates.
    pub links: Vec<String>,
    /// Controls that are safe to click; [`never_click`] ones are left out.
    pub clickables: Vec<Clickable>,
    pub forms: Vec<FormInfo>,
    /// [`fingerprint`] of the links and of the clickables' labels and forms.
    pub fingerprint: u64,
}

/// A control the crawler may click.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Clickable {
    /// A `tag:nth-of-type(n)` path from `<html>` that names exactly this element.
    pub selector: String,
    /// Its accessible name or text, at most 80 characters.
    pub label: String,
    /// Its centre in viewport coordinates when it was scrolled into view; [`click`] works it out
    /// again, since scrolling and layout make these stale.
    pub x: f64,
    pub y: f64,
}

/// A form on the page; `fields` are (name, type), with type as the DOM reports it (`text`,
/// `email`, `select-one`, `textarea`, `checkbox`, `hidden`, ...).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FormInfo {
    pub selector: String,
    /// The absolute URL it submits to.
    pub action: String,
    pub fields: Vec<(String, String)>,
    /// The form's `id`, `name` and `class`, joined.
    pub attrs: String,
    /// The text and attributes of each submit control the form owns (its buttons and submit or
    /// image inputs, `form=` ones outside it included), each joined.
    pub submits: Vec<String>,
    /// Its hidden fields, as (name, value).
    pub hidden: Vec<(String, String)>,
}

/// Waits until the page has had no request in flight for 500 ms. Returns `false` if that has
/// not happened after 10 s, or if the connection closed. Only requests that start after the
/// call are seen; use it after a navigation ([`click`] and [`fill_and_submit`] settle
/// themselves).
pub async fn settle(b: &DevToolsBrowser) -> bool {
    let mut events = b.cdp.events();
    settle_on(&mut events, &b.page_session).await
}

/// Settles on a receiver subscribed before the action whose requests it must see.
///
/// Requests are counted by `requestId` from `Network.requestWillBeSent` until
/// `Network.loadingFinished` or `Network.loadingFailed`; an end for an id never seen is ignored.
/// The page is settled once nothing is in flight and the in-flight set has not changed for
/// [`QUIET`]. If events were lost (`Lagged`) the set can no longer be trusted, so it is emptied
/// and the quiet period starts again.
async fn settle_on(events: &mut Receiver<CdpEvent>, session: &str) -> bool {
    let deadline = Instant::now() + SETTLE_LIMIT;
    let mut in_flight: HashSet<String> = HashSet::new();
    let mut changed = Instant::now();
    loop {
        if in_flight.is_empty() && Instant::now() >= changed + QUIET {
            return true;
        }
        let wake = if in_flight.is_empty() {
            (changed + QUIET).min(deadline)
        } else {
            deadline
        };
        if Instant::now() >= deadline {
            return false;
        }
        let event = match tokio::time::timeout_at(wake, events.recv()).await {
            Err(_) => continue,
            Ok(Ok(event)) => event,
            Ok(Err(RecvError::Lagged(_))) => {
                in_flight.clear();
                changed = Instant::now();
                continue;
            }
            Ok(Err(RecvError::Closed)) => return false,
        };
        if event.session_id.as_deref() != Some(session) {
            continue;
        }
        let Some(id) = event.params["requestId"].as_str() else {
            continue;
        };
        let moved = match event.method.as_str() {
            "Network.requestWillBeSent" => in_flight.insert(id.to_string()),
            "Network.loadingFinished" | "Network.loadingFailed" => in_flight.remove(id),
            _ => false,
        };
        if moved {
            changed = Instant::now();
        }
    }
}

/// Loads `url` in the page as a fresh document and waits for it to settle; the crawl restores a
/// state this way. A URL that differs from the page's current one only in its fragment would be
/// a same-document navigation that keeps the DOM as it is, so the page goes to `about:blank`
/// first. Returns whether the page settled in time; `Err` if the browser refused the navigation
/// (for example a request the scope guard failed).
pub async fn navigate(b: &DevToolsBrowser, url: &str) -> Result<bool, String> {
    let session = Some(b.page_session.as_str());
    let base = |u: &str| u.split('#').next().unwrap_or(u).to_string();
    let current = evaluate(b, "location.href").await.unwrap_or_default();
    if url.contains('#') && current.as_str().map(base) == Some(base(url)) {
        b.cdp
            .call(session, "Page.navigate", json!({ "url": "about:blank" }))
            .await?;
    }
    // Subscribed before the navigation, so its document request counts toward settling.
    let mut events = b.cdp.events();
    let reply = b
        .cdp
        .call(session, "Page.navigate", json!({ "url": url }))
        .await?;
    if let Some(error) = reply["errorText"].as_str().filter(|e| !e.is_empty()) {
        return Err(format!("cannot open {url}: {error}"));
    }
    Ok(settle_on(&mut events, &b.page_session).await)
}

/// Evaluates `expression` in the page and returns its value, or the page's exception as `Err`.
async fn evaluate(b: &DevToolsBrowser, expression: &str) -> Result<Value, String> {
    let reply = b
        .cdp
        .call(
            Some(&b.page_session),
            "Runtime.evaluate",
            json!({ "expression": expression, "returnByValue": true }),
        )
        .await?;
    if let Some(details) = reply.get("exceptionDetails") {
        let reason = details["exception"]["description"]
            .as_str()
            .or(details["text"].as_str())
            .unwrap_or("an exception");
        return Err(format!("page script failed: {reason}"));
    }
    Ok(reply["result"]["value"].clone())
}

/// Calls one of the `(selector) => ...` scripts above with `selector`.
async fn call_with_selector(
    b: &DevToolsBrowser,
    function: &str,
    selector: &str,
) -> Result<Value, String> {
    evaluate(b, &format!("({function})({})", json!(selector))).await
}

fn string(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

/// Reads the rendered page: its links, the controls that are safe to click, and its forms.
pub async fn snapshot(b: &DevToolsBrowser) -> Result<Snapshot, String> {
    let page = evaluate(b, EXTRACT_JS).await?;
    if !page.is_object() {
        return Err("the page could not be read".into());
    }
    let list = |key: &str| page[key].as_array().cloned().unwrap_or_default();
    let links: Vec<String> = list("links").iter().map(string).collect();
    let clickables: Vec<Clickable> = list("clickables")
        .iter()
        .filter(|item| !never_click(item["attrs"].as_str().unwrap_or_default()))
        .map(|item| Clickable {
            selector: string(&item["selector"]),
            label: string(&item["label"]),
            x: item["x"].as_f64().unwrap_or_default(),
            y: item["y"].as_f64().unwrap_or_default(),
        })
        .collect();
    let forms: Vec<FormInfo> = list("forms")
        .iter()
        .map(|item| FormInfo {
            selector: string(&item["selector"]),
            action: string(&item["action"]),
            fields: item["fields"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|pair| (string(&pair[0]), string(&pair[1])))
                .collect(),
            attrs: string(&item["attrs"]),
            submits: item["submits"]
                .as_array()
                .into_iter()
                .flatten()
                .map(string)
                .collect(),
            hidden: item["hidden"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|pair| (string(&pair[0]), string(&pair[1])))
                .collect(),
        })
        .collect();
    let labels: Vec<String> = clickables
        .iter()
        .map(|c| c.label.clone())
        .chain(forms.iter().map(|f| {
            let names: Vec<&str> = f.fields.iter().map(|(name, _)| name.as_str()).collect();
            format!("form {} {}", f.action, names.join(" "))
        }))
        .collect();
    Ok(Snapshot {
        url: string(&page["url"]),
        fingerprint: fingerprint(&links, &labels),
        links,
        clickables,
        forms,
    })
}

/// Clicks a control with real mouse events at its centre, worked out again just before the
/// click, then waits for the requests it causes to settle. `Err` if the selector no longer
/// names a rendered element. Whether the page settled in time is not an error.
pub async fn click(b: &DevToolsBrowser, c: &Clickable) -> Result<(), String> {
    let mut events = b.cdp.events();
    let centre = call_with_selector(b, LOCATE_JS, &c.selector).await?;
    let (Some(x), Some(y)) = (centre["x"].as_f64(), centre["y"].as_f64()) else {
        return Err(format!("\"{}\" is no longer on the page", c.label));
    };
    let session = Some(b.page_session.as_str());
    for (kind, buttons) in [("mouseMoved", 0), ("mousePressed", 1), ("mouseReleased", 0)] {
        let mut event = json!({ "type": kind, "x": x, "y": y });
        if kind != "mouseMoved" {
            event["button"] = json!("left");
            event["buttons"] = json!(buttons);
            event["clickCount"] = json!(1);
        }
        b.cdp
            .call(session, "Input.dispatchMouseEvent", event)
            .await?;
    }
    settle_on(&mut events, &b.page_session).await;
    Ok(())
}

/// Fills a form with safe values — text `gulp`, email `test@example.com`, number `1`, the first
/// `<select>` option, checkboxes ticked — submits it, and waits for the requests it causes to
/// settle. Hidden, file and read-only fields keep their values, and elements other than
/// `<input>`, `<textarea>` and `<select>` (`<object>`, custom elements) are left alone. `Err` if
/// the form is gone or the fill script throws.
pub async fn fill_and_submit(b: &DevToolsBrowser, f: &FormInfo) -> Result<(), String> {
    let mut events = b.cdp.events();
    if call_with_selector(b, FILL_JS, &f.selector).await? != json!(true) {
        return Err(format!(
            "the form submitting to {} is no longer on the page",
            f.action
        ));
    }
    settle_on(&mut events, &b.page_session).await;
    Ok(())
}

/// Whether a control must never be clicked because it would end the session, destroy data or
/// spend money. `attrs` is its text, `id`, `name`, `class`, `href`, `aria-label` and `title`
/// joined together.
///
/// It matches the logout pattern ([`is_logout_text`]); or, anywhere and ignoring case, one of
/// `delet`, `remov`, `destroy`, `unsubscrib`, `deactivat`, `pay`, `purchas`, `checkout`, `buy`
/// (the spec's words with a trailing `e` dropped); or `check out`, `check-out` or `check_out` (a
/// run of whitespace counts as one space). Matching inside longer words is deliberate: `payment`,
/// `deletion` and `Unsubscribed` must match, and a false positive (`payload`, `buyer`) only costs
/// coverage, while a miss could pay for or delete something on the target.
pub fn never_click(attrs: &str) -> bool {
    let lower = attrs.to_lowercase();
    let spaced = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    is_logout_text(attrs)
        || NEVER_CLICK_STEMS.iter().any(|word| lower.contains(word))
        || ["check out", "check-out", "check_out"]
            .iter()
            .any(|split| spaced.contains(split))
}

/// Whether a URL must never be requested by the crawl or the audit: its path, query or fragment
/// reads as a logout or as a destructive action by [`never_click`]. The host is not looked at, so
/// a site named `payments.example` can still be scanned.
pub fn never_follow(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let tail = rest.find(['/', '?', '#']).map_or("", |at| &rest[at..]);
    crate::scanner::session::is_logout_url(url) || never_click(tail)
}

/// Whether a hidden field turns a form post into a DELETE, PUT or PATCH, as frameworks read
/// `_method`, `X-HTTP-Method-Override` and the like: a field whose name holds `method`, whatever
/// the case, and whose value is one of those verbs (a JSON string's quotes allowed).
pub fn overrides_method(name: &str, value: &str) -> bool {
    let verb = value.trim().trim_matches('"').trim().to_ascii_lowercase();
    name.to_ascii_lowercase().contains("method")
        && ["delete", "put", "patch"].contains(&verb.as_str())
}

/// Whether a form must never be submitted or fuzzed, whatever its action says: [`never_click`]
/// matches its `id`, `name` or `class` (`attrs`), the text or attributes of one of its submit
/// controls (`submits`), or one of its hidden fields as `name=value`; or a hidden field
/// [`overrides_method`] to DELETE, PUT or PATCH. A Rails `button_to "Delete"` is a POST to
/// `/items/5` carrying `_method=delete`; a "Deactivate account" button can sit on a form that
/// posts to `/profile`. The value of an anti-forgery field is random and is not read, so a token
/// that happens to spell `pay` does not count.
pub fn destructive_controls(attrs: &str, submits: &[String], hidden: &[(String, String)]) -> bool {
    never_click(attrs)
        || submits.iter().any(|submit| never_click(submit))
        || hidden.iter().any(|(name, value)| {
            overrides_method(name, value)
                || if crate::scanner::session::is_csrf_field(name) {
                    never_click(name)
                } else {
                    never_click(&format!("{name}={value}"))
                }
        })
}

/// [`destructive_controls`] for a form the browser read.
pub fn destructive_form(form: &FormInfo) -> bool {
    destructive_controls(&form.attrs, &form.submits, &form.hidden)
}

/// A hash of a page's state that ignores order and repeats: two snapshots with the same links
/// and the same labels are the same state. Deterministic within one process.
pub fn fingerprint(links: &[String], labels: &[String]) -> u64 {
    fn sorted(items: &[String]) -> Vec<&String> {
        let mut items: Vec<&String> = items.iter().collect();
        items.sort();
        items.dedup();
        items
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    sorted(links).hash(&mut hasher);
    sorted(labels).hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_follow_reads_the_path_query_and_fragment_but_not_the_host() {
        for url in [
            "http://a.test/account/delete?id=7",
            "http://a.test/logout",
            "http://a.test/app#/checkout",
            "http://a.test/x?action=remove",
        ] {
            assert!(never_follow(url), "{url}");
        }
        for url in [
            "http://payments.example/",
            "http://a.test/app#/search",
            "http://a.test/products?page=2",
        ] {
            assert!(!never_follow(url), "{url}");
        }
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn fingerprint_ignores_order() {
        let a = fingerprint(
            &strings(&["http://a.test/1", "http://a.test/2"]),
            &strings(&["Next", "Load more"]),
        );
        let b = fingerprint(
            &strings(&["http://a.test/2", "http://a.test/1", "http://a.test/1"]),
            &strings(&["Load more", "Next"]),
        );
        assert_eq!(a, b);
        let other = fingerprint(
            &strings(&["http://a.test/1", "http://a.test/3"]),
            &strings(&["Next", "Load more"]),
        );
        assert_ne!(a, other);
        // A string counts differently as a link than as a label.
        assert_ne!(
            fingerprint(&strings(&["x"]), &[]),
            fingerprint(&[], &strings(&["x"]))
        );
    }

    fn form(attrs: &str, submits: &[&str], hidden: &[(&str, &str)]) -> FormInfo {
        FormInfo {
            selector: "form".into(),
            action: "http://a.test/items/5".into(),
            fields: Vec::new(),
            attrs: attrs.into(),
            submits: submits.iter().map(|s| s.to_string()).collect(),
            hidden: hidden
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn destructive_forms_are_recognised_by_their_controls_and_hidden_fields() {
        // Rails `button_to "Delete"`: the action reads as harmless.
        assert!(destructive_form(&form(
            " button_to",
            &["Delete    "],
            &[("_method", "delete"), ("authenticity_token", "x")]
        )));
        // A method override alone, whatever the button says.
        for (name, value) in [
            ("_method", "DELETE"),
            ("_method", "put"),
            ("_method", " Patch "),
            ("X-HTTP-Method-Override", "delete"),
            ("x_http_method", "PUT"),
        ] {
            assert!(
                destructive_form(&form("", &["Save"], &[(name, value)])),
                "{name}={value}"
            );
        }
        // Submit controls: text, value, class, or a `formaction` that reads as destructive.
        for submit in [
            "Deactivate account",
            " Pay now",
            "Go    btn-remove",
            "Go       /orders/9/delete",
        ] {
            assert!(destructive_form(&form("", &[submit], &[])), "{submit}");
        }
        // One destructive control among several is enough.
        assert!(destructive_form(&form("", &["Save", "Delete"], &[])));
        assert!(destructive_form(&form("delete-form", &["Go"], &[])));
        assert!(destructive_form(&form(
            "",
            &["Go"],
            &[("action", "remove")]
        )));
        // Harmless forms, and a token that happens to spell a stem.
        assert!(!destructive_form(&form("search", &["Find"], &[])));
        assert!(!destructive_form(&form(
            "",
            &["Save"],
            &[("_method", "post")]
        )));
        assert!(!destructive_form(&form(
            "",
            &["Save"],
            &[("authenticity_token", "xPaYbUy3")]
        )));
    }

    #[test]
    fn never_click_matches_logout_and_destructive_controls() {
        for attrs in [
            "Log out",
            r#"id="deleteAccount""#,
            r#"class="btn-buy""#,
            r#"aria-label="Sign out""#,
            "/account/logout",
            "REMOVE_ITEM",
            "Checkout",
            "onPay",
            "Proceed to payment",
            r#"href="/payments/new""#,
            "Complete purchases",
            "Confirm deletion",
            "Unsubscribed",
            "Removing…",
            "Stop purchasing",
            r#"id="CheckOut""#,
            "Check out",
            "check-out",
        ] {
            assert!(never_click(attrs), "{attrs}");
        }
        for attrs in ["Search", "Next page", "Catalog", "Check our prices"] {
            assert!(!never_click(attrs), "{attrs}");
        }
    }
}
