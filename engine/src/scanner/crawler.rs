//! The crawler: walk a target from a seed URL, staying inside scope.
//!
//! Link and form extraction are pure functions over the HTML so they can be tested without a
//! network; the walk itself is async and drives them.

use std::collections::{BTreeSet, HashSet};

use super::active::{InjectionMethod, InjectionPoint};
use super::http::{parse_response, Response};
use super::js_crawl::capture::CapturedRequest;
use super::profile::InsertionKind;
use super::session::ScanSession;
use super::{Coverage, Finding, Scope};

/// What the crawl reports as it goes.
#[derive(Clone, Debug)]
pub enum Progress {
    Fetching(String),
    /// A page came back: its status, and how many steps it is from the seed.
    Fetched { url: String, status: u16, depth: usize },
    Skipped { url: String, reason: &'static str },
    Finished { pages: usize, findings: usize },
}

/// Collapses `.` and `..` segments. Without this a crawl emits `/x/../z` URLs, which no server
/// serves and no scope rule matches.
pub fn normalise_path(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    if out.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", out.join("/"))
    }
}

/// Resolves a possibly-relative reference against the page it was found on.
pub fn resolve(base: &str, reference: &str) -> Option<String> {
    // Fragments are client-side only; following them would re-crawl the same page.
    let reference = reference.trim().split('#').next().unwrap_or("").trim();
    if reference.is_empty() || reference.starts_with('#') {
        return None;
    }
    // Not worth crawling, and often not even fetchable.
    if reference.starts_with("mailto:")
        || reference.starts_with("tel:")
        || reference.starts_with("javascript:")
        || reference.starts_with("data:")
    {
        return None;
    }
    if let Some(rest) = reference.strip_prefix("//") {
        let scheme = if base.starts_with("https://") { "https" } else { "http" };
        return Some(format!("{scheme}://{rest}"));
    }
    if reference.starts_with("http://") || reference.starts_with("https://") {
        return Some(reference.to_string());
    }
    let Some((scheme, scheme_host)) = base.split_once("://") else {
        return None;
    };
    let authority = scheme_host.split('/').next().unwrap_or(scheme_host);
    let origin = format!("{scheme}://{authority}");
    if reference.starts_with('/') {
        return Some(format!("{origin}{}", normalise_path(reference)));
    }
    let base_path = super::http::path_of(base);
    let directory = match base_path.rfind('/') {
        Some(index) => &base_path[..=index],
        None => "/",
    };
    Some(format!("{origin}{}", normalise_path(&format!("{directory}{reference}"))))
}

/// Pulls every same-document link and form action URL out of an HTML body.
pub fn links(body: &str, base: &str) -> Vec<String> {
    let mut found = Vec::new();
    let lower = body.to_ascii_lowercase();
    for attribute in ["href=\"", "href='", "src=\"", "src='", "action=\"", "action='"] {
        let mut cursor = 0usize;
        while let Some(start) = lower[cursor..].find(attribute) {
            let from = cursor + start + attribute.len();
            let quote = &attribute[attribute.len() - 1..];
            let Some(end) = body[from..].find(quote) else { break };
            let raw = &body[from..from + end];
            cursor = from + end;
            if let Some(url) = resolve(base, raw) {
                found.push(url);
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// The URLs of anchors whose visible text says logout ("Log out", "Sign out").
pub fn logout_anchor_urls(body: &str, base: &str) -> HashSet<String> {
    let mut found = HashSet::new();
    let lower = body.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(start) = lower[cursor..].find("<a ") {
        let from = cursor + start;
        let Some(tag_end) = lower[from..].find('>') else { break };
        let text_start = from + tag_end + 1;
        let text_end = lower[text_start..].find("</a").map_or(lower.len(), |at| text_start + at);
        cursor = text_start;
        let Some(href) = attribute(&body[from..from + tag_end], "href") else { continue };
        let text = strip_tags(&body[text_start..text_end]);
        if super::session::is_logout_text(&text) {
            if let Some(url) = resolve(base, &href) {
                found.insert(url);
            }
        }
    }
    found
}

/// The text of an HTML fragment with its tags removed.
fn strip_tags(html: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

/// Pulls every form and its fields out of an HTML body.
pub fn forms(body: &str, base: &str) -> Vec<Vec<(String, String)>> {
    forms_with_actions(body, base)
        .into_iter()
        .map(|form| form.fields)
        .collect()
}

/// A form on a page: where it submits, whether it submits as GET (the HTML default, and what a
/// missing or unknown `method` means) or POST, and its named fields with their default values.
/// `destructive` marks a form that must never be submitted or fuzzed
/// ([`super::js_crawl::page::destructive_controls`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HtmlForm {
    pub action: String,
    pub get: bool,
    pub fields: Vec<(String, String)>,
    pub destructive: bool,
}

/// Every form on the page that has at least one named field.
pub fn forms_with_actions(body: &str, base: &str) -> Vec<HtmlForm> {
    let mut found = Vec::new();
    let lower = body.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(start) = lower[cursor..].find("<form") {
        let from = cursor + start;
        let Some(end) = lower[from..].find("</form>") else { break };
        let chunk = &body[from..from + end];
        cursor = from + end;

        let form_tag_end = chunk.find('>').unwrap_or(chunk.len());
        let form_tag = &chunk[..form_tag_end];
        let action = attribute(form_tag, "action")
            .filter(|act| !act.trim().is_empty())
            .and_then(|act| resolve(base, &act))
            .unwrap_or_else(|| base.to_string());
        let get = !attribute(form_tag, "method")
            .is_some_and(|method| method.trim().eq_ignore_ascii_case("post"));
        let fields = form_fields(&chunk[form_tag_end..]);
        if !fields.is_empty() {
            let attrs = ["id", "name", "class"]
                .map(|name| attribute(form_tag, name).unwrap_or_default())
                .join(" ");
            let submits = submit_controls(body, chunk, attribute(form_tag, "id").as_deref());
            let destructive = super::js_crawl::page::destructive_controls(
                &attrs,
                &submits,
                &hidden_fields(&chunk[form_tag_end..]),
            );
            found.push(HtmlForm {
                action,
                get,
                fields,
                destructive,
            });
        }
    }
    found
}

/// Each start tag named `tag` (`<button`, `<input`) in `html`, with the text up to its closing
/// tag for a `<button`.
fn start_tags<'a>(html: &'a str, tag: &str) -> Vec<(&'a str, String)> {
    let lower = html.to_ascii_lowercase();
    let mut found = Vec::new();
    let mut at = 0usize;
    while let Some(pos) = lower[at..].find(tag) {
        let start = at + pos;
        let Some(end) = html[start..].find('>').map(|end| start + end) else {
            break;
        };
        at = end + 1;
        // `<button` must not match `<buttonish-element`.
        if lower[start + tag.len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            continue;
        }
        let text = if tag == "<button" {
            let close = lower[at..]
                .find("</button")
                .map_or(html.len(), |pos| at + pos);
            strip_tags(&html[at..close])
        } else {
            String::new()
        };
        found.push((&html[start..end], text));
    }
    found
}

/// The submit controls a form owns, each as its start tag and text: the buttons and submit or
/// image inputs inside it (`chunk`), and, when the form has an `id`, those anywhere on the page
/// (`body`) tied to it by `form="<id>"`.
fn submit_controls(body: &str, chunk: &str, id: Option<&str>) -> Vec<String> {
    let is_submit = |tag: &str| {
        attribute(tag, "type").is_some_and(|kind| {
            matches!(
                kind.trim().to_ascii_lowercase().as_str(),
                "submit" | "image"
            )
        })
    };
    let owned = |tag: &str| {
        id.filter(|id| !id.is_empty())
            .is_some_and(|id| attribute(tag, "form").as_deref() == Some(id))
    };
    let mut controls = Vec::new();
    for (html, inside) in [(chunk, true), (body, false)] {
        for (tag, text) in start_tags(html, "<button") {
            if inside || owned(tag) {
                controls.push(format!("{tag} {text}"));
            }
        }
        for (tag, _) in start_tags(html, "<input") {
            if is_submit(tag) && (inside || owned(tag)) {
                controls.push(tag.to_string());
            }
        }
    }
    controls
}

/// The named hidden fields of a form, as (name, value).
fn hidden_fields(chunk: &str) -> Vec<(String, String)> {
    start_tags(chunk, "<input")
        .into_iter()
        .filter(|(tag, _)| {
            attribute(tag, "type").is_some_and(|kind| kind.trim().eq_ignore_ascii_case("hidden"))
        })
        .filter_map(|(tag, _)| {
            let name = attribute(tag, "name").filter(|name| !name.is_empty())?;
            Some((name, attribute(tag, "value").unwrap_or_default()))
        })
        .collect()
}

/// Named `<input>`, `<textarea>` and `<select>` fields, in document order, with the value each
/// submits by default: an input's `value`, a textarea's text, a select's first option.
fn form_fields(chunk: &str) -> Vec<(String, String)> {
    const TAGS: [&str; 3] = ["<input", "<textarea", "<select"];
    let lower = chunk.to_ascii_lowercase();
    let mut fields = Vec::new();
    let mut at = 0usize;
    while let Some((start, tag_name)) = TAGS
        .iter()
        .filter_map(|tag| lower[at..].find(tag).map(|pos| (at + pos, *tag)))
        .min_by_key(|(pos, _)| *pos)
    {
        let Some(tag_end) = chunk[start..].find('>') else { break };
        let tag = &chunk[start..start + tag_end];
        at = start + tag_end + 1;
        let Some(name) = attribute(tag, "name").filter(|name| !name.is_empty()) else {
            continue;
        };
        match tag_name {
            "<input" => {
                let kind = attribute(tag, "type").unwrap_or_else(|| "text".to_string());
                // Buttons and file pickers never carry an interesting value.
                if ["submit", "button", "image", "reset", "file"]
                    .contains(&kind.to_ascii_lowercase().as_str())
                {
                    continue;
                }
                fields.push((name, attribute(tag, "value").unwrap_or_default()));
            }
            "<textarea" => {
                let close = lower[at..].find("</textarea").map_or(at, |pos| at + pos);
                fields.push((name, chunk[at..close].to_string()));
                at = close;
            }
            _ => {
                let close = lower[at..].find("</select").map_or(chunk.len(), |pos| at + pos);
                let options = &chunk[at..close];
                let first = options.to_ascii_lowercase().find("<option").and_then(|pos| {
                    let end = options[pos..].find('>')?;
                    attribute(&options[pos..pos + end], "value")
                });
                fields.push((name, first.unwrap_or_default()));
                at = close;
            }
        }
    }
    fields
}

/// The value of attribute `name` on an HTML start tag, quoted with `"`, `'` or not at all. The
/// name must match a whole attribute, so `data-name` or `username` is never `name`.
pub(super) fn attribute(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let name = name.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = lower[from..].find(&name) {
        let start = from + rel;
        from = start + name.len();
        if start == 0 || !bytes[start - 1].is_ascii_whitespace() {
            continue;
        }
        let mut i = start + name.len();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let rest = &tag[i..];
        return Some(match bytes.get(i) {
            Some(&quote @ (b'"' | b'\'')) => {
                let inner = &rest[1..];
                inner[..inner.find(quote as char).unwrap_or(inner.len())].to_string()
            }
            _ => rest[..rest
                .find(|c: char| c.is_ascii_whitespace() || c == '>')
                .unwrap_or(rest.len())]
                .to_string(),
        });
    }
    None
}

/// `action` with `fields` as its query string, the way a browser submits a GET form: the form
/// data replaces any query the action already had.
pub(super) fn with_form_query(action: &str, fields: &[(String, String)]) -> String {
    let action = action.split('#').next().unwrap_or(action);
    let base = action.split('?').next().unwrap_or(action);
    let pairs: Vec<String> = fields
        .iter()
        .map(|(name, value)| format!("{}={}", super::http::encode(name), super::http::encode(value)))
        .collect();
    format!("{base}?{}", pairs.join("&"))
}

/// Injection points a page offers, gated by the profile's allowed insertion `kinds`:
/// query parameters, form fields, JSON properties, request headers, and path segments,
/// skipping ignored analytics/session parameters from `AuditDefaults.json`.
///
/// Cookie insertion points would come from the baseline response's `Set-Cookie` names, which this
/// pure `(url, body, kinds)` entry point does not have, so `Cookie` is skipped here.
pub fn injection_points(url: &str, body: &str, kinds: &BTreeSet<InsertionKind>) -> Vec<InjectionPoint> {
    let mut points = Vec::new();

    let path = super::http::path_of(url);
    if kinds.contains(&InsertionKind::Query) {
        if let Some(query) = path.split_once('?').map(|(_, q)| q) {
            for pair in query.split('&') {
                if let Some((name, _)) = pair.split_once('=') {
                    let decoded = decode(name);
                    if !decoded.is_empty() && !super::active::is_ignored_insertion_point(&decoded) {
                        points.push(InjectionPoint::query(url, &decoded));
                    }
                }
            }
        }
    }

    if kinds.contains(&InsertionKind::Form) {
        // A form that destroys data or spends money is never fuzzed, whatever its action says.
        for form in forms_with_actions(body, url)
            .into_iter()
            .filter(|form| !form.destructive)
        {
            for (index, (name, _)) in form.fields.iter().enumerate() {
                if super::active::is_ignored_insertion_point(name) {
                    continue;
                }
                if form.get {
                    // A GET form sends every field in the action's query string (GitHub
                    // issue #3: posting it instead was refused, hiding reflected XSS).
                    let target = with_form_query(&form.action, &form.fields);
                    points.push(InjectionPoint::query(&target, name));
                } else {
                    let mut siblings = form.fields.clone();
                    siblings.remove(index);
                    let mut point = InjectionPoint::query(&form.action, name);
                    point.method = InjectionMethod::Form;
                    point.siblings = siblings;
                    points.push(point);
                }
            }
        }
    }

    if kinds.contains(&InsertionKind::Json) && body.trim_start().starts_with('{') {
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(body)
        {
            for key in map.keys().take(8) {
                if !super::active::is_ignored_insertion_point(key) {
                    points.push(InjectionPoint::json_field(url, key));
                }
            }
        }
    }

    if kinds.contains(&InsertionKind::Header) {
        for header in ["User-Agent", "Referer", "X-Forwarded-For"] {
            points.push(InjectionPoint::header(url, header));
        }
    }

    if kinds.contains(&InsertionKind::Path) {
        if let Some(origin) = origin_of(url) {
            let path_only = path.split(['?', '#']).next().unwrap_or(&path);
            let segments: Vec<&str> = path_only.split('/').collect();
            for (index, segment) in segments.iter().enumerate() {
                if segment.is_empty() {
                    continue;
                }
                let mut rebuilt = segments.clone();
                rebuilt[index] = "{value}";
                let templated = format!("{origin}{}", rebuilt.join("/"));
                let mut point = InjectionPoint::query(&templated, segment);
                point.method = InjectionMethod::Path;
                points.push(point);
            }
        }
    }

    points
}

/// Injection points a request the app made in the browser offers, gated by the allowed insertion
/// `kinds`: its query parameters (`Query`; for a non-`GET` request the probe keeps its verb,
/// body and `Content-Type`), the fields of a urlencoded body (`Form`, the other
/// fields kept as siblings), and the top-level string, number and boolean properties of a JSON
/// object body (`JsonField`, the other properties kept verbatim and in order). Body points keep
/// the request's own verb. Ignored analytics/session names are skipped, and a name repeated in
/// the query or body yields one point.
pub fn injection_points_for_request(
    req: &CapturedRequest,
    kinds: &BTreeSet<InsertionKind>,
) -> Vec<InjectionPoint> {
    let mut points = Vec::new();
    let usable = |name: &str, done: &mut HashSet<String>| {
        !name.is_empty()
            && !super::active::is_ignored_insertion_point(name)
            && done.insert(name.to_string())
    };
    let verb = Some(req.method.to_ascii_uppercase()).filter(|verb| verb != "POST");

    if kinds.contains(&InsertionKind::Query) {
        let method = req.method.to_ascii_uppercase();
        let mut done = HashSet::new();
        for (name, _) in req.query_pairs() {
            if usable(&name, &mut done) {
                let mut point = InjectionPoint::query(&req.url, &name);
                if method != "GET" {
                    // The probe goes to the same handler: same verb, same body.
                    point.http_method = Some(method.clone());
                    point.body = req.body.clone();
                    point.content_type = req.header("content-type").map(str::to_string);
                }
                points.push(point);
            }
        }
    }

    if kinds.contains(&InsertionKind::Form) {
        if let Some(fields) = req.form_fields() {
            let mut done = HashSet::new();
            for (index, (name, _)) in fields.iter().enumerate() {
                if !usable(name, &mut done) {
                    continue;
                }
                let mut point = InjectionPoint::query(&req.url, name);
                point.method = InjectionMethod::Form;
                point.siblings = fields.clone();
                point.siblings.remove(index);
                point.http_method = verb.clone();
                points.push(point);
            }
        }
    }

    if kinds.contains(&InsertionKind::Json) {
        if let Some(members) = req.json_members() {
            let mut done = HashSet::new();
            for (index, (name, raw)) in members.iter().enumerate() {
                let scalar = raw.starts_with(['"', '-', 't', 'f'])
                    || raw.starts_with(|c: char| c.is_ascii_digit());
                if !scalar || !usable(name, &mut done) {
                    continue;
                }
                let mut point = InjectionPoint::json_field(&req.url, name);
                point.siblings = members.clone();
                point.siblings.remove(index);
                point.position = index;
                point.http_method = verb.clone();
                points.push(point);
            }
        }
    }

    points
}

/// The request the app made, rebuilt for sending again unchanged (the audit's baseline for its
/// insertion points): its verb, path and query, `Content-Type` and body. The scan session adds
/// its cookies; the browser's own headers are not replayed. `None` for a URL that is not
/// absolute `http(s)` or a verb that is not a plain token.
pub fn baseline_request_for(req: &CapturedRequest) -> Option<(String, u16, bool, String)> {
    let (host, port, tls) = super::endpoint(&req.url)?;
    let verb = req.method.to_ascii_uppercase();
    if verb.is_empty() || !verb.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let default = if tls { 443 } else { 80 };
    let host_header = if port == default {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let target = super::http::path_of(&req.url);
    let mut head = format!("{verb} {target} HTTP/1.1\r\nHost: {host_header}\r\n");
    if let Some(content_type) = req.header("content-type") {
        head.push_str(&format!(
            "Content-Type: {}\r\n",
            content_type.replace(['\r', '\n'], "")
        ));
    }
    let body = req.body.as_deref().unwrap_or_default();
    if req.body.is_some() || verb != "GET" {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    Some((
        host,
        port,
        tls,
        format!("{head}Connection: close\r\n\r\n{body}"),
    ))
}

/// The `scheme://authority` of an absolute URL, dropping any path, query, or fragment.
fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if authority.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{authority}"))
}

/// Parses `Allow:` and `Disallow:` paths from `/robots.txt` (`CrawlDefaults.json` `request_robots_txt`).
pub fn parse_robots_txt(body: &str, base: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in body.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        for prefix in ["Disallow:", "Allow:", "disallow:", "allow:"] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let path = rest.trim();
                if path.starts_with('/') && !path.contains('*') {
                    if let Some(u) = resolve(base, path) {
                        if !out.contains(&u) {
                            out.push(u);
                        }
                    }
                }
            }
        }
    }
    out
}

/// Parses `<loc>...</loc>` URLs from `/sitemap.xml` (`CrawlDefaults.json` `request_sitemap`).
pub fn parse_sitemap_xml(body: &str, base: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(start) = rest.find("<loc>") {
        let after = &rest[start + 5..];
        let Some(end) = after.find("</loc>") else {
            break;
        };
        let raw = after[..end].trim();
        if let Some(u) = resolve(base, raw) {
            if !out.contains(&u) {
                out.push(u);
            }
        }
        rest = &after[end + 6..];
    }
    out
}

fn decode(value: &str) -> String {
    value.replace("+", " ").replace("%20", " ")
}

/// Walks a target, running passive analysis on everything it fetches. Every page is fetched
/// through `session`, so a cookie set on one page is sent on the next.
pub async fn crawl(
    seed: &str,
    scope: &Scope,
    session: &ScanSession,
    on_progress: &(dyn Fn(Progress) + Send + Sync),
    gate: &crate::scanner::pause::PauseGate,
) -> Coverage {
    let mut coverage = Coverage::default();
    if !scope.allows(seed) {
        on_progress(Progress::Skipped {
            url: seed.to_string(),
            reason: "seed is outside the scope",
        });
        return coverage;
    }

    let mut queue: std::collections::VecDeque<(String, usize)> =
        std::collections::VecDeque::from([(seed.to_string(), 0)]);
    let mut seen: HashSet<String> = HashSet::new();
    // Logout and destructive URLs already reported, so each is reported once however many pages
    // link to it.
    let mut logout_reported: HashSet<String> = HashSet::new();

    while let Some((url, depth)) = queue.pop_front() {
        if seen.len() >= scope.max_pages {
            break;
        }
        // Compare on the URL without its query so a parameterised page is crawled once.
        let key = super::http::path_of(&url);
        if !seen.insert(key) {
            continue;
        }
        if !scope.allows(&url) {
            on_progress(Progress::Skipped {
                url: url.clone(),
                reason: "outside the scope",
            });
            continue;
        }
        // The one place every queued URL passes (links, forms, redirects, robots, sitemap):
        // requesting a logout URL would end the session.
        if super::session::is_logout_url(&url) {
            if logout_reported.insert(url.clone()) {
                on_progress(Progress::Skipped { url: url.clone(), reason: "logout" });
            }
            continue;
        }
        // Nor is a link that reads as destructive or as spending money followed. The start URL
        // the user gave is always fetched.
        if depth > 0 && super::js_crawl::page::never_follow(&url) {
            if logout_reported.insert(url.clone()) {
                on_progress(Progress::Skipped {
                    url: url.clone(),
                    reason: "destructive",
                });
            }
            continue;
        }

        on_progress(Progress::Fetching(url.clone()));
        let Some((host, port, tls, raw)) =
            super::active::InjectionPoint::baseline_request(&url)
        else {
            continue;
        };
        // A paused scan fetches nothing, crawl included; a stopped one ends the crawl.
        if !gate.wait().await {
            break;
        }
        let response_text = match session.send(&host, port, &raw, tls, 15_000).await {
            Ok((_, text)) => text,
            Err(_) => continue,
        };
        let response: Response = parse_response(&response_text);
        coverage.requests_made += 1;
        coverage.pages.push((url.clone(), response.status));
        on_progress(Progress::Fetched { url: url.clone(), status: response.status, depth });

        // Passive analysis runs on everything fetched, whatever the depth.
        let findings: Vec<Finding> = super::passive::inspect(&url, &response);
        coverage.findings.extend(findings);

        // Only follow links while there is depth left and capacity to use.
        if depth >= scope.max_depth {
            continue;
        }
        if (300..400).contains(&response.status) {
            if let Some(loc) = response.header("location") {
                if let Some(next_url) = resolve(&url, loc) {
                    if !seen.contains(&super::http::path_of(&next_url)) && scope.allows(&next_url) {
                        queue.push_back((next_url, depth + 1));
                    }
                }
            }
        }
        if response.status < 200 || response.status >= 400 {
            continue;
        }
        if url.ends_with("/robots.txt") {
            for link in parse_robots_txt(&response.body, &url) {
                if !seen.contains(&super::http::path_of(&link)) && scope.allows(&link) {
                    queue.push_back((link, depth + 1));
                }
            }
            continue;
        }
        if url.ends_with("/sitemap.xml") {
            for link in parse_sitemap_xml(&response.body, &url) {
                if !seen.contains(&super::http::path_of(&link)) && scope.allows(&link) {
                    queue.push_back((link, depth + 1));
                }
            }
            continue;
        }
        let content_type = response.header("content-type").unwrap_or("");
        if !content_type.contains("html") && !response.body.contains('<') {
            continue;
        }

        let logout_anchors = logout_anchor_urls(&response.body, &url);
        for link in links(&response.body, &url) {
            // A link whose text says logout, though its URL does not.
            if logout_anchors.contains(&link) && scope.allows(&link) {
                if logout_reported.insert(link.clone()) {
                    on_progress(Progress::Skipped { url: link, reason: "logout" });
                }
                continue;
            }
            if !seen.contains(&super::http::path_of(&link)) && scope.allows(&link) {
                queue.push_back((link, depth + 1));
            }
        }
    }

    on_progress(Progress::Finished {
        pages: coverage.pages.len(),
        findings: coverage.findings.len(),
    });
    coverage
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A one-kind set, so a test exercises exactly the extraction it is about.
    fn only(kind: InsertionKind) -> BTreeSet<InsertionKind> {
        [kind].into_iter().collect()
    }

    /// Every insertion kind, for tests that want the full point set.
    fn all_kinds() -> BTreeSet<InsertionKind> {
        [
            InsertionKind::Query,
            InsertionKind::Form,
            InsertionKind::Json,
            InsertionKind::Cookie,
            InsertionKind::Path,
            InsertionKind::Header,
        ]
        .into_iter()
        .collect()
    }

    fn captured(method: &str, url: &str, content_type: &str, body: &str) -> CapturedRequest {
        CapturedRequest {
            method: method.into(),
            url: url.into(),
            headers: vec![("Content-Type".into(), content_type.into())],
            body: Some(body.into()),
            kind: super::super::js_crawl::capture::RequestKind::Fetch,
            blocked: false,
        }
    }

    #[test]
    fn baseline_request_replays_the_recorded_request() {
        let req = captured(
            "post",
            "http://a.test:8080/api/search?v=2#frag",
            "application/json",
            r#"{"q":"a"}"#,
        );
        let (host, port, tls, raw) = baseline_request_for(&req).unwrap();
        assert_eq!((host.as_str(), port, tls), ("a.test", 8080, false));
        assert!(raw.starts_with("POST /api/search?v=2 HTTP/1.1\r\nHost: a.test:8080\r\n"), "{raw}");
        assert!(raw.contains("Content-Type: application/json\r\n"), "{raw}");
        assert!(raw.contains("Content-Length: 9\r\n"), "{raw}");
        assert!(raw.ends_with("\r\n\r\n{\"q\":\"a\"}"), "{raw}");
        let mut bad = req.clone();
        bad.method = "PO ST".into();
        assert!(baseline_request_for(&bad).is_none());
    }

    #[test]
    fn json_field_request_keeps_siblings() {
        let req = captured(
            "POST",
            "http://a.test/api/search",
            "application/json",
            r#"{"q":"a","page":2,"safe":true,"filter":{"x":1},"tags":["a"],"none":null}"#,
        );
        let points = injection_points_for_request(&req, &only(InsertionKind::Json));
        let names: Vec<&str> = points.iter().map(|p| p.name.as_str()).collect();
        // Only string, number and boolean properties are probed.
        assert_eq!(names, vec!["q", "page", "safe"]);
        assert!(points.iter().all(|p| p.method == InjectionMethod::JsonField));
        let q = &points[0];
        assert_eq!(q.url, "http://a.test/api/search");
        assert_eq!(q.siblings[0], ("page".to_string(), "2".to_string()));
        let (_, _, _, raw) = q.request(r#"<x"y>"#).unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("POST /api/search HTTP/1.1"), "{head}");
        assert!(body.contains(r#""page":2"#), "{body}");
        assert!(body.contains(r#""safe":true"#), "{body}");
        assert!(body.contains(r#""q":"<x\"y>""#), "{body}");
        assert_eq!(
            body,
            r#"{"q":"<x\"y>","page":2,"safe":true,"filter":{"x":1},"tags":["a"],"none":null}"#
        );
        // The probed property keeps its place among the others.
        let (_, _, _, raw) = points[1].request("P").unwrap();
        assert!(
            raw.ends_with(r#"{"q":"a","page":"P","safe":true,"filter":{"x":1},"tags":["a"],"none":null}"#),
            "{raw}"
        );
        // The real verb is kept.
        let put = captured("PUT", "http://a.test/api/item", "application/json", r#"{"q":"a"}"#);
        let (_, _, _, raw) = injection_points_for_request(&put, &only(InsertionKind::Json))[0]
            .request("P")
            .unwrap();
        assert!(raw.starts_with("PUT /api/item HTTP/1.1"), "{raw}");
        // Without the Json kind there are no JSON points.
        assert!(injection_points_for_request(&req, &only(InsertionKind::Form)).is_empty());
    }

    #[test]
    fn query_points_of_a_non_get_request_keep_its_method_and_body() {
        let body = r#"{"name":"a","tags":["x"]}"#;
        let req = captured("POST", "http://a.test/api/items?id=1", "application/json", body);
        let points = injection_points_for_request(&req, &only(InsertionKind::Query));
        assert_eq!(points.len(), 1);
        let id = &points[0];
        assert_eq!((id.method, id.name.as_str()), (InjectionMethod::Query, "id"));
        let (_, _, _, raw) = id.request("P").unwrap();
        let (head, sent) = raw.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("POST /api/items?id=P HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("\r\nContent-Type: application/json"), "{head}");
        assert!(head.contains(&format!("\r\nContent-Length: {}", body.len())), "{head}");
        assert_eq!(sent, body);
        // A captured GET is probed as before: GET, no body.
        let mut get = captured("GET", "http://a.test/api/items?id=1", "", "");
        get.body = None;
        let (_, _, _, raw) = injection_points_for_request(&get, &only(InsertionKind::Query))[0]
            .request("P")
            .unwrap();
        assert_eq!(raw, InjectionPoint::query("http://a.test/api/items?id=1", "id").request("P").unwrap().3);
    }

    #[test]
    fn form_body_becomes_form_points() {
        let req = captured(
            "POST",
            "http://a.test/login?next=%2Fhome",
            "application/x-www-form-urlencoded",
            "user=a+b&pass=x%26y&_ga=1",
        );
        let points = injection_points_for_request(&req, &all_kinds());
        let summary: Vec<(InjectionMethod, &str)> =
            points.iter().map(|p| (p.method, p.name.as_str())).collect();
        assert_eq!(
            summary,
            vec![
                (InjectionMethod::Query, "next"),
                (InjectionMethod::Form, "user"),
                (InjectionMethod::Form, "pass"),
            ]
        );
        let user = &points[1];
        assert_eq!(user.url, "http://a.test/login?next=%2Fhome");
        assert_eq!(
            user.siblings,
            vec![
                ("pass".to_string(), "x&y".to_string()),
                ("_ga".to_string(), "1".to_string())
            ]
        );
        let (_, _, _, raw) = user.request("P").unwrap();
        assert!(raw.starts_with("POST /login?next=%2Fhome HTTP/1.1"), "{raw}");
        assert!(raw.ends_with("pass=x%26y&_ga=1&user=P"), "{raw}");
        // A text/plain body is not a form, and the Form kind gates form points.
        let text = captured("POST", "http://a.test/p", "text/plain", "a=1");
        assert!(injection_points_for_request(&text, &all_kinds()).is_empty());
        assert!(injection_points_for_request(&req, &only(InsertionKind::Query)).len() == 1);
    }

    #[test]
    fn relative_references_resolve_against_the_page() {
        // The last segment of the base is a file, so "z" is a sibling of it, not a child.
        assert_eq!(resolve("http://a.test/x/y", "z").unwrap(), "http://a.test/x/z");
        assert_eq!(resolve("http://a.test/x/y/", "z").unwrap(), "http://a.test/x/y/z");
        assert_eq!(resolve("http://a.test/x/y", "/z").unwrap(), "http://a.test/z");
        // "../z" climbs out of "/x/", landing at the root.
        assert_eq!(resolve("http://a.test/x/y", "../z").unwrap(), "http://a.test/z");
    }

    #[test]
    fn absolute_and_protocol_relative_references_are_kept() {
        assert_eq!(resolve("http://a.test/", "https://b.test/x").unwrap(), "https://b.test/x");
        assert_eq!(resolve("http://a.test/", "//b.test/x").unwrap(), "http://b.test/x");
        assert_eq!(resolve("https://a.test/", "//b.test/x").unwrap(), "https://b.test/x");
    }

    #[test]
    fn references_we_cannot_crawl_are_skipped() {
        for reference in ["mailto:a@b.test", "tel:+1", "javascript:void(0)", "data:text/html,x", "#top", ""] {
            assert!(resolve("http://a.test/", reference).is_none(), "{reference} should be skipped");
        }
    }

    #[test]
    fn fragments_are_stripped_so_a_page_is_crawled_once() {
        assert_eq!(resolve("http://a.test/x/", "y#frag").unwrap(), "http://a.test/x/y");
        assert_eq!(resolve("http://a.test/x", "/y#a").unwrap(), "http://a.test/y");
    }

    #[test]
    fn dot_segments_are_normalised() {
        assert_eq!(normalise_path("/x/y/../z"), "/x/z");
        assert_eq!(normalise_path("/x/./y"), "/x/y");
        assert_eq!(normalise_path("/../../etc/passwd"), "/etc/passwd");
        assert_eq!(normalise_path("/"), "/");
        assert_eq!(resolve("http://a.test/x/y", "../z").unwrap(), "http://a.test/z");
        assert_eq!(resolve("http://a.test/x/y", "../../z").unwrap(), "http://a.test/z");
    }

    #[test]
    fn links_are_extracted_deduplicated_and_sorted() {
        let body = r#"
            <a href="/one">1</a>
            <a href='/two'>2</a>
            <img src="https://cdn.test/a.png">
            <script src="/app.js"></script>
            <a href="/one">again</a>
        "#;
        let found = links(body, "http://a.test/");
        assert_eq!(
            found,
            vec![
                "http://a.test/app.js".to_string(),
                "http://a.test/one".to_string(),
                "http://a.test/two".to_string(),
                "https://cdn.test/a.png".to_string(),
            ]
        );
    }

    #[test]
    fn a_page_with_no_links_yields_nothing() {
        assert!(links("<p>nothing here</p>", "http://a.test/").is_empty());
    }

    #[test]
    fn form_fields_are_extracted_and_buttons_skipped() {
        let body = r#"<form action="/login" method="post">
            <input type="hidden" name="csrf" value="tok">
            <input type="text" name="user" value="">
            <input type="password" name="pass">
            <input type="submit" name="go" value="Sign in">
            <input type="checkbox" name="remember">
        </form>"#;
        let found = forms(body, "http://a.test/");
        assert_eq!(found.len(), 1);
        let names: Vec<&str> = found[0].iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["csrf", "user", "pass", "remember"], "submit button should be dropped");
    }

    #[test]
    fn destructive_forms_offer_no_injection_points() {
        let body = r#"
            <form class="button_to" method="post" action="/items/5"><input type="hidden" name="_method" value="delete"><button type="submit">Delete</button><input type="hidden" name="authenticity_token" value="xPaY"></form>
            <form method="post" action="/profile"><input name="nick"><button class="btn">Deactivate <b>account</b></button></form>
            <form method="post" action="/cart"><input name="qty"><input type="submit" value="Pay now"></form>
            <form method="post" action="/widgets/3"><input type="hidden" name="_method" value="patch"><input name="title"><button>Save</button></form>
            <form id="far" method="post" action="/orders/9"><input name="note"></form>
            <button form="far" type="submit">Remove</button>
            <form method="post" action="/notes"><input name="text"><button formaction="/notes/delete">Go</button></form>
            <form method="post" action="/comments"><input name="body"><input type="hidden" name="authenticity_token" value="xPaY"><button>Post</button></form>
            <form method="get" action="/find"><input name="q"><button>Find</button></form>"#;
        let points = injection_points("http://a.test/", body, &only(InsertionKind::Form));
        let mut targets: Vec<&str> = points
            .iter()
            .map(|p| p.url.split('?').next().unwrap_or_default())
            .collect();
        targets.dedup();
        assert_eq!(
            targets,
            vec!["http://a.test/comments", "http://a.test/find"],
            "{points:?}"
        );
    }

    #[test]
    fn forms_without_fields_are_not_reported() {
        assert!(forms(r#"<form action="/search"></form>"#, "http://a.test/").is_empty());
    }

    #[test]
    fn injection_points_cover_query_parameters() {
        let points = injection_points("http://a.test/s?q=1&page=2", "<p>x</p>", &only(InsertionKind::Query));
        let names: Vec<&str> = points.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["q", "page"]);
    }

    #[test]
    fn injection_points_cover_form_fields_as_posts() {
        let body = r#"<form method="post"><input name="user"><input name="pass"></form>"#;
        let points = injection_points("http://a.test/login", body, &only(InsertionKind::Form));
        assert_eq!(points.len(), 2);
        assert_eq!(points[0].method, super::super::active::InjectionMethod::Form);
        assert_eq!(points[0].name, "user");
        assert_eq!(points[0].siblings, vec![("pass".to_string(), String::new())]);
    }

    // GitHub issue #3: forms were always posted, so a GET search form, or a form with no method
    // (which HTML submits as GET), never reached the code that reflects its input.

    #[test]
    fn a_get_form_is_injected_as_a_query_with_its_other_fields() {
        let body = r#"<form action="/search?old=1" method="GET"><input name="q"><input type="hidden" name="lang" value="en"></form>"#;
        let points = injection_points("http://a.test/", body, &only(InsertionKind::Form));
        let q = points.iter().find(|p| p.name == "q").expect("q missing");
        assert_eq!(q.method, InjectionMethod::Query);
        assert_eq!(q.url, "http://a.test/search?q=&lang=en", "form data replaces the action's query");
        let (_, _, _, raw) = q.request("PAYLOAD").unwrap();
        assert!(raw.starts_with("GET /search?q=PAYLOAD&lang=en HTTP/1.1"), "{raw}");
    }

    #[test]
    fn a_form_without_a_method_is_submitted_as_get() {
        let body = r#"<form action="/find"><input name="term"></form>"#;
        let points = injection_points("http://a.test/", body, &only(InsertionKind::Form));
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].method, InjectionMethod::Query);
    }

    #[test]
    fn textarea_and_select_fields_are_injection_points() {
        let body = r#"<form method="post" action="/comment"><textarea name="body">hi</textarea><select name="topic"><option value="a">A</option><option value="b">B</option></select><input name="who"></form>"#;
        let found = forms(body, "http://a.test/");
        assert_eq!(
            found[0],
            vec![
                ("body".to_string(), "hi".to_string()),
                ("topic".to_string(), "a".to_string()),
                ("who".to_string(), String::new()),
            ]
        );
    }

    #[test]
    fn attributes_match_whole_names_and_unquoted_values() {
        let body = r#"<form action=/s><input data-name="decoy" name=q></form>"#;
        let points = injection_points("http://a.test/", body, &only(InsertionKind::Form));
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].name, "q", "data-name must not be read as name");
        assert_eq!(points[0].url, "http://a.test/s?q=");
    }

    #[test]
    fn urlencoded_parameter_names_are_decoded() {
        let points = injection_points("http://a.test/s?first%20name=x", "<p>x</p>", &only(InsertionKind::Query));
        assert_eq!(points[0].name, "first name");
    }

    #[test]
    fn insertion_kinds_gate_which_points_are_built() {
        // Query-only: no header or path points even though the URL has a path segment.
        let q = injection_points("http://a.test/s?q=1", "<p>x</p>", &only(InsertionKind::Query));
        assert!(q.iter().all(|p| p.method == InjectionMethod::Query));

        // Header kind adds three fixed request-header points.
        let h = injection_points("http://a.test/s?q=1", "<p>x</p>", &only(InsertionKind::Header));
        let header_names: Vec<&str> = h
            .iter()
            .filter(|p| p.method == InjectionMethod::Header)
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(header_names, vec!["User-Agent", "Referer", "X-Forwarded-For"]);

        // Path kind templates each path segment with a {value} marker.
        let p = injection_points("http://a.test/files/report", "", &only(InsertionKind::Path));
        let path_points: Vec<&InjectionPoint> =
            p.iter().filter(|p| p.method == InjectionMethod::Path).collect();
        assert_eq!(path_points.len(), 2, "two path segments");
        assert!(path_points.iter().any(|p| p.url == "http://a.test/{value}/report"));
        assert!(path_points.iter().any(|p| p.url == "http://a.test/files/{value}"));

        // All kinds together build at least the query, header, and path points.
        let everything = injection_points("http://a.test/files/report?q=1", "", &all_kinds());
        assert!(everything.iter().any(|p| p.method == InjectionMethod::Query));
        assert!(everything.iter().any(|p| p.method == InjectionMethod::Header));
        assert!(everything.iter().any(|p| p.method == InjectionMethod::Path));
    }

    #[test]
    fn attribute_parsing_handles_both_quote_styles() {
        assert_eq!(attribute(r#"<input name="a" value="b">"#, "name").unwrap(), "a");
        // Unquoted values are valid HTML.
        assert_eq!(attribute(r#"<input name=a>"#, "name").unwrap(), "a");
    }

    #[tokio::test]
    async fn crawl_refuses_a_seed_outside_scope() {
        let (proxy, _events) = crate::proxy::Proxy::new();
        let scope = Scope::for_host("example.com");
        let seen = std::sync::Mutex::new(Vec::new());
        let gate = crate::scanner::pause::PauseGate::new();
        let session = ScanSession::new(
            proxy,
            crate::scanner::session::LoginMethod::None,
            gate.clone(),
        );
        let coverage = crawl(
            "http://other.test/",
            &scope,
            &session,
            &|event| {
                if let Progress::Skipped { url, .. } = event {
                    seen.lock().unwrap().push(url);
                }
            },
            &gate,
        )
        .await;
        assert!(coverage.pages.is_empty());
        assert!(coverage.findings.is_empty());
        assert_eq!(seen.lock().unwrap().len(), 1);
    }
}