//! Finds the login form on a page: the form with a password field, the text or email field just
//! before it, and every other field (hidden CSRF tokens included) with its default value.

use super::crawler::{attribute, forms_with_actions};

/// A form that signs a user in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginForm {
    /// Absolute URL the form submits to.
    pub action: String,
    /// True when the form submits with GET.
    pub get: bool,
    pub username_field: String,
    pub password_field: String,
    /// Every other named field with its default value, in document order.
    pub fields: Vec<(String, String)>,
}

/// The first form on the page that has a password field and a text or email field before it.
pub fn find_login_form(page_url: &str, html: &str) -> Option<LoginForm> {
    let lower = html.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(start) = lower[cursor..].find("<form") {
        let from = cursor + start;
        let end = lower[from..]
            .find("</form>")
            .map_or(html.len(), |at| from + at);
        cursor = end;
        let chunk = &html[from..end];
        if let Some(form) = login_form_in(page_url, chunk) {
            return Some(form);
        }
    }
    None
}

/// True when a single response body shows a login form (the session check's logged-out sign).
pub fn body_has_login_form(body: &str) -> bool {
    // The page URL only resolves the form action, which this question does not need.
    find_login_form("http://localhost/", body).is_some()
}

fn login_form_in(page_url: &str, chunk: &str) -> Option<LoginForm> {
    let inputs = typed_inputs(chunk);
    let password_at = inputs.iter().position(|(_, kind)| kind == "password")?;
    let is_text = |kind: &str| matches!(kind, "text" | "email" | "tel" | "search");
    let username = inputs[..password_at]
        .iter()
        .rev()
        .find(|(_, kind)| is_text(kind))
        .or_else(|| inputs.iter().find(|(_, kind)| is_text(kind)))
        .map(|(name, _)| name.clone())?;
    let password = inputs[password_at].0.clone();

    let form = forms_with_actions(&format!("{chunk}</form>"), page_url)
        .into_iter()
        .next()?;
    let fields = form
        .fields
        .into_iter()
        .filter(|(name, _)| *name != username && *name != password)
        .collect();
    Some(LoginForm {
        action: form.action,
        get: form.get,
        username_field: username,
        password_field: password,
        fields,
    })
}

/// Named `<input>` tags with their lower-cased type (`text` when absent), in document order.
fn typed_inputs(chunk: &str) -> Vec<(String, String)> {
    let lower = chunk.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut at = 0usize;
    while let Some(rel) = lower[at..].find("<input") {
        let start = at + rel;
        let end = chunk[start..].find('>').map_or(chunk.len(), |e| start + e);
        at = end.max(start + 1);
        let tag = &chunk[start..end];
        if let Some(name) = attribute(tag, "name").filter(|n| !n.is_empty()) {
            let kind = attribute(tag, "type")
                .unwrap_or_else(|| "text".into())
                .to_ascii_lowercase();
            out.push((name, kind));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_password_and_preceding_text_field() {
        let html = r#"<form action="/login" method="post"><input name="user"><input type="password" name="pass"></form>"#;
        let form = find_login_form("http://app.test/account", html).expect("login form");
        assert_eq!(form.username_field, "user");
        assert_eq!(form.password_field, "pass");
        assert!(!form.get);
        assert_eq!(form.action, "http://app.test/login");
    }

    #[test]
    fn login_form_with_email_field_and_leading_hidden_token() {
        let html = r#"<form method="post"><input type="hidden" name="csrf" value="t1">
            <input type="email" name="email"><input type="password" name="pw"></form>"#;
        let form = find_login_form("http://app.test/signin", html).expect("login form");
        assert_eq!(form.username_field, "email");
        assert_eq!(form.password_field, "pw");
        assert!(form
            .fields
            .contains(&("csrf".to_string(), "t1".to_string())));
        assert_eq!(form.action, "http://app.test/signin");
    }

    #[test]
    fn page_without_password_field_has_no_login_form() {
        let html = r#"<form action="/search"><input name="q"></form>"#;
        assert!(find_login_form("http://app.test/", html).is_none());
    }

    #[test]
    fn body_has_login_form_needs_a_password_field() {
        let login =
            r#"<form method="post"><input name="u"><input type="password" name="p"></form>"#;
        assert!(body_has_login_form(login));
        assert!(!body_has_login_form(r#"<form><input name="q"></form>"#));
        assert!(!body_has_login_form("Welcome alice"));
    }

    #[test]
    fn skips_non_login_forms_before_the_login_form() {
        let html = r#"<form action="/search"><input name="q"></form>
            <form action="/in" method="POST"><input name="u"><input type="password" name="p"></form>"#;
        let form = find_login_form("http://app.test/", html).expect("login form");
        assert_eq!(form.action, "http://app.test/in");
    }
}
