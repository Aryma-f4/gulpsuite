//! The JavaScript-aware crawl: a headless Chromium, driven over the DevTools protocol, explores
//! the target by reading the rendered page, clicking its controls and filling its forms.
//!
//!   * [`page`] drives one page: wait for the network to settle, read what is on it, click a
//!     control, fill and submit a form.
//!   * [`capture`] keeps the browser inside the scope and records the requests the app makes.

pub mod capture;
pub mod page;
