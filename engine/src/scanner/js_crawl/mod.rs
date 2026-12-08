//! The JavaScript-aware crawl: a headless Chromium, driven over the DevTools protocol, explores
//! the target by reading the rendered page, clicking its controls and filling its forms.
//!
//!   * [`page`] drives one page: wait for the network to settle, read what is on it, click a
//!     control, fill and submit a form.

pub mod page;
