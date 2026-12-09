//! The JavaScript-aware crawl: a headless Chromium, driven over the DevTools protocol, explores
//! the target by reading the rendered page, clicking its controls and filling its forms.
//!
//!   * [`page`] drives one page: wait for the network to settle, read what is on it, click a
//!     control, fill and submit a form.
//!   * [`capture`] keeps the browser inside the scope and records the requests the app makes.
//!   * [`crawl`] is the crawl loop over the app's states, with the scan session in the browser;
//!     [`js_crawl`] starts the browser, crawls, and kills it.

pub mod capture;
pub mod crawl;
pub mod page;

pub use crawl::{crawl_page, js_crawl, JsCoverage};
