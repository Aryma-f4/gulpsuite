//! Async pause gate: probes `await gate.wait()` before sending, so a paused
//! scan sends nothing until resumed.

use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

#[derive(Clone)]
pub struct PauseGate(Arc<(Mutex<bool>, Notify)>);

impl Default for PauseGate {
    fn default() -> Self {
        Self::new()
    }
}

impl PauseGate {
    pub fn new() -> Self {
        Self(Arc::new((Mutex::new(false), Notify::new())))
    }

    fn flag(&self) -> bool {
        *self.0 .0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn pause(&self) {
        *self.0 .0.lock().unwrap_or_else(|e| e.into_inner()) = true;
    }

    pub fn resume(&self) {
        *self.0 .0.lock().unwrap_or_else(|e| e.into_inner()) = false;
        self.0 .1.notify_waiters();
    }

    pub fn is_paused(&self) -> bool {
        self.flag()
    }

    /// Returns immediately when not paused; otherwise waits for `resume()`.
    pub async fn wait(&self) {
        loop {
            if !self.flag() {
                return;
            }
            // Create the Notified future BEFORE re-checking the flag: a
            // `notify_waiters()` after creation (even before first poll) is
            // delivered to it, so a resume between check and await is not lost.
            let notified = self.0 .1.notified();
            if !self.flag() {
                return;
            }
            notified.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wait_returns_immediately_when_not_paused() {
        let gate = PauseGate::new();
        tokio::time::timeout(std::time::Duration::from_millis(100), gate.wait())
            .await
            .expect("wait should return immediately");
    }

    #[tokio::test]
    async fn wait_blocks_while_paused_then_resumes() {
        let gate = PauseGate::new();
        gate.pause();
        let g2 = gate.clone();
        let waiter = tokio::spawn(async move { g2.wait().await });
        assert!(!waiter.is_finished());
        gate.resume();
        tokio::time::timeout(std::time::Duration::from_millis(500), waiter)
            .await
            .expect("resume should release wait")
            .unwrap();
    }
}
