//! Async pause gate: probes `await gate.wait()` before sending, so a paused
//! scan sends nothing until resumed. A gate can also be stopped, for good: a
//! stopped scan winds down (its browser crawl ends and the browser is killed)
//! and nothing waits on it any more.

use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

#[derive(Default)]
struct Flags {
    paused: bool,
    stopped: bool,
}

#[derive(Clone)]
pub struct PauseGate(Arc<(Mutex<Flags>, Notify)>);

impl Default for PauseGate {
    fn default() -> Self {
        Self::new()
    }
}

impl PauseGate {
    pub fn new() -> Self {
        Self(Arc::new((Mutex::new(Flags::default()), Notify::new())))
    }

    fn flags(&self) -> std::sync::MutexGuard<'_, Flags> {
        self.0 .0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// True while `wait` must block: paused and not stopped.
    fn blocked(&self) -> bool {
        let flags = self.flags();
        flags.paused && !flags.stopped
    }

    pub fn pause(&self) {
        self.flags().paused = true;
    }

    pub fn resume(&self) {
        self.flags().paused = false;
        self.0 .1.notify_waiters();
    }

    pub fn is_paused(&self) -> bool {
        self.flags().paused
    }

    /// Stops the scan for good: `wait` no longer blocks, and [`PauseGate::stopped`] resolves.
    /// A stopped gate cannot be started again; a new scan gets a new gate.
    pub fn stop(&self) {
        self.flags().stopped = true;
        self.0 .1.notify_waiters();
    }

    pub fn is_stopped(&self) -> bool {
        self.flags().stopped
    }

    /// Resolves once the gate is stopped; usable in `select!`.
    pub async fn stopped(&self) {
        loop {
            // As in `wait`: the Notified future exists before the flag is checked.
            let notified = self.0 .1.notified();
            if self.is_stopped() {
                return;
            }
            notified.await;
        }
    }

    /// Returns immediately when not paused (or stopped); otherwise waits for `resume()` or
    /// `stop()`. `true` means the caller may send its request; `false` means the scan was stopped
    /// and it must send nothing more.
    #[must_use = "a stopped scan must send nothing more"]
    pub async fn wait(&self) -> bool {
        loop {
            // Create the Notified future BEFORE re-checking the flag: a
            // `notify_waiters()` after creation (even before first poll) is
            // delivered to it, so a resume between check and await is not lost.
            let notified = self.0 .1.notified();
            if !self.blocked() {
                return !self.is_stopped();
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

    #[tokio::test]
    async fn stop_releases_waiters_and_resolves_stopped() {
        let gate = PauseGate::new();
        gate.pause();
        let g2 = gate.clone();
        let waiter = tokio::spawn(async move { assert!(!g2.wait().await) });
        let g3 = gate.clone();
        let stopped = tokio::spawn(async move { g3.stopped().await });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished() && !stopped.is_finished());
        gate.stop();
        for task in [waiter, stopped] {
            tokio::time::timeout(std::time::Duration::from_millis(500), task)
                .await
                .expect("stop should release both")
                .unwrap();
        }
        assert!(gate.is_stopped());
        // A stopped gate never blocks again, even when paused.
        gate.pause();
        tokio::time::timeout(std::time::Duration::from_millis(100), gate.wait())
            .await
            .expect("a stopped gate does not block");
    }

    #[tokio::test]
    async fn wait_tells_the_caller_whether_it_may_send() {
        let gate = PauseGate::new();
        assert!(gate.wait().await, "a running gate lets the request go");
        gate.pause();
        let g2 = gate.clone();
        let waiter = tokio::spawn(async move { g2.wait().await });
        tokio::task::yield_now().await;
        gate.stop();
        let may_send = tokio::time::timeout(std::time::Duration::from_millis(500), waiter)
            .await
            .expect("stop should release the waiter")
            .unwrap();
        assert!(!may_send, "a waiter released by stop must not send");
        assert!(!gate.wait().await, "a stopped gate lets nothing go");
    }
}
