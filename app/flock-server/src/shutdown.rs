//! Graceful-shutdown plumbing (docs/design.md §7-M9 Windows server batch).
//!
//! Before this module a foreground `flock-server run` only ended by process
//! termination: Ctrl-C/SCM Stop/SIGTERM killed the process outright, and the
//! SCM Stop path could not report STOP_PENDING or tear the tun down. The
//! plumbing is one broadcast token (a `watch<bool>` —— the same shape the
//! client's `LiveSessions` kill uses: state retained, no register/notify
//! race):
//!
//! - **Producers** (one trigger, many sources): the foreground signal watcher
//!   (SIGTERM/SIGINT on Unix; Ctrl-C/Ctrl-Break on Windows) and the Windows
//!   SCM Stop handler (the `service` subcommand, `src/service.rs` in the
//!   binary crate). Later producers can fan in through [`Shutdown::trigger`].
//! - **Consumers** ([`ShutdownGuard::wait`]): the accept loop
//!   (`ServerCore::serve_listener_until` —— "stop accepting" is the §7-M9
//!   Stop contract) and the raft assembly (`sync::run_raft` —— Raft
//!   replication shutdown before the runtime drops, the A5/A7 docker-stop
//!   semantics).
//!
//! Deliberately not a `Notify`: several independent waiters must each wake
//! exactly once on a single trigger, and `Notify::notify_one` stores a single
//! permit (two waiters ⇒ one missed). A `watch` keeps the triggered state, so
//! a consumer subscribing **after** the trigger still observes it
//! immediately.

use tokio::sync::watch;

/// One-shot broadcast token (the producing half; cheap to clone).
#[derive(Debug, Clone)]
pub struct Shutdown {
    tx: watch::Sender<bool>,
}

/// The waiting half (handed to the data-path consumers; cheap to clone).
///
/// Holds a **sender clone** too: the channel's lifetime rides the guards, not
/// the token owner. Without it, an owner finishing early (e.g. `run()`
/// returning its tuple while the accept task keeps running) would drop the
/// last sender and every `wait()` would resolve through the closed-channel
/// error — observed as a spurious "shutdown token fired" in the
/// listener_mode tests. With the sender retained, `wait()` can only resolve
/// through [`Shutdown::trigger`].
#[derive(Debug, Clone)]
pub struct ShutdownGuard {
    rx: watch::Receiver<bool>,
    /// Never read — held only so the channel cannot close while a consumer
    /// exists (the struct docs for the spurious-wakeup bug this prevents;
    /// the `_` prefix keeps the dead_code lint quiet about the intent).
    _tx: watch::Sender<bool>,
}

impl Shutdown {
    /// Fresh, untriggered token.
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Shutdown { tx }
    }

    /// Trigger the broadcast (idempotent —— re-sends are a no-op for the
    /// waiting semantics: every waiter resolves on the first `true`).
    pub fn trigger(&self) {
        let _ = self.tx.send(true);
    }

    /// Whether the token already fired.
    pub fn is_triggered(&self) -> bool {
        *self.tx.borrow()
    }

    /// A consumer handle (`wait` resolves immediately when the trigger
    /// already happened).
    pub fn handle(&self) -> ShutdownGuard {
        ShutdownGuard {
            rx: self.tx.subscribe(),
            _tx: self.tx.clone(),
        }
    }
}

impl Default for Shutdown {
    fn default() -> Self {
        Shutdown::new()
    }
}

impl ShutdownGuard {
    /// Resolve when the shutdown token fires (immediately when already
    /// fired). Clones the receiver per call (`watch::Receiver` wait methods
    /// need `&mut`; the guard is shared as `&self` inside select! arms).
    /// The closed-channel error cannot happen (the guard retains a sender —
    /// the struct docs) and would only mean a foreign sender-drop; matching
    /// on Ok keeps the resolution strictly trigger-only.
    pub async fn wait(&self) {
        let mut rx = self.rx.clone();
        loop {
            // borrow_and_update + changed (no `Ref` held across an await —
            // the guard type must stay Send for the spawned select arms).
            if *rx.borrow_and_update() {
                return;
            }
            if rx.changed().await.is_err() {
                // Unreachable with a retained sender (struct docs); park
                // forever rather than misreporting a foreign sender-drop as
                // a trigger.
                std::future::pending::<()>().await;
            }
        }
    }

    /// Non-blocking state probe (diagnostics/tests).
    pub fn is_triggered(&self) -> bool {
        *self.rx.borrow()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guard created **before** the trigger resolves only after it; a
    /// guard created **after** resolves immediately (the late-subscriber
    /// property that ruled out `Notify`).
    #[tokio::test]
    async fn token_broadcasts_to_early_and_late_waiters() {
        let stop = Shutdown::new();
        let early = stop.handle();

        let waiter = tokio::spawn(async move {
            early.wait().await;
            "early-done"
        });
        assert!(
            !stop.is_triggered(),
            "a fresh token is not triggered (sanity)"
        );
        stop.trigger();

        let late = stop.handle();
        late.wait().await;
        assert!(
            late.is_triggered(),
            "a guard created after the trigger observes it immediately"
        );
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
            .await
            .expect("early waiter resolves after the trigger")
            .unwrap();
        assert_eq!(got, "early-done");
    }

    /// Re-triggering is harmless and the non-blocking probe agrees with the
    /// async wait (the SCM path may fire Stop twice —— handler + teardown).
    #[tokio::test]
    async fn retrigger_is_idempotent_and_probe_agrees() {
        let stop = Shutdown::new();
        let g = stop.handle();
        stop.trigger();
        stop.trigger();
        tokio::time::timeout(std::time::Duration::from_millis(100), g.wait())
            .await
            .expect("wait resolves at once on a triggered token");
        assert!(g.is_triggered());
        assert!(stop.is_triggered());
    }
}
