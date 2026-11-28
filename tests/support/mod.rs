//! Shared helpers for the backend integration tests.
//!
//! This directory is not itself a test target (Cargo only compiles `tests/*.rs`) so the
//! module is pulled in with `mod support;` by the tests that need it.
//!
//! Its whole job is to drive a [`ProxyWatcher`] with a bounded wait **without an async
//! runtime**: the stream must be pollable by a bare `Waker` and a condition variable.

#![allow(dead_code)]

use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use proxy_watch::{ProxyConfig, ProxyWatcher, Stream, WatchEvent};

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Next {
    Item(WatchEvent),
    Ended,
    Timeout,
}

/// A [`Waker`] that unparks a condition variable, i.e. the smallest possible executor.
#[derive(Debug, Default)]
struct Signal {
    woken: Mutex<bool>,
    condvar: Condvar,
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        *self.woken.lock().unwrap() = true;
        self.condvar.notify_all();
    }
}

pub fn next(watcher: &mut ProxyWatcher, timeout: Duration) -> Next {
    let signal = Arc::new(Signal::default());
    let waker = Waker::from(Arc::clone(&signal));
    let mut cx = Context::from_waker(&waker);
    let deadline = Instant::now() + timeout;

    loop {
        *signal.woken.lock().unwrap() = false;
        match Pin::new(&mut *watcher).poll_next(&mut cx) {
            Poll::Ready(Some(item)) => return Next::Item(item),
            Poll::Ready(None) => return Next::Ended,
            Poll::Pending => {}
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Next::Timeout;
        }
        let guard = signal.woken.lock().unwrap();
        if !*guard {
            let _unused = signal.condvar.wait_timeout(guard, remaining).unwrap();
        }
    }
}

/// [`next`], insisting on a successful snapshot.
pub fn expect_config(watcher: &mut ProxyWatcher, timeout: Duration) -> ProxyConfig {
    match next(watcher, timeout) {
        Next::Item(WatchEvent::Snapshot { state, .. }) => state.config,
        other => panic!("expected a proxy configuration, got {other:?}"),
    }
}

pub fn nothing_within(watcher: &mut ProxyWatcher, timeout: Duration) -> bool {
    matches!(next(watcher, timeout), Next::Timeout)
}

/// Call as the first statement of every test in a binary that calls it. The file stays
/// for the run: a watcher's thread still reads it.
#[cfg(target_os = "linux")]
pub fn seed_a_configuration() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let dir = std::env::temp_dir().join(format!("proxy-watch-fixture-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a writable temporary directory");
        std::fs::write(
            dir.join("kioslaverc"),
            "[Proxy Settings]\nProxyType=1\nhttpProxy=127.0.0.1:8080\n",
        )
        .expect("a writable kioslaverc");
        // SAFETY: every test in a binary that calls this calls it first, and `Once` holds
        // each later caller until this write returns, so no other thread of the binary is
        // past its first statement, or reading the environment, while it writes.
        unsafe { std::env::set_var("XDG_CONFIG_HOME", &dir) };
    });
}

/// Skip when `CI` is unset; panic when it is set.
pub fn skip_or_fail(reason: &str) {
    assert!(
        std::env::var_os("CI").is_none(),
        "this test must not skip under CI: {reason}"
    );
    eprintln!("SKIPPED: {reason}");
}
