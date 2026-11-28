use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::task::Poll;

use futures_core::Stream;
use tokio::sync::watch;

use crate::watch::{ProxyWatcher, WatchEvent, WatchState};

/// Drive `watcher` into a [`tokio::sync::watch`] channel of its [`WatchState`]; clone the
/// [`watch::Receiver`] to fan out.
///
/// Starts at [`ProxyWatcher::state`]. An event's state is published when it differs from
/// the one the channel holds, so a change of [`WatchHealth`](crate::WatchHealth) alone is
/// published too. The [`Error`](crate::Error) of a failed re-read is dropped; its state
/// still holds the last configuration that read cleanly. The task ends when the last
/// receiver drops. When the watcher's backend thread stops, the channel publishes a state
/// with [`WatchHealth::stopped`](crate::WatchHealth::stopped) set, then closes, and
/// [`watch::Receiver::changed`] returns an error. Panics outside a tokio runtime.
///
/// ```no_run
/// # async fn example() -> Result<(), proxy_watch::Error> {
/// let mut rx = proxy_watch::watch_channel(proxy_watch::ProxyWatcher::new()?);
/// let mirror = rx.clone();
/// tokio::spawn(async move {
///     println!("another task sees {:?}", mirror.borrow().config.effective());
/// });
///
/// while rx.changed().await.is_ok() {
///     let state = rx.borrow_and_update();
///     println!("{:?}, {:?}", state.config.effective(), state.health);
/// }
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn watch_channel(watcher: ProxyWatcher) -> watch::Receiver<WatchState> {
    bridge(watcher.state(), watcher)
}

fn bridge<S>(initial: WatchState, stream: S) -> watch::Receiver<WatchState>
where
    S: Stream<Item = WatchEvent> + Unpin + Send + 'static,
{
    let (sender, receiver) = watch::channel(initial);
    let mut stream = stream;
    tokio::spawn(async move {
        let mut closed = pin!(sender.closed());
        loop {
            let next = poll_fn(|cx| {
                if closed.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(None);
                }
                Pin::new(&mut stream).poll_next(cx)
            })
            .await;
            let Some(event) = next else {
                break;
            };
            let (WatchEvent::Snapshot { state } | WatchEvent::Error { state, .. }) = event;
            sender.send_if_modified(|current| {
                if *current == state {
                    return false;
                }
                *current = state;
                true
            });
        }
    });
    receiver
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Context;

    use super::*;

    use crate::config::{ProxyConfig, ProxyConfigSource};
    use crate::error::Error;
    use crate::watch::WatchHealth;

    fn live() -> WatchHealth {
        WatchHealth {
            degraded: Vec::new(),
            has_live_notifications: true,
            poll_interval: None,
            stopped: false,
        }
    }

    fn state(config: &ProxyConfig, health: WatchHealth) -> WatchState {
        WatchState {
            config: config.clone(),
            health,
        }
    }

    fn snapshot(state: WatchState) -> WatchEvent {
        WatchEvent::Snapshot { state }
    }

    fn failure(state: WatchState) -> WatchEvent {
        WatchEvent::Error {
            error: Error::Unsupported,
            state,
        }
    }

    struct Fed(tokio::sync::mpsc::UnboundedReceiver<WatchEvent>);

    impl Stream for Fed {
        type Item = WatchEvent;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.0.poll_recv(cx)
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current-thread runtime")
    }

    #[test]
    fn every_new_state_reaches_every_receiver_and_a_repeat_publishes_nothing() {
        let initial = ProxyConfig::direct();
        let changed = ProxyConfig::from_records(vec![crate::SourceRecord::auto_detect(
            ProxyConfigSource::Registry,
        )]);
        let degraded = WatchHealth {
            degraded: vec![crate::config::ProxyStore::GroupPolicy],
            ..live()
        };
        let stopped = WatchHealth {
            stopped: true,
            ..live()
        };

        runtime().block_on(async {
            let (events, stream) = tokio::sync::mpsc::unbounded_channel();
            let mut receiver = bridge(state(&initial, live()), Fed(stream));
            let clone = receiver.clone();

            assert_eq!(*receiver.borrow(), state(&initial, live()));

            events.send(snapshot(state(&initial, live()))).unwrap();
            events.send(snapshot(state(&changed, live()))).unwrap();
            receiver.changed().await.expect("a change is published");
            assert_eq!(*receiver.borrow_and_update(), state(&changed, live()));
            assert_eq!(*clone.borrow(), state(&changed, live()));

            events.send(failure(state(&changed, live()))).unwrap();
            tokio::task::yield_now().await;
            assert!(
                !receiver
                    .has_changed()
                    .expect("the stream is still open, so the channel is too"),
                "a failed re-read that moved nothing publishes nothing"
            );

            events
                .send(snapshot(state(&changed, degraded.clone())))
                .unwrap();
            receiver
                .changed()
                .await
                .expect("a health change is published");
            assert_eq!(*receiver.borrow_and_update(), state(&changed, degraded));

            events
                .send(failure(state(&changed, stopped.clone())))
                .unwrap();
            receiver
                .changed()
                .await
                .expect("the health a failure carries is published");
            assert_eq!(*receiver.borrow_and_update(), state(&changed, stopped));

            drop(events);
            assert!(receiver.changed().await.is_err());
        });
    }

    struct Idle(Arc<AtomicBool>);

    impl Stream for Idle {
        type Item = WatchEvent;

        fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            Poll::Pending
        }
    }

    impl Drop for Idle {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn dropping_the_last_receiver_releases_the_watcher() {
        let dropped = Arc::new(AtomicBool::new(false));

        runtime().block_on(async {
            let receiver = bridge(
                state(&ProxyConfig::direct(), live()),
                Idle(Arc::clone(&dropped)),
            );
            drop(receiver);
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;
            assert!(
                dropped.load(Ordering::SeqCst),
                "the bridge task must end once the last receiver is gone"
            );
        });
    }
}
