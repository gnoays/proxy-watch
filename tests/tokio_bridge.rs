#![cfg(all(
    feature = "tokio",
    any(
        windows,
        target_os = "macos",
        all(
            target_os = "linux",
            any(feature = "linux-gnome", feature = "linux-kde")
        )
    )
))]

use proxy_watch::{ProxyConfig, ProxyConfigSource, ProxyWatcher, watch_channel};

mod support;

#[cfg(target_os = "linux")]
use support::seed_a_configuration;
use support::skip_or_fail;

fn labels(config: &ProxyConfig) -> Vec<ProxyConfigSource> {
    config.sources.iter().map(|record| record.source).collect()
}

#[test]
fn the_channel_starts_at_the_watchers_configuration_not_at_direct() {
    #[cfg(target_os = "linux")]
    seed_a_configuration();

    let Ok(watcher) = ProxyWatcher::new() else {
        skip_or_fail("no watcher on this host, so there is no configuration to start at");
        return;
    };
    let expected = watcher.state();
    assert!(
        !labels(&expected.config).is_empty(),
        "a watcher that consulted no source cannot tell the two seeds apart"
    );

    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("current-thread runtime")
        .block_on(async {
            let receiver = watch_channel(watcher);
            assert_eq!(*receiver.borrow(), expected);
        });
}
