#![cfg(any(
    windows,
    target_os = "macos",
    all(
        target_os = "linux",
        any(feature = "linux-gnome", feature = "linux-kde")
    )
))]

use std::time::Duration;

use proxy_watch::{
    ProxyConfig, ProxyConfigSource, ProxyWatcher, WatchOptions, read, read_with_options,
};

mod support;

#[cfg(target_os = "linux")]
use support::seed_a_configuration;
use support::skip_or_fail;

fn labels(config: &ProxyConfig) -> Vec<ProxyConfigSource> {
    config.sources.iter().map(|record| record.source).collect()
}

#[test]
fn read_consults_the_same_sources_the_watcher_reads_at_construction() {
    #[cfg(target_os = "linux")]
    seed_a_configuration();

    let Ok(watcher) = ProxyWatcher::new() else {
        skip_or_fail("no watcher on this host, so there is nothing to agree with");
        return;
    };
    let from_watcher = watcher.current();
    drop(watcher);

    let from_read = read().expect("read() failed where ProxyWatcher::new() had succeeded");

    assert_eq!(labels(&from_read), labels(&from_watcher));
}

#[test]
fn read_with_options_ignores_the_fields_that_only_describe_a_watcher() {
    #[cfg(target_os = "linux")]
    seed_a_configuration();

    let Ok(baseline) = read() else {
        skip_or_fail("nothing readable on this host");
        return;
    };

    let options = WatchOptions::new()
        .with_debounce(Duration::from_secs(600))
        .with_poll_interval(Some(Duration::from_millis(1)));
    let started = std::time::Instant::now();
    let answered = read_with_options(&options).expect("read_with_options() after read() succeeded");
    assert!(
        started.elapsed() < Duration::from_secs(60),
        "read_with_options waited {:?}",
        started.elapsed()
    );

    assert_eq!(labels(&answered), labels(&baseline));
}

#[test]
fn turning_group_policy_off_removes_that_source_and_disturbs_no_other() {
    #[cfg(target_os = "linux")]
    seed_a_configuration();

    let Ok(with_policy) = read_with_options(&WatchOptions::new()) else {
        skip_or_fail("nothing readable on this host");
        return;
    };
    let without =
        read_with_options(&WatchOptions::new().with_group_policy(false)).expect("the same read");

    let expected: Vec<ProxyConfigSource> = labels(&with_policy)
        .into_iter()
        .filter(|source| *source != ProxyConfigSource::GroupPolicy)
        .collect();
    assert_eq!(labels(&without), expected);
    assert!(!labels(&without).contains(&ProxyConfigSource::GroupPolicy));
}

#[cfg(windows)]
#[test]
fn the_winhttp_machine_default_never_outranks_the_per_user_registry() {
    let Ok(config) = read() else {
        skip_or_fail("nothing readable on this host");
        return;
    };
    let consulted = labels(&config);

    let registry = consulted
        .iter()
        .position(|source| *source == ProxyConfigSource::Registry)
        .expect("the per-user registry read is unconditional");
    if let Some(winhttp) = consulted
        .iter()
        .position(|source| *source == ProxyConfigSource::WinHttpDefault)
    {
        assert!(
            registry < winhttp,
            "the informational per-machine default must sit below HKCU: {consulted:?}"
        );
    }
}
