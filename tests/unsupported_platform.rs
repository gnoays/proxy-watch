#![cfg(not(any(
    windows,
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    all(
        target_os = "linux",
        any(feature = "linux-gnome", feature = "linux-kde")
    )
)))]

use proxy_watch::{Error, ProxyWatcher, WatchOptions, read, read_with_options};

#[test]
fn every_entry_point_reports_that_the_platform_is_unsupported() {
    let options = WatchOptions::new().with_group_policy(false);
    for (entry, result) in [
        ("ProxyWatcher::new", ProxyWatcher::new().map(drop)),
        (
            "ProxyWatcher::with_options",
            ProxyWatcher::with_options(options.clone()).map(drop),
        ),
        ("read", read().map(drop)),
        ("read_with_options", read_with_options(&options).map(drop)),
    ] {
        let error = result.expect_err(entry);
        assert!(matches!(error, Error::Unsupported), "{entry}: {error:?}");
    }
}
