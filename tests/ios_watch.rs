#![cfg(target_os = "ios")]

mod support;

use std::time::Duration;

use proxy_watch::{ProxyWatcher, WatchOptions};
use support::expect_config;

#[test]
fn watchers_start_take_their_first_path_update_and_drop() {
    let options = WatchOptions::new().with_poll_interval(Some(Duration::from_secs(3600)));
    for _ in 0..20 {
        let mut watcher = ProxyWatcher::with_options(options.clone()).expect("watcher");
        expect_config(&mut watcher, Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(200));
    }
}
