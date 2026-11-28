#![cfg(target_os = "macos")]

use std::env;
use std::time::{Duration, Instant};

use proxy_watch::{Error, ProxyWatcher, WatchOptions};
use system_configuration::dynamic_store::SCDynamicStoreBuilder;

const EXPECT_DENIED: &str = "PROXY_WATCH_EXPECT_CONFIGD_DENIED";

const SMOKE_STORE_NAME: &str = "proxy-watch-configd-smoke";

fn configd_is_denied() -> bool {
    env::var_os(EXPECT_DENIED).is_some()
}

#[test]
fn sc_dynamic_store_build_reports_whether_configd_is_reachable() {
    let store = SCDynamicStoreBuilder::new(SMOKE_STORE_NAME).build();
    let outcome = if store.is_some() { "Some" } else { "None" };

    if !configd_is_denied() {
        println!(
            "CONTROL: SCDynamicStoreBuilder::new({SMOKE_STORE_NAME:?}).build() returned \
             {outcome} with no sandbox in effect. {EXPECT_DENIED} is unset, so nothing is \
             asserted; this line exists to be read against the sandboxed run's line in \
             the same CI log (see this file's module doc)."
        );
        return;
    }

    assert!(
        store.is_none(),
        "{EXPECT_DENIED} is set, which means this process was supposed to be running under \
         a sandbox-exec profile that denies the mach-lookup of \
         com.apple.SystemConfiguration.configd, but \
         SCDynamicStoreBuilder::new({SMOKE_STORE_NAME:?}).build() still returned Some. The \
         premise every other test in this file rests on no longer holds on this runner: \
         the deny either does not apply to this lookup any more, or the framework reaches \
         configd some other way. Investigate that rather than weakening this assertion."
    );

    println!(
        "CONFIRMED: under the configd mach-lookup deny profile, \
         SCDynamicStoreBuilder::new({SMOKE_STORE_NAME:?}).build() returned None."
    );
}

const EXPECTED_MAX_RETRIES: u32 = 5;

const EXPECTED_RETRY_INTERVAL: Duration = Duration::from_secs(1);

const MIN_ELAPSED: Duration = Duration::from_millis(
    EXPECTED_RETRY_INTERVAL.as_millis() as u64 * EXPECTED_MAX_RETRIES as u64 * 9 / 10,
);

const MAX_ELAPSED: Duration = Duration::from_secs(30);

#[test]
fn the_create_store_retry_loop_spends_its_full_budget_before_giving_up() {
    if !configd_is_denied() {
        println!(
            "SKIPPED: {EXPECT_DENIED} is unset, so configd is reachable and \
             ProxyWatcher::new() is expected to *succeed*, which tests/mac_watch.rs \
             already asserts. This test only means something under the sandbox-exec \
             profile described in this file's module doc."
        );
        return;
    }

    let started = Instant::now();
    let result = ProxyWatcher::new();
    let elapsed = started.elapsed();

    let Err(error) = result else {
        panic!(
            "ProxyWatcher::new() succeeded with configd denied. Either the deny stopped \
             working (in which case \
             sc_dynamic_store_build_reports_whether_configd_is_reachable has already \
             failed, and that is the finding to read), or the macOS backend acquired a way \
             to produce a configuration without configd, which would be a confident wrong \
             answer of exactly the kind this backend must not produce."
        );
    };

    match &error {
        Error::Io { context, source } => assert!(
            context.contains("SCDynamicStore"),
            "the failure should be the one create_store raises after exhausting its \
             retries (context \"creating an SCDynamicStore session\"), but it came back as \
             Io {{ context: {context:?}, source: {source} }}: some other step failed \
             first, so this test is no longer exercising the retry loop"
        ),
        other => panic!(
            "expected Error::Io from create_store, got {other:?}: {other}. The retry loop \
             reports exhaustion through Error::io, so a different variant means the failure \
             took a different path than the exhausted retry loop"
        ),
    }

    assert!(
        elapsed >= MIN_ELAPSED,
        "ProxyWatcher::new() failed after only {elapsed:?}, short of the {MIN_ELAPSED:?} \
         floor implied by {EXPECTED_MAX_RETRIES} retries {EXPECTED_RETRY_INTERVAL:?} apart. \
         The error is right but the retry loop did not run; this is the assertion that \
         tells those two apart, so do not relax it without changing create_store in \
         src/sys/mac/mod.rs to match"
    );
    assert!(
        elapsed < MAX_ELAPSED,
        "ProxyWatcher::new() took {elapsed:?} to fail, past the {MAX_ELAPSED:?} ceiling: \
         the retry loop is not respecting REGISTRATION_MAX_RETRIES"
    );

    println!(
        "CONFIRMED: with configd denied, ProxyWatcher::new() failed after {elapsed:?} with \
         {error}. The create_store retry loop ran against the real \
         SCDynamicStoreCreateWithOptions."
    );
}

#[test]
fn exhausting_the_retries_is_fatal_even_with_a_poll_interval_configured() {
    if !configd_is_denied() {
        println!(
            "SKIPPED: {EXPECT_DENIED} is unset; see \
             the_create_store_retry_loop_spends_its_full_budget_before_giving_up"
        );
        return;
    }

    let options = WatchOptions::new().with_poll_interval(Some(Duration::from_millis(200)));

    let error = ProxyWatcher::with_options(options).expect_err(
        "ProxyWatcher::with_options succeeded with configd denied and a poll_interval set. \
         A poll_interval must not rescue this: the failure is in \
         read_config, before any watcher exists, and a degraded watcher would still need an \
         initial snapshot there is no way to produce. If this now returns Ok, the \
         constructor is publishing a configuration it never read",
    );

    assert!(
        matches!(&error, Error::Io { context, .. } if context.contains("SCDynamicStore")),
        "the poll_interval case must fail for the same reason the default case does, not \
         some later one: got {error:?}"
    );

    println!("CONFIRMED: a configured poll_interval does not rescue the constructor: {error}");
}
