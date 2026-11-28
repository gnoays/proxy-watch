//! The store that failed to read, named in the answer rather than only in a log line.
//!
//! [`ProxyConfig::unreadable`] is the difference between "this machine is not configured
//! with that source" and "this read did not learn what that source holds", and on Linux
//! the only thing that fills it in is `backend::desktop_config`'s final
//! `.with_unreadable(...)`. This file is the only thing holding that call. `desktop.rs`'s
//! unit tests do assert that `read_store_fail_soft` pushes the source, but they pass their
//! own `&mut Vec` in and read it back out, so they hold the push and not the hand-off;
//! between that vector and the caller's `ProxyConfig` there is nothing else.
//!
//! ```text
//! cargo test -p proxy-watch-gnome-tests --test linux_store_fallbacks
//! ```
//!
//! What the missing hand-off costs is a silent one. `read()` still succeeds, still reports
//! the GNOME proxy, and reports `unreadable` empty, which reads as "KDE holds nothing
//! here". A caller that trusts it cannot tell this machine from one where `kioslaverc` does
//! not exist, and the field is compared by [`PartialEq`], so a watcher would also skip the
//! snapshot where the degradation appears and the one where it clears.
//!
//! A separate binary because `GSETTINGS_BACKEND` and the XDG variables are process-wide,
//! and the keyfile backend rather than dconf because a fixture must not write to the
//! machine's own settings, the same reasoning as
//! `tests-gnome/tests/gsettings_use_same_proxy.rs`.
#![cfg(all(target_os = "linux", feature = "linux-gnome", feature = "linux-kde"))]

#[path = "../../tests/support/mod.rs"]
mod support;

use std::fs;

use proxy_watch::{ProxyConfigSource, ProxyEndpoint, Scheme};

use support::skip_or_fail;

const SCHEMA: &str = "org.gnome.system.proxy";

const STORE: &str = "[system/proxy]\n\
                     mode='manual'\n\
                     \n\
                     [system/proxy/http]\n\
                     host='gnome.example'\n\
                     port=3128\n";

#[test]
fn a_desktop_store_that_could_not_be_read_is_named_in_the_answer() {
    let root = std::env::temp_dir().join(format!("proxy-watch-unreadable-{}", std::process::id()));
    let settings = root.join("glib-2.0/settings");
    fs::create_dir_all(&settings).expect("creating the fixture directory");
    fs::write(settings.join("keyfile"), STORE).expect("writing the keyfile store");
    fs::create_dir_all(root.join("kioslaverc")).expect("creating the unreadable layer");

    // SAFETY: this is the only test in this binary and the only write to the environment
    // in it, and it runs before any GSettings call, so no backend exists yet to read them.
    unsafe {
        std::env::set_var("GSETTINGS_BACKEND", "keyfile");
        std::env::set_var("XDG_CONFIG_HOME", &root);
        std::env::set_var("XDG_CONFIG_DIRS", root.join("absent"));
        std::env::set_var("XDG_CURRENT_DESKTOP", "GNOME");
    }

    if gio::SettingsSchemaSource::default()
        .and_then(|source| source.lookup(SCHEMA, true))
        .is_none()
    {
        skip_or_fail(&format!(
            "the {SCHEMA} schema is not installed. Install gsettings-desktop-schemas."
        ));
        let _ = fs::remove_dir_all(&root);
        return;
    }

    let config = proxy_watch::read().expect("a failed trailing store must not fail the read");
    let gnome = config
        .source(ProxyConfigSource::GSettings)
        .and_then(|record| record.effective().manual())
        .and_then(|manual| manual.entry_for(Scheme::Http)?.endpoint())
        .map(ProxyEndpoint::authority);
    let kde = config.source(ProxyConfigSource::Kioslaverc).cloned();
    let unreadable = config.unreadable.clone();
    let _ = fs::remove_dir_all(&root);

    assert_eq!(
        gnome,
        Some("gnome.example:3128".to_owned()),
        "the leading store is the effective one"
    );
    assert!(
        kde.is_none(),
        "a store that could not be read has no mode to report: {kde:?}"
    );
    assert_eq!(
        unreadable,
        vec![ProxyConfigSource::Kioslaverc],
        "the store that was consulted and could not be read"
    );
}
