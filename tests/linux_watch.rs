#![cfg(all(target_os = "linux", feature = "linux-kde"))]

mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, Once};
use std::time::{Duration, Instant};

use proxy_watch::{
    Effective, Error, PacSource, ProxyConfigSource, ProxyWatcher, Scheme, WatchEvent, WatchOptions,
};

use support::{Next, expect_config, next, nothing_within};

const TEST_PROXY: &str = "http://127.0.0.1:18080";

const INDIRECT_VAR: &str = "PROXY_WATCH_TEST_PROXY";

const INDIRECT_VALUE: &str = "http://127.0.0.1:18081";

#[test]
fn subscription_emits_the_current_configuration() {
    let (config_file, _lock) = fixture();
    write_kioslaverc(&config_file, "ProxyType=0\n");

    let mut watcher = ProxyWatcher::new().expect("watcher");
    let first = expect_config(&mut watcher, Duration::from_secs(1));

    assert_eq!(first, watcher.current());
    assert_eq!(first.effective(), Effective::Direct);
    assert!(
        first.source(ProxyConfigSource::Kioslaverc).is_some(),
        "kioslaverc exists, so it must appear in `sources`: {:?}",
        first.sources
    );
}

#[test]
fn a_kioslaverc_change_is_emitted_exactly_once() {
    let (config_file, _lock) = fixture();
    write_kioslaverc(&config_file, "ProxyType=0\n");

    let mut watcher = ProxyWatcher::new().expect("watcher");
    assert_eq!(
        expect_config(&mut watcher, Duration::from_secs(1)).effective(),
        Effective::Direct
    );

    let started = Instant::now();
    write_kioslaverc(
        &config_file,
        &format!(
            "ProxyType=1\nhttpProxy={TEST_PROXY}\nNoProxyFor=localhost,.example.test\n\
             ReversedException=false\n"
        ),
    );

    let changed = expect_config(&mut watcher, Duration::from_secs(2));
    let latency = started.elapsed();
    println!("kioslaverc detection latency (debounce included): {latency:?}");

    let manual = changed.effective().manual().expect("static proxies");
    let endpoint = manual
        .entry_for(Scheme::Http)
        .and_then(|entry| entry.endpoint())
        .expect("a manual proxy endpoint");
    assert_eq!(endpoint.authority(), "127.0.0.1:18080");
    assert!(manual.bypass.matches_authority("host.example.test"));
    assert_eq!(changed, watcher.current());
    assert!(
        latency < Duration::from_secs(1),
        "detection latency SLO violated: {latency:?}"
    );

    assert!(
        nothing_within(&mut watcher, Duration::from_millis(700)),
        "a single logical change emitted more than one snapshot"
    );
}

#[test]
fn a_storm_that_outlasts_the_window_is_still_reported_inside_it() {
    let (config_file, _lock) = fixture();
    write_kioslaverc(&config_file, "ProxyType=0\n");

    let mut watcher = ProxyWatcher::new().expect("watcher");
    assert_eq!(
        expect_config(&mut watcher, Duration::from_secs(1)).effective(),
        Effective::Direct
    );

    let storming = config_file.clone();
    let started = Instant::now();
    let storm = std::thread::spawn(move || {
        let body = format!("ProxyType=1\nhttpProxy={TEST_PROXY}\n");
        let until = Instant::now() + Duration::from_secs(3);
        while Instant::now() < until {
            write_kioslaverc(&storming, &body);
            std::thread::sleep(Duration::from_millis(25));
        }
    });

    let arrived = next(&mut watcher, Duration::from_millis(1500));
    let latency = started.elapsed();
    storm.join().expect("the storm thread");
    println!("kioslaverc detection latency under a storm: {latency:?}");

    let Next::Item(WatchEvent::Snapshot { state, .. }) = arrived else {
        panic!("the storm held the read off past the window: {arrived:?} after {latency:?}");
    };
    assert_eq!(
        state
            .config
            .effective()
            .manual()
            .and_then(|manual| manual.entry_for(Scheme::Http)?.endpoint())
            .expect("a manual proxy endpoint")
            .authority(),
        "127.0.0.1:18080"
    );
    assert!(
        latency < Duration::from_secs(1),
        "detection latency SLO violated under a storm: {latency:?}"
    );
}

#[test]
fn the_last_snapshot_after_a_storm_carries_the_last_write() {
    let (config_file, _lock) = fixture();
    write_kioslaverc(
        &config_file,
        &format!("ProxyType=1\nhttpProxy={TEST_PROXY}\n"),
    );

    let options = WatchOptions::new().with_debounce(Duration::ZERO);
    let mut watcher = ProxyWatcher::with_options(options).expect("watcher");
    let _ = expect_config(&mut watcher, Duration::from_secs(1));

    for round in 0..10 {
        let until = Instant::now() + Duration::from_millis(150);
        let mut pass = 0usize;
        let mut last_written = String::new();
        while Instant::now() < until {
            last_written = format!("storm-{round}-{pass}.example.test");
            write_kioslaverc(
                &config_file,
                &format!("ProxyType=1\nhttpProxy={TEST_PROXY}\nNoProxyFor=.{last_written}\n"),
            );
            pass += 1;
        }

        let mut last = None;
        loop {
            match next(&mut watcher, Duration::from_millis(500)) {
                Next::Item(WatchEvent::Snapshot { state, .. }) => last = Some(state.config),
                Next::Timeout => break,
                other => panic!("round {round}: expected a snapshot, got {other:?}"),
            }
        }
        let last = last.unwrap_or_else(|| panic!("round {round}: the storm emitted nothing"));
        assert!(
            last.effective()
                .manual()
                .expect("static proxies")
                .bypass
                .matches_authority(&format!("host.{last_written}")),
            "round {round}: the watcher went quiet on a value older than the last write \
             ({pass} writes): {:?}",
            last.effective()
        );
        assert_eq!(last, watcher.current());
    }
}

#[test]
fn rewriting_an_identical_file_does_not_emit() {
    let (config_file, _lock) = fixture();
    let manual = format!("ProxyType=1\nhttpProxy={TEST_PROXY}\n");
    write_kioslaverc(&config_file, &manual);

    let mut watcher = ProxyWatcher::new().expect("watcher");
    assert!(
        !expect_config(&mut watcher, Duration::from_secs(1))
            .effective()
            .is_direct()
    );

    write_kioslaverc(&config_file, &manual);
    assert!(
        nothing_within(&mut watcher, Duration::from_millis(700)),
        "an unchanged rewrite must not be emitted"
    );

    write_kioslaverc(&config_file, "ProxyType=0\n");
    assert_eq!(
        expect_config(&mut watcher, Duration::from_secs(2)).effective(),
        Effective::Direct
    );
}

#[test]
fn losing_the_watched_directory_is_reported_rather_than_hidden() {
    let (config_file, _lock) = fixture();
    write_kioslaverc(&config_file, "ProxyType=0\n");

    let watcher = ProxyWatcher::new().expect("watcher");
    let before = watcher.health();
    assert!(
        before.has_live_notifications,
        "a live kioslaverc watch is the premise of this test: {before:?}"
    );
    assert!(
        !before.is_degraded(ProxyConfigSource::Kioslaverc),
        "nothing has gone wrong yet: {before:?}"
    );

    let directory = config_file.parent().expect("the fixture has a parent");
    let _restore = RestoreFixture(directory.to_path_buf());
    std::fs::remove_dir_all(directory).expect("removing the watched directory");

    let deadline = Instant::now() + Duration::from_secs(3);
    let after = loop {
        let health = watcher.health();
        if health.is_degraded(ProxyConfigSource::Kioslaverc) {
            break health;
        }
        assert!(
            Instant::now() < deadline,
            "the watch is gone but health() never said so: {health:?}"
        );
        std::thread::sleep(Duration::from_millis(25));
    };

    assert!(
        !after.is_fully_live(),
        "a route that should exist for this platform no longer does: {after:?}"
    );

    #[cfg(not(feature = "linux-gnome"))]
    let after = {
        let mut health = after;
        while health.has_live_notifications {
            assert!(
                Instant::now() < deadline,
                "kioslaverc was the only native route this build has, and its only watched \
                 directory is gone: {health:?}"
            );
            std::thread::sleep(Duration::from_millis(25));
            health = watcher.health();
        }
        health
    };

    if !after.has_live_notifications {
        assert!(
            after.is_frozen(),
            "no live route and no poll_interval is exactly what is_frozen reports: {after:?}"
        );
    }
}

struct RestoreFixture(PathBuf);

impl Drop for RestoreFixture {
    fn drop(&mut self) {
        let _ = std::fs::create_dir_all(&self.0);
    }
}

#[test]
fn a_rename_over_the_file_is_noticed() {
    let (config_file, _lock) = fixture();
    write_kioslaverc(&config_file, "ProxyType=0\n");

    let mut watcher = ProxyWatcher::new().expect("watcher");
    assert_eq!(
        expect_config(&mut watcher, Duration::from_secs(1)).effective(),
        Effective::Direct
    );

    let temporary = config_file.with_extension("new");
    std::fs::write(
        &temporary,
        format!("[Proxy Settings]\nProxyType=1\nhttpProxy={TEST_PROXY}\n"),
    )
    .expect("writing the temporary file");
    std::fs::rename(&temporary, &config_file).expect("renaming over kioslaverc");

    let changed = expect_config(&mut watcher, Duration::from_secs(2));
    assert_eq!(
        changed
            .effective()
            .manual()
            .and_then(|manual| manual.entry_for(Scheme::Http)?.endpoint())
            .expect("endpoint")
            .authority(),
        "127.0.0.1:18080"
    );
}

#[test]
fn env_var_proxy_is_delegated_to_the_environment() {
    let (config_file, _lock) = fixture();
    write_kioslaverc(
        &config_file,
        &format!("ProxyType=4\nhttpProxy={INDIRECT_VAR}\n"),
    );

    let mut watcher = ProxyWatcher::new().expect("watcher");
    let config = expect_config(&mut watcher, Duration::from_secs(1));

    assert!(
        config.source(ProxyConfigSource::KioslavercEnv).is_some(),
        "a ProxyType=4 file contributes a KioslavercEnv source, not a Kioslaverc one: {:?}",
        config.sources
    );
    assert_eq!(
        config
            .effective()
            .manual()
            .and_then(|manual| manual.entry_for(Scheme::Http)?.endpoint())
            .expect("endpoint")
            .authority(),
        "127.0.0.1:18081",
        "the value must come from {INDIRECT_VAR}, which only the file names"
    );
}

#[test]
fn a_config_script_is_reported_as_pac() {
    let (config_file, _lock) = fixture();
    write_kioslaverc(
        &config_file,
        "ProxyType=2\nProxy Config Script[$e]=http://pac.example.test/proxy.pac\n",
    );

    let mut watcher = ProxyWatcher::new().expect("watcher");
    match expect_config(&mut watcher, Duration::from_secs(1)).effective() {
        Effective::Pac(PacSource::Url(url)) => {
            assert_eq!(url.as_str(), "http://pac.example.test/proxy.pac")
        }
        other => panic!("expected a PAC URL, got {other:?}"),
    }
}

#[test]
fn an_unknown_proxy_type_is_direct_and_recorded() {
    let (config_file, _lock) = fixture();
    write_kioslaverc(
        &config_file,
        &format!("ProxyType=9\nhttpProxy={TEST_PROXY}\n"),
    );

    let config = proxy_watch::read().expect("read");
    assert_eq!(config.effective(), Effective::Direct);
    let inputs: Vec<&str> = config
        .rejected()
        .iter()
        .map(|value| value.redacted_input())
        .collect();
    assert_eq!(inputs, ["9"], "{config:?}");
}

#[test]
fn polling_does_not_emit_duplicates() {
    let (config_file, _lock) = fixture();
    write_kioslaverc(&config_file, "ProxyType=0\n");

    let options = WatchOptions::new()
        .with_debounce(Duration::from_millis(20))
        .with_poll_interval(Some(Duration::from_millis(50)));
    let mut watcher = ProxyWatcher::with_options(options).expect("watcher");
    assert_eq!(
        expect_config(&mut watcher, Duration::from_secs(1)).effective(),
        Effective::Direct
    );

    assert!(
        nothing_within(&mut watcher, Duration::from_millis(700)),
        "polling an unchanged configuration must not emit"
    );

    write_kioslaverc(
        &config_file,
        &format!("ProxyType=1\nhttpProxy={TEST_PROXY}\n"),
    );
    assert!(
        !expect_config(&mut watcher, Duration::from_secs(2))
            .effective()
            .is_direct()
    );
}

#[test]
fn poll_now_re_reads_a_change_no_watch_can_see() {
    let (config_file, _lock) = fixture();

    let out_of_tree = config_file.with_file_name("out-of-the-watch");
    std::fs::create_dir_all(&out_of_tree).expect("creating the out-of-tree directory");
    let target = out_of_tree.join("kioslaverc");
    write_kioslaverc(&target, "ProxyType=0\n");
    let _ = std::fs::remove_file(&config_file);
    std::os::unix::fs::symlink(&target, &config_file).expect("linking kioslaverc out of tree");

    let mut watcher = ProxyWatcher::new().expect("watcher");
    assert_eq!(
        expect_config(&mut watcher, Duration::from_secs(1)).effective(),
        Effective::Direct,
        "the link is followed on read, so the first snapshot is the target's"
    );

    assert!(
        nothing_within(&mut watcher, Duration::from_millis(600)),
        "nothing has changed yet, so the constructor's own re-read must find the same \
         configuration it started from"
    );

    write_kioslaverc(&target, &format!("ProxyType=1\nhttpProxy={TEST_PROXY}\n"));
    assert!(
        nothing_within(&mut watcher, Duration::from_millis(600)),
        "nothing inside the watched directory changed, so no notification may arrive"
    );

    watcher.poll_now();
    let changed = expect_config(&mut watcher, Duration::from_secs(2));
    assert_eq!(
        changed
            .effective()
            .manual()
            .and_then(|manual| manual.entry_for(Scheme::Http)?.endpoint())
            .expect("endpoint")
            .authority(),
        "127.0.0.1:18080"
    );

    drop(watcher);
    let _ = std::fs::remove_file(&config_file);
    let _ = std::fs::remove_dir_all(&out_of_tree);
}

#[test]
fn the_poll_timer_delivers_a_change_no_watch_can_see() {
    let (config_file, _lock) = fixture();

    let out_of_tree = config_file.with_file_name("out-of-the-watch-polled");
    std::fs::create_dir_all(&out_of_tree).expect("creating the out-of-tree directory");
    let target = out_of_tree.join("kioslaverc");
    write_kioslaverc(&target, "ProxyType=0\n");
    let _ = std::fs::remove_file(&config_file);
    std::os::unix::fs::symlink(&target, &config_file).expect("linking kioslaverc out of tree");

    let options = WatchOptions::new().with_poll_interval(Some(Duration::from_millis(200)));
    let mut watcher = ProxyWatcher::with_options(options).expect("watcher");
    assert_eq!(
        expect_config(&mut watcher, Duration::from_secs(1)).effective(),
        Effective::Direct
    );
    assert!(nothing_within(&mut watcher, Duration::from_millis(600)));

    write_kioslaverc(&target, &format!("ProxyType=1\nhttpProxy={TEST_PROXY}\n"));
    let changed = expect_config(&mut watcher, Duration::from_secs(2));
    assert_eq!(
        changed
            .effective()
            .manual()
            .and_then(|manual| manual.entry_for(Scheme::Http)?.endpoint())
            .expect("endpoint")
            .authority(),
        "127.0.0.1:18080"
    );

    drop(watcher);
    let _ = std::fs::remove_file(&config_file);
    let _ = std::fs::remove_dir_all(&out_of_tree);
}

#[test]
fn a_flatpak_without_dconf_access_never_reports_direct() {
    let (config_file, _lock) = fixture();
    write_kioslaverc(&config_file, "ProxyType=0\n");

    let Ok(info) = std::fs::read_to_string("/.flatpak-info") else {
        eprintln!("SKIPPED: not running inside a Flatpak (no /.flatpak-info)");
        return;
    };
    let has_dconf_access = flatpak_grants_dconf_talk(&info);

    match ProxyWatcher::new() {
        Ok(watcher) => {
            let config = watcher.current();
            if has_dconf_access {
                assert!(
                    config.source(ProxyConfigSource::GSettings).is_some()
                        || config.source(ProxyConfigSource::Kioslaverc).is_some(),
                    "with a dconf policy the desktop stores must be read: {:?}",
                    config.sources
                );
            } else {
                assert!(
                    config.source(ProxyConfigSource::Portal).is_some(),
                    "without a dconf policy the only admissible source is the portal, \
                     never a GSettings answer that GLib faked from the schema defaults: {:?}",
                    config.sources
                );
            }
        }
        Err(error) => {
            assert!(
                !has_dconf_access,
                "a Flatpak *with* dconf access must not fail: {error}"
            );
            assert!(
                matches!(error, proxy_watch::Error::Sandboxed { .. }),
                "the sandbox must be reported explicitly, got {error:?}"
            );
            println!("sandboxed as expected: {error}");
        }
    }
}

fn flatpak_grants_dconf_talk(flatpak_info: &str) -> bool {
    let mut in_section = false;
    let mut in_group = false;
    let mut granted = false;
    for line in flatpak_info.lines() {
        let line = line.trim_ascii_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let Some((name, after)) = rest.split_once(']') else {
                return false;
            };
            if !after.bytes().all(|byte| byte == b' ' || byte == b'\t')
                || name.is_empty()
                || name
                    .bytes()
                    .any(|byte| byte == b'[' || byte.is_ascii_control())
            {
                return false;
            }
            in_section = name == "Session Bus Policy";
            in_group = true;
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        if !in_group {
            return false;
        }
        let key = key.trim_ascii_end();
        if key.is_empty() || key.bytes().any(|byte| byte == b'[' || byte == b']') {
            return false;
        }
        if in_section && key == "ca.desrt.dconf" {
            granted = value.trim_ascii_start() == "talk";
        }
    }
    granted
}

#[test]
fn dropping_watchers_does_not_hang() {
    let (config_file, _lock) = fixture();
    write_kioslaverc(&config_file, "ProxyType=0\n");

    drop(ProxyWatcher::new().expect("watcher"));

    let started = Instant::now();
    for _ in 0..30 {
        let watcher = ProxyWatcher::with_options(
            WatchOptions::new()
                .with_debounce(Duration::from_millis(10))
                .with_poll_interval(Some(Duration::from_secs(30))),
        )
        .expect("watcher");
        let _ = watcher.current();
        drop(watcher);
    }
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(10),
        "30 create/drop cycles took {elapsed:?}; a watcher thread is not stopping promptly"
    );
}

#[test]
fn a_missing_configuration_directory_is_not_reported_as_degraded() {
    let base = std::env::temp_dir().join(format!(
        "proxy-watch-tests-{}-no-config-dir",
        std::process::id()
    ));
    let missing_config_home = base.join("xdg-config-home");
    let missing_config_dirs_entry = base.join("xdg-config-dirs-entry");

    let _guard = EnvVarGuard::set(&[
        (
            "XDG_CONFIG_HOME",
            missing_config_home.to_str().expect("a UTF-8 temp path"),
        ),
        (
            "XDG_CONFIG_DIRS",
            missing_config_dirs_entry
                .to_str()
                .expect("a UTF-8 temp path"),
        ),
        ("XDG_CURRENT_DESKTOP", "KDE"),
    ]);

    #[cfg(not(feature = "linux-gnome"))]
    if matches!(ProxyWatcher::new(), Err(proxy_watch::Error::Unsupported)) {
        eprintln!(
            "SKIPPED: with no candidate directory and no `linux-gnome`, there is no store \
             at all and construction is `Unsupported` by design"
        );
        return;
    }
    #[cfg(feature = "linux-gnome")]
    if matches!(ProxyWatcher::new(), Err(proxy_watch::Error::Unsupported)) {
        support::skip_or_fail(
            "with no candidate directory, the only store left is GSettings, and the \
             org.gnome.system.proxy schema is not installed (gsettings-desktop-schemas)",
        );
        return;
    }

    let watcher = ProxyWatcher::new().expect(
        "an absent configuration directory must not fail construction, only report an \
         absent source",
    );
    let health = watcher.health();
    assert!(
        !health.is_degraded(ProxyConfigSource::Kioslaverc),
        "an absent kioslaverc directory is not a failed route, only an unconfigured \
         source: {:?}",
        health.degraded
    );
}

#[test]
fn a_genuine_inotify_failure_is_reported_as_degraded() {
    let config_home = std::env::temp_dir().join(format!(
        "proxy-watch-tests-{}-denied-config-dir",
        std::process::id()
    ));
    std::fs::create_dir_all(&config_home).expect("creating the fixture directory");
    std::fs::set_permissions(&config_home, std::fs::Permissions::from_mode(0o100))
        .expect("denying read access to the fixture directory");

    if std::fs::read_dir(&config_home).is_ok() {
        let _ = std::fs::set_permissions(&config_home, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&config_home);
        support::skip_or_fail("running with enough privilege to ignore 0o100 (root?)");
        return;
    }

    let fallback = std::env::temp_dir().join(format!(
        "proxy-watch-tests-{}-readable-fallback",
        std::process::id()
    ));
    std::fs::create_dir_all(&fallback).expect("creating the readable fallback directory");
    std::fs::write(
        fallback.join("kioslaverc"),
        "[$Version]\nupdate_info=kioslave.upd:kioslave\n\n[Proxy Settings][$i]\nProxyType=0\n",
    )
    .expect("seeding the fallback kioslaverc");

    let _guard = EnvVarGuard::set(&[
        (
            "XDG_CONFIG_HOME",
            config_home.to_str().expect("a UTF-8 temp path"),
        ),
        (
            "XDG_CONFIG_DIRS",
            fallback.to_str().expect("a UTF-8 temp path"),
        ),
        ("XDG_CURRENT_DESKTOP", "KDE"),
    ]);

    let options = WatchOptions::new().with_poll_interval(Some(Duration::from_secs(30)));
    let watcher = ProxyWatcher::with_options(options).expect(
        "a poll_interval is set precisely so this failure degrades instead of \
         propagating; see the doc comment above",
    );
    let health = watcher.health();
    assert!(
        health.is_degraded(ProxyConfigSource::Kioslaverc),
        "a genuine inotify establishment failure must still be reported as degraded: {:?}",
        health.degraded
    );
    drop(watcher);

    let _ = std::fs::set_permissions(&config_home, std::fs::Permissions::from_mode(0o700));
    let _ = std::fs::remove_dir_all(&config_home);
    let _ = std::fs::remove_dir_all(&fallback);
}

#[test]
fn a_missing_leading_directory_is_reported_as_degraded() {
    let base = std::env::temp_dir().join(format!(
        "proxy-watch-tests-{}-absent-leading-dir",
        std::process::id()
    ));
    let missing_config_home = base.join("xdg-config-home");
    let system = base.join("xdg-config-dirs-entry");
    std::fs::create_dir_all(&system).expect("creating the system layer");
    std::fs::write(
        system.join("kioslaverc"),
        "[Proxy Settings]\nProxyType=1\nhttpProxy=system.corp:8080\n",
    )
    .expect("seeding the system kioslaverc");

    let _guard = EnvVarGuard::set(&[
        (
            "XDG_CONFIG_HOME",
            missing_config_home.to_str().expect("a UTF-8 temp path"),
        ),
        (
            "XDG_CONFIG_DIRS",
            system.to_str().expect("a UTF-8 temp path"),
        ),
        ("XDG_CURRENT_DESKTOP", "KDE"),
    ]);

    let mut watcher = ProxyWatcher::new().expect("a watchable lower layer exists");
    let health = watcher.health();
    assert!(
        health.is_degraded(ProxyConfigSource::Kioslaverc),
        "the layer that would win the cascade cannot be watched: {:?}",
        health.degraded
    );
    assert!(
        health.has_live_notifications,
        "the surviving layer still delivers"
    );
    let _ = expect_config(&mut watcher, Duration::from_secs(1));
    assert!(nothing_within(&mut watcher, Duration::from_millis(600)));
    watcher.poll_now();
    assert!(
        nothing_within(&mut watcher, Duration::from_millis(600)),
        "a re-read that changes nothing must not republish the degradation"
    );
    drop(watcher);

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_failed_reread_reaches_the_stream_as_an_error() {
    let config_home = std::env::temp_dir().join(format!(
        "proxy-watch-tests-{}-unreadable-kioslaverc",
        std::process::id()
    ));
    std::fs::create_dir_all(&config_home).expect("creating the fixture directory");
    let config_file = config_home.join("kioslaverc");
    std::fs::write(&config_file, "[Proxy Settings][$i]\nProxyType=0\n")
        .expect("seeding the kioslaverc");
    let absent = config_home.join("absent");

    let _guard = EnvVarGuard::set(&[
        (
            "XDG_CONFIG_HOME",
            config_home.to_str().expect("a UTF-8 temp path"),
        ),
        (
            "XDG_CONFIG_DIRS",
            absent.to_str().expect("a UTF-8 temp path"),
        ),
        ("XDG_CURRENT_DESKTOP", "KDE"),
    ]);

    let mut watcher = ProxyWatcher::new().expect("watcher");
    assert_eq!(
        expect_config(&mut watcher, Duration::from_secs(1)).effective(),
        Effective::Direct
    );

    std::fs::remove_file(&config_file).expect("removing kioslaverc");
    std::fs::create_dir(&config_file).expect("putting a directory in its place");

    let event = next(&mut watcher, Duration::from_secs(3));
    let Next::Item(WatchEvent::Error { error, state, .. }) = event else {
        panic!("a leading store that can no longer be read must reach the stream: {event:?}");
    };
    assert!(
        matches!(error, Error::Io { .. }),
        "the failure that stopped the read is the one published: {error:?}"
    );
    assert_eq!(
        state.config.effective(),
        Effective::Direct,
        "the event carries the last configuration that did read cleanly"
    );

    drop(watcher);
    let _ = std::fs::remove_dir_all(&config_home);
}

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn env_lock() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct EnvVarGuard {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    _lock: MutexGuard<'static, ()>,
}

impl EnvVarGuard {
    fn set(vars: &[(&'static str, &str)]) -> Self {
        let _lock = env_lock();
        let saved = vars
            .iter()
            .map(|&(name, _)| (name, std::env::var_os(name)))
            .collect();
        for &(name, value) in vars {
            // SAFETY: `ENV_LOCK` is held, and no `ProxyWatcher` thread is alive: callers
            // build their watcher after this guard and drop it before.
            unsafe {
                std::env::set_var(name, value);
            }
        }
        Self { saved, _lock }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        for (name, value) in self.saved.drain(..) {
            // SAFETY: as in `set`; the watcher, declared after this guard, is already dropped.
            unsafe {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
    }
}

fn fixture() -> (PathBuf, MutexGuard<'static, ()>) {
    static SETUP: Once = Once::new();

    let lock = env_lock();
    let directory = std::env::temp_dir().join(format!("proxy-watch-tests-{}", std::process::id()));
    SETUP.call_once(|| {
        std::fs::create_dir_all(&directory).expect("creating the fixture directory");
        // SAFETY: this runs once, with `ENV_LOCK` held, before any `ProxyWatcher` thread
        // exists.
        unsafe {
            std::env::set_var("XDG_CONFIG_HOME", &directory);
            std::env::set_var("XDG_CONFIG_DIRS", directory.join("absent"));
            std::env::set_var(INDIRECT_VAR, INDIRECT_VALUE);
            std::env::set_var("XDG_CURRENT_DESKTOP", "KDE");
        }
    });
    (directory.join("kioslaverc"), lock)
}

fn write_kioslaverc(path: &PathBuf, body: &str) {
    let contents =
        format!("[$Version]\nupdate_info=kioslave.upd:kioslave\n\n[Proxy Settings][$i]\n{body}");
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, &contents).expect("writing the temporary kioslaverc");
    std::fs::rename(&temporary, path).expect("renaming the temporary kioslaverc into place");
}
