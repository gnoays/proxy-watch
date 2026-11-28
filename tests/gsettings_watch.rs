#![cfg(all(target_os = "linux", feature = "linux-gnome"))]

mod support;

use std::path::PathBuf;
use std::process::Command;
use std::sync::{Mutex, MutexGuard, Once, OnceLock};
use std::time::{Duration, Instant};

use proxy_watch::{Effective, PacSource, ProxyConfigSource, ProxyWatcher, Scheme};

use support::{expect_config, nothing_within, skip_or_fail};

const SCHEMA: &str = "org.gnome.system.proxy";

const TEST_HOST: &str = "127.0.0.1";
const TEST_PORT: &str = "18080";

const CHILDREN: [(&str, Scheme); 4] = [
    ("http", Scheme::Http),
    ("https", Scheme::Https),
    ("ftp", Scheme::Ftp),
    ("socks", Scheme::Socks),
];

#[test]
fn a_gsettings_change_is_emitted_exactly_once() {
    let Some(fixture) = fixture() else {
        return;
    };
    fixture.reset();
    fixture.set(SCHEMA, "mode", "none");

    let mut watcher = ProxyWatcher::new().expect("watcher");
    let initial = expect_config(&mut watcher, Duration::from_secs(2));
    assert_eq!(initial.effective(), Effective::Direct);
    assert!(
        initial.source(ProxyConfigSource::GSettings).is_some(),
        "the GNOME store is configured, so it must appear in `sources`: {:?}",
        initial.sources
    );

    let started = Instant::now();
    fixture.set(&format!("{SCHEMA}.http"), "host", TEST_HOST);
    fixture.set(&format!("{SCHEMA}.http"), "port", TEST_PORT);
    fixture.set(SCHEMA, "mode", "manual");

    let changed = expect_config(&mut watcher, Duration::from_secs(3));
    let latency = started.elapsed();
    println!("gsettings detection latency (debounce included): {latency:?}");

    let endpoint = changed
        .effective()
        .manual()
        .and_then(|manual| manual.entry_for(Scheme::Http)?.endpoint())
        .expect("a manual proxy endpoint");
    assert_eq!(endpoint.authority(), format!("{TEST_HOST}:{TEST_PORT}"));
    assert!(
        changed.source(ProxyConfigSource::GSettings).is_some(),
        "now that it is written, GSettings must appear in `sources`: {:?}",
        changed.sources
    );
    assert_eq!(changed, watcher.current());

    assert!(
        nothing_within(&mut watcher, Duration::from_millis(700)),
        "a single logical change emitted more than one snapshot"
    );
}

#[test]
fn every_child_schema_change_is_noticed() {
    let Some(fixture) = fixture() else {
        return;
    };
    fixture.reset();
    fixture.set(SCHEMA, "use-same-proxy", "false");
    for (child, _) in CHILDREN {
        fixture.set(&format!("{SCHEMA}.{child}"), "host", TEST_HOST);
        fixture.set(&format!("{SCHEMA}.{child}"), "port", TEST_PORT);
    }
    fixture.set(SCHEMA, "mode", "manual");

    let mut watcher = ProxyWatcher::new().expect("watcher");
    let initial = expect_config(&mut watcher, Duration::from_secs(2));
    for (child, scheme) in CHILDREN {
        assert_eq!(
            initial
                .effective()
                .manual()
                .and_then(|manual| manual.entry_for(scheme)?.endpoint())
                .unwrap_or_else(|| panic!("an endpoint for {child}"))
                .authority(),
            format!("{TEST_HOST}:{TEST_PORT}"),
            "the {child} child is configured, so {scheme} must carry it: {:?}",
            initial.effective()
        );
    }

    for (index, (child, scheme)) in CHILDREN.into_iter().enumerate() {
        let port = format!("1809{index}");
        fixture.set(&format!("{SCHEMA}.{child}"), "port", &port);

        let changed = expect_config(&mut watcher, Duration::from_secs(3));
        assert_eq!(
            changed
                .effective()
                .manual()
                .and_then(|manual| manual.entry_for(scheme)?.endpoint())
                .unwrap_or_else(|| panic!("an endpoint for {child}"))
                .authority(),
            format!("{TEST_HOST}:{port}"),
            "a change to the {child} child must reach the stream"
        );
    }
}

#[test]
fn auto_mode_is_pac_or_wpad() {
    let Some(fixture) = fixture() else {
        return;
    };
    fixture.reset();
    fixture.set(
        SCHEMA,
        "autoconfig-url",
        "http://pac.example.test/proxy.pac",
    );
    fixture.set(SCHEMA, "mode", "auto");

    let mut watcher = ProxyWatcher::new().expect("watcher");
    match expect_config(&mut watcher, Duration::from_secs(2)).effective() {
        Effective::Pac(PacSource::Url(url)) => {
            assert_eq!(url.as_str(), "http://pac.example.test/proxy.pac")
        }
        other => panic!("expected a PAC URL, got {other:?}"),
    }

    fixture.set(SCHEMA, "autoconfig-url", "");
    assert_eq!(
        expect_config(&mut watcher, Duration::from_secs(3)).effective(),
        Effective::AutoDetect
    );
}

#[test]
fn rewriting_an_identical_value_does_not_emit() {
    let Some(fixture) = fixture() else {
        return;
    };
    fixture.reset();
    fixture.set(&format!("{SCHEMA}.http"), "host", TEST_HOST);
    fixture.set(SCHEMA, "mode", "manual");

    let mut watcher = ProxyWatcher::new().expect("watcher");
    assert!(
        !expect_config(&mut watcher, Duration::from_secs(2))
            .effective()
            .is_direct()
    );

    fixture.set(&format!("{SCHEMA}.http"), "host", TEST_HOST);
    assert!(
        nothing_within(&mut watcher, Duration::from_millis(700)),
        "an unchanged write must not be emitted"
    );

    fixture.set(SCHEMA, "mode", "none");
    assert_eq!(
        expect_config(&mut watcher, Duration::from_secs(3)).effective(),
        Effective::Direct
    );
}

#[test]
#[cfg(feature = "linux-kde")]
fn an_explicit_gnome_none_is_not_overruled_by_a_stale_kioslaverc() {
    let Some(fixture) = fixture() else {
        return;
    };
    fixture.reset();
    fixture.set(SCHEMA, "mode", "none");
    let _stale = StaleKioslaverc::write(&fixture.directory);

    let watcher = ProxyWatcher::new().expect("watcher");
    let config = watcher.current();

    assert_eq!(
        config.effective(),
        Effective::Direct,
        "a proxy switched off in the running desktop must stay off, whatever a KDE that \
         is no longer used left behind: {:?}",
        config.sources
    );
    assert_eq!(
        config
            .source(ProxyConfigSource::GSettings)
            .map(proxy_watch::SourceRecord::effective),
        Some(Effective::Direct),
        "the GNOME store is configured, so it leads `sources`: {:?}",
        config.sources
    );
    assert!(
        config.source(ProxyConfigSource::Kioslaverc).is_some(),
        "the stale store is still reported; it is simply not believed: {:?}",
        config.sources
    );
    assert_eq!(config.sources[0].source, ProxyConfigSource::GSettings);
}

#[test]
#[cfg(feature = "linux-kde")]
fn an_unconfigured_gnome_store_falls_through_to_kioslaverc() {
    let Some(fixture) = fixture() else {
        return;
    };
    fixture.reset();
    let _stale = StaleKioslaverc::write(&fixture.directory);

    let watcher = ProxyWatcher::new().expect("watcher");
    let config = watcher.current();

    assert_eq!(
        config
            .effective()
            .manual()
            .and_then(|manual| manual.entry_for(Scheme::Http)?.endpoint())
            .expect("the kioslaverc proxy")
            .authority(),
        "127.0.0.1:18099",
        "an unconfigured GNOME store must not mask the store that *is* configured: {:?}",
        config.sources
    );
    assert!(
        config.source(ProxyConfigSource::GSettings).is_none(),
        "an unconfigured store contributes no source: {:?}",
        config.sources
    );
}

#[test]
fn dropping_watchers_stops_the_glib_thread() {
    let Some(fixture) = fixture() else {
        return;
    };
    fixture.reset();

    drop(ProxyWatcher::new().expect("watcher"));

    let started = Instant::now();
    for _ in 0..20 {
        let watcher = ProxyWatcher::new().expect("watcher");
        let _ = watcher.current();
        drop(watcher);
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "20 create/drop cycles took {elapsed:?}; the GSettings thread is not stopping"
    );
}

#[test]
fn closing_watchers_during_changes_leaks_no_descriptor() {
    let Some(fixture) = fixture() else {
        return;
    };
    fixture.reset();
    fixture.set(SCHEMA, "mode", "'manual'");
    let descriptors = || std::fs::read_dir("/proc/self/fd").unwrap().count();

    drop(ProxyWatcher::new().expect("watcher"));
    let before = descriptors();
    let directory = fixture.directory.clone();
    let writer = std::thread::spawn(move || {
        for port in 21_000..21_800 {
            let _ = Command::new("gsettings")
                .args(["set", &format!("{SCHEMA}.https"), "port", &port.to_string()])
                .current_dir(&directory)
                .status();
        }
    });
    let mut watchers = 0;
    while !writer.is_finished() || watchers < 800 {
        drop(ProxyWatcher::new().expect("watcher"));
        watchers += 1;
    }
    writer.join().unwrap();
    let after = descriptors();
    assert!(
        after <= before + 2,
        "{watchers} watchers closed during changes left {} descriptors open",
        after - before
    );
    fixture.reset();
}

#[test]
fn repeated_reads_during_changes_keep_nothing_queued() {
    let Some(fixture) = fixture() else {
        return;
    };
    fixture.reset();
    fixture.set(SCHEMA, "mode", "'manual'");
    fixture.set(&format!("{SCHEMA}.https"), "host", "'127.0.0.1'");

    let directory = fixture.directory.clone();
    let writer = std::thread::spawn(move || {
        for port in 20_000..20_300 {
            let _ = Command::new("gsettings")
                .args(["set", &format!("{SCHEMA}.https"), "port", &port.to_string()])
                .current_dir(&directory)
                .status();
        }
    });
    while !writer.is_finished() {
        let _ = proxy_watch::read();
    }
    writer.join().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let _ = proxy_watch::read();

    // SAFETY: GLib is already loaded into this process by the reads above; the symbol has
    // this signature, and a null context means the global default one.
    let pending = unsafe {
        let glib = libloading::Library::new("libglib-2.0.so.0").expect("GLib is loaded");
        let pending = glib
            .get::<unsafe extern "C" fn(*mut std::ffi::c_void) -> std::ffi::c_int>(
                b"g_main_context_pending\0",
            )
            .expect("g_main_context_pending");
        pending(std::ptr::null_mut())
    };
    assert_eq!(
        pending, 0,
        "a change notification is queued on the default context"
    );
    fixture.reset();
}

static DCONF_LOCK: Mutex<()> = Mutex::new(());

struct Fixture {
    directory: PathBuf,
    _lock: MutexGuard<'static, ()>,
}

impl Fixture {
    fn set(&self, schema: &str, key: &str, value: &str) {
        assert!(
            self.try_set(schema, key, value),
            "gsettings set {schema} {key} {value:?}"
        );
    }

    fn try_set(&self, schema: &str, key: &str, value: &str) -> bool {
        let set = Command::new("gsettings")
            .args(["set", schema, key, value])
            .current_dir(&self.directory)
            .output();
        match &set {
            Ok(output) if output.status.success() => {}
            other => {
                eprintln!("gsettings set {schema} {key} {value:?} did not run: {other:?}");
                return false;
            }
        }
        let Ok(read) = Command::new("gsettings")
            .args(["get", schema, key])
            .current_dir(&self.directory)
            .output()
        else {
            eprintln!("gsettings get {schema} {key} did not run");
            return false;
        };
        let got = String::from_utf8_lossy(&read.stdout).trim().to_owned();
        let landed = got == value || got == format!("'{value}'");
        if !landed {
            eprintln!("gsettings set {schema} {key} {value:?} read back as {got:?}");
        }
        landed
    }

    fn reset(&self) {
        let status = Command::new("gsettings")
            .args(["reset-recursively", SCHEMA])
            .current_dir(&self.directory)
            .status()
            .expect("running gsettings");
        assert!(status.success(), "gsettings reset-recursively {SCHEMA}");
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(feature = "linux-kde")]
struct StaleKioslaverc {
    path: PathBuf,
}

#[cfg(feature = "linux-kde")]
impl StaleKioslaverc {
    fn write(directory: &std::path::Path) -> Self {
        let path = directory.join("kioslaverc");
        std::fs::write(
            &path,
            "[Proxy Settings]\nProxyType=1\nhttpProxy=http://127.0.0.1:18099\n",
        )
        .expect("writing the stale kioslaverc");
        Self { path }
    }
}

#[cfg(feature = "linux-kde")]
impl Drop for StaleKioslaverc {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn fixture() -> Option<Fixture> {
    static SETUP: Once = Once::new();
    static USABLE: OnceLock<bool> = OnceLock::new();

    let _lock = DCONF_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let directory =
        std::env::temp_dir().join(format!("proxy-watch-gsettings-{}", std::process::id()));
    SETUP.call_once(|| {
        std::fs::create_dir_all(&directory).expect("creating the fixture directory");
        // SAFETY: `set_var` is unsound only when another thread is concurrently touching
        // the environment. This runs inside `Once::call_once` at the start of the first
        // test, with [`DCONF_LOCK`] held so no other test is running at all, and before any
        // `ProxyWatcher`, and hence any backend thread that reads these variables, has
        // been created.
        unsafe {
            std::env::set_var("XDG_CONFIG_HOME", &directory);
            std::env::set_var("XDG_CURRENT_DESKTOP", "GNOME");
        }
        publish_config_home_to_the_bus(&directory);
    });

    let fixture = Fixture { directory, _lock };
    if *USABLE.get_or_init(|| gnome_available(&fixture)) {
        Some(fixture)
    } else {
        None
    }
}

fn publish_config_home_to_the_bus(directory: &std::path::Path) {
    let argument = format!("{{'XDG_CONFIG_HOME': '{}'}}", directory.display());
    let _ = Command::new("gdbus")
        .args([
            "call",
            "--session",
            "--dest",
            "org.freedesktop.DBus",
            "--object-path",
            "/org/freedesktop/DBus",
            "--method",
            "org.freedesktop.DBus.UpdateActivationEnvironment",
            &argument,
        ])
        .output();
}

fn gnome_available(fixture: &Fixture) -> bool {
    if !Command::new("gsettings")
        .args(["list-keys", SCHEMA])
        .output()
        .is_ok_and(|output| output.status.success())
    {
        skip_or_fail(&format!(
            "`gsettings list-keys {SCHEMA}` failed. Install gsettings-desktop-schemas and \
             dconf-gsettings-backend."
        ));
        return false;
    }
    if !fixture.try_set(
        SCHEMA,
        "autoconfig-url",
        "http://proxy-watch.invalid/probe.pac",
    ) {
        skip_or_fail(
            "dconf is not writable (no session bus?). Run these under `dbus-run-session -- \
             cargo test --test gsettings_watch -- --test-threads=1`.",
        );
        return false;
    }
    let _ = Command::new("gsettings")
        .args(["reset", SCHEMA, "autoconfig-url"])
        .output();
    true
}
