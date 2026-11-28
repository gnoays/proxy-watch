#![cfg(all(target_os = "linux", feature = "linux-gnome", feature = "linux-kde"))]

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use proxy_watch::{Error, ProxyConfigSource, ProxyWatcher, WatchOptions};

static ENV_LOCK: Mutex<()> = Mutex::new(());

static NEXT_ID: AtomicU32 = AtomicU32::new(0);

fn assert_the_schema_is_really_hidden(watcher: &ProxyWatcher) {
    let config = watcher.current();
    assert!(
        config.source(ProxyConfigSource::GSettings).is_none(),
        "fixture precondition: XDG_DATA_DIRS must hide org.gnome.system.proxy from this \
         process, but GSettings still contributed to the reading, so this test would pass \
         without exercising the absent-schema path at all: {:?}",
        config.sources
    );
}

#[test]
fn an_absent_schema_does_not_fail_construction_even_when_gsettings_leads() {
    let _env = EnvGuard::set_up("leading-succeeds", "GNOME");

    let watcher = ProxyWatcher::with_options(WatchOptions::new()).expect(
        "an uninstalled gsettings-desktop-schemas is not a watch-establishment failure, so \
         construction must succeed even with GSettings nominally leading and no \
         poll_interval configured",
    );
    assert_the_schema_is_really_hidden(&watcher);

    let health = watcher.health();
    assert!(
        !health.is_degraded(ProxyConfigSource::GSettings),
        "a store that is not installed at all must not be reported as a degraded route: \
         {health:?}"
    );
    assert!(
        health.has_live_notifications,
        "the seeded kioslaverc is the store actually believed here, and its watch must be \
         the live one that makes the absent GSettings subscription harmless: {health:?}"
    );
}

#[test]
fn an_absent_schema_is_not_degraded_when_gsettings_does_not_lead() {
    let _env = EnvGuard::set_up("non-leading", "KDE");

    let watcher = ProxyWatcher::with_options(WatchOptions::new())
        .expect("nothing here can fail construction: kioslaverc leads and is present");
    assert_the_schema_is_really_hidden(&watcher);

    let health = watcher.health();
    assert!(
        !health.is_degraded(ProxyConfigSource::GSettings),
        "the absent schema must be reported the same way whether or not GSettings leads: \
         {health:?}"
    );
}

#[test]
fn an_absent_schema_is_not_degraded_when_polling_is_configured() {
    let _env = EnvGuard::set_up("leading-with-poll", "GNOME");

    let options = WatchOptions::new().with_poll_interval(Some(Duration::from_secs(30)));
    let watcher = ProxyWatcher::with_options(options)
        .expect("a poll_interval cannot make construction fail that already succeeds without it");
    assert_the_schema_is_really_hidden(&watcher);

    let health = watcher.health();
    assert!(
        !health.is_degraded(ProxyConfigSource::GSettings),
        "the absent schema must be reported the same way with and without polling: {health:?}"
    );
}

#[test]
fn no_store_at_all_is_an_error_rather_than_a_direct_answer() {
    let env = EnvGuard::set_up("no-store", "GNOME");
    std::fs::remove_file(env.directory.join("config").join("kioslaverc"))
        .expect("removing the seeded kioslaverc");

    let error = proxy_watch::read()
        .expect_err("a hidden schema and no kioslaverc is no store, which is no reading");
    assert!(matches!(error, Error::Unsupported), "got {error:?}");
}

struct EnvGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    directory: PathBuf,
    saved: Vec<(&'static str, Option<OsString>)>,
}

const MANAGED_VARS: [&str; 4] = [
    "XDG_CONFIG_HOME",
    "XDG_CONFIG_DIRS",
    "XDG_DATA_DIRS",
    "XDG_CURRENT_DESKTOP",
];

impl EnvGuard {
    fn set_up(label: &str, desktop: &str) -> Self {
        // SAFETY: `set_var`/`remove_var` are unsound only when another thread is
        // concurrently reading or writing the environment. `ENV_LOCK` is acquired first and
        // held for this struct's lifetime, and every test in this binary that touches these
        // variables takes it first. The GSettings thread `ProxyWatcher::with_options` starts
        // is not spawned here: `installed_proxy_schema` runs on the calling thread and
        // returns `Ok(None)` before it. When it is spawned, the constructor blocks on
        // `ready_rx.recv()` until the thread has subscribed, and the variables are not read
        // after that.
        let lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "proxy-watch-gnome-schema-absent-{}-{}-{label}",
            std::process::id(),
            id
        ));
        let config_home = directory.join("config");
        let data_dirs = directory.join("empty-data-dirs");
        std::fs::create_dir_all(&config_home).expect("creating the private XDG_CONFIG_HOME");
        std::fs::create_dir_all(&data_dirs).expect("creating the empty XDG_DATA_DIRS target");
        std::fs::write(
            config_home.join("kioslaverc"),
            "[$Version]\nupdate_info=kioslave.upd:kioslave\n\n[Proxy Settings][$i]\nProxyType=0\n",
        )
        .expect("seeding a private kioslaverc");
        println!(
            "EnvGuard({label}): XDG_CONFIG_HOME={} XDG_DATA_DIRS={} XDG_CURRENT_DESKTOP={desktop}",
            config_home.display(),
            data_dirs.display()
        );

        let saved = MANAGED_VARS
            .iter()
            .map(|name| (*name, std::env::var_os(name)))
            .collect();
        // SAFETY: see above.
        unsafe {
            std::env::set_var("XDG_CONFIG_HOME", &config_home);
            std::env::set_var("XDG_CONFIG_DIRS", &data_dirs);
            std::env::set_var("XDG_DATA_DIRS", &data_dirs);
            std::env::set_var("XDG_CURRENT_DESKTOP", OsStr::new(desktop));
        }

        Self {
            _lock: lock,
            directory,
            saved,
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        // SAFETY: as in `set_up`: still inside the critical section `ENV_LOCK` guards,
        // since `_lock` is only released once this whole `drop` returns.
        unsafe {
            for (name, value) in &self.saved {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
