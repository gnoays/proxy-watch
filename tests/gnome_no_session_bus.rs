#![cfg(all(target_os = "linux", feature = "linux-gnome"))]

mod support;

use std::path::{Path, PathBuf};
use std::process::Command;

use proxy_watch::{ProxyConfigSource, ProxyWatcher, WatchOptions};

use support::skip_or_fail;

const SCHEMA: &str = "org.gnome.system.proxy";

fn dconf_backend_is_installed() -> bool {
    let lib_dirs = ["/usr/lib", "/usr/lib64", "/usr/local/lib"];
    lib_dirs.iter().any(|lib| {
        let direct = Path::new(lib).join("gio/modules/libdconfsettings.so");
        direct.exists()
            || std::fs::read_dir(lib).is_ok_and(|entries| {
                entries.flatten().any(|entry| {
                    entry
                        .path()
                        .join("gio/modules/libdconfsettings.so")
                        .exists()
                })
            })
    })
}

fn private_dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("proxy-watch-no-bus-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("creating a private fixture directory");
    dir
}

#[test]
fn a_process_without_a_session_bus_reports_gsettings_as_degraded() {
    if !Command::new("gsettings")
        .args(["list-keys", SCHEMA])
        .output()
        .is_ok_and(|output| output.status.success())
    {
        skip_or_fail(&format!(
            "`gsettings list-keys {SCHEMA}` failed. Install gsettings-desktop-schemas."
        ));
        return;
    }
    if !dconf_backend_is_installed() {
        skip_or_fail("libdconfsettings.so was not found. Install dconf-gsettings-backend.");
        return;
    }

    let config = private_dir("config");
    let runtime = private_dir("runtime");
    // SAFETY: the only test in this binary, and nothing else runs yet.
    unsafe {
        std::env::remove_var("DBUS_SESSION_BUS_ADDRESS");
        std::env::remove_var("DISPLAY");
        std::env::remove_var("GSETTINGS_BACKEND");
        std::env::set_var("XDG_RUNTIME_DIR", &runtime);
        std::env::set_var("XDG_CONFIG_HOME", &config);
        std::env::set_var("XDG_CURRENT_DESKTOP", "GNOME");
    }

    let watcher = ProxyWatcher::with_options(WatchOptions::new()).expect(
        "a missing session bus is every headless machine, so construction must succeed \
         even with GSettings leading and no poll_interval configured",
    );
    let health = watcher.health();
    assert!(
        health.is_degraded(ProxyConfigSource::GSettings),
        "dconf cannot deliver a change to a process with no session bus, so the GSettings \
         route must be reported as degraded: {health:?}"
    );
    assert!(!health.is_fully_live(), "{health:?}");

    drop(watcher);
    let _ = std::fs::remove_dir_all(&config);
    let _ = std::fs::remove_dir_all(&runtime);
}
