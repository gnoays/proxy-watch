#![cfg(target_os = "macos")]

mod support;

use std::process::Command;
use std::time::{Duration, Instant};

use proxy_watch::{Effective, ProxyConfig, ProxyConfigSource, ProxyWatcher, Scheme};

use support::{expect_config, skip_or_fail};

#[test]
fn the_backend_starts_and_stops_cleanly() {
    let mut watcher = ProxyWatcher::new().expect(
        "ProxyWatcher::new() failed on macOS: either SCDynamicStoreCreateWithOptions \
         returned NULL (Watch::armed / create_store in src/sys/mac/mod.rs and \
         src/sys/mac/notify.rs), SCDynamicStoreSetNotificationKeys failed to register the \
         Setup:/State: Network/Global/Proxies keys (Registration::new in \
         src/sys/mac/notify.rs), or the watcher thread never reported itself ready \
         (Watch::spawn's ready_rx.recv() in src/sys/mac/notify.rs); see the attached \
         error for which one",
    );

    assert!(
        watcher.health().is_fully_live(),
        "a freshly constructed macOS watcher should report every notification route as \
         live when SCDynamicStore registration succeeded on the first attempt: {:?}",
        watcher.health()
    );

    let first = expect_config(&mut watcher, Duration::from_secs(5));
    assert_eq!(
        first,
        watcher.current(),
        "the first item off the stream must match ProxyWatcher::current()"
    );

    let started = Instant::now();
    drop(watcher);
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(10),
        "dropping the watcher took {elapsed:?}; the SCDynamicStore watcher thread is not \
         stopping promptly (see the `Stop:` note in src/sys/mac/notify.rs's module doc)"
    );

    println!("watcher dropped cleanly after {elapsed:?}");
}

#[test]
fn logs_which_scope_the_configuration_came_from() {
    let watcher = match ProxyWatcher::new() {
        Ok(watcher) => watcher,
        Err(error) => {
            println!("SKIPPED: ProxyWatcher::new() failed: {error}");
            return;
        }
    };

    let config = watcher.current();
    let has_setup = config
        .source(ProxyConfigSource::SystemConfigurationSetup)
        .is_some();
    let has_state = config
        .source(ProxyConfigSource::SystemConfigurationState)
        .is_some();
    println!(
        "macOS SCDynamicStore scopes on this runner: Setup:={has_setup} State:={has_state} \
         sources={:?}",
        config.sources
    );
}

#[test]
fn a_sudo_networksetup_change_is_observed() {
    if std::env::var_os("CI").is_none() {
        eprintln!(
            "SKIPPED: not running under CI, so this test will not change a real network \
             service's web proxy; set CI=1 to opt a machine in to that"
        );
        return;
    }
    if !passwordless_sudo_available() {
        skip_or_fail(
            "passwordless sudo is not available (`sudo -n true` failed); this test only \
             runs where `sudo networksetup` needs no password, which in practice means \
             CI, never a developer's own machine; see the module doc's \"Safety\" \
             section",
        );
        return;
    }

    let services = network_services();
    let Some(service) = pick_service(&services) else {
        skip_or_fail(
            "`networksetup -listallnetworkservices` reported no configurable network \
             service on this machine",
        );
        return;
    };
    println!("using network service {service:?} (of {services:?})");

    let guard = WebProxyGuard::capture(service.clone());

    let mut watcher = ProxyWatcher::new().expect("watcher");
    let _initial = expect_config(&mut watcher, Duration::from_secs(5));

    guard.set(TEST_HOST, TEST_PORT);

    let changed = expect_config(&mut watcher, Duration::from_secs(10));
    assert!(
        config_mentions_http_proxy(&changed, TEST_HOST, TEST_PORT),
        "after `sudo networksetup -setwebproxy {service} {TEST_HOST} {TEST_PORT}`, the \
         emitted configuration must show that host/port somewhere (effective or a \
         source); got effective={:?} sources={:?}",
        changed.effective(),
        changed.sources
    );

    println!(
        "SCDynamicStore watcher observed the sudo networksetup change: effective={:?} \
         sources={:?}",
        changed.effective(),
        changed.sources
    );
}

const TEST_HOST: &str = "127.0.0.1";
const TEST_PORT: u16 = 28080;

fn passwordless_sudo_available() -> bool {
    Command::new("sudo")
        .args(["-n", "true"])
        .status()
        .is_ok_and(|status| status.success())
}

fn network_services() -> Vec<String> {
    let output = Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output()
        .expect("running networksetup -listallnetworkservices");
    assert!(
        output.status.success(),
        "networksetup -listallnetworkservices failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

fn pick_service(services: &[String]) -> Option<String> {
    services
        .iter()
        .find(|name| !name.starts_with('*'))
        .or_else(|| services.first())
        .map(|name| name.trim_start_matches('*').trim().to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WebProxyState {
    enabled: bool,
    server: String,
    port: u16,
}

fn get_web_proxy(service: &str) -> WebProxyState {
    let output = Command::new("networksetup")
        .args(["-getwebproxy", service])
        .output()
        .expect("running networksetup -getwebproxy");
    assert!(
        output.status.success(),
        "networksetup -getwebproxy {service} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let text = String::from_utf8_lossy(&output.stdout);
    let mut enabled = None;
    let mut server = None;
    let mut port = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "Enabled" => enabled = Some(value.eq_ignore_ascii_case("yes")),
            "Server" => server = Some(value.to_owned()),
            "Port" => port = Some(value.parse::<u16>()),
            _ => {}
        }
    }
    match (enabled, server, port) {
        (Some(enabled), Some(server), Some(Ok(port))) => WebProxyState {
            enabled,
            server,
            port,
        },
        _ => panic!(
            "networksetup -getwebproxy {service} did not print the Enabled/Server/Port \
             trio this test restores from, so nothing has been changed. Output was:\n{text}"
        ),
    }
}

fn sudo_networksetup(args: &[&str]) {
    let output = Command::new("sudo")
        .arg("networksetup")
        .args(args)
        .output()
        .expect("running sudo networksetup");
    assert!(
        output.status.success(),
        "sudo networksetup {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn try_sudo_networksetup(args: &[&str]) {
    match Command::new("sudo").arg("networksetup").args(args).output() {
        Ok(output) if output.status.success() => {}
        Ok(output) => eprintln!(
            "WARNING: restoring the web proxy setting failed: sudo networksetup {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        ),
        Err(error) => eprintln!(
            "WARNING: restoring the web proxy setting failed: could not run sudo \
             networksetup {args:?}: {error}"
        ),
    }
}

struct WebProxyGuard {
    service: String,
    original: WebProxyState,
}

impl WebProxyGuard {
    fn capture(service: String) -> Self {
        let original = get_web_proxy(&service);
        Self { service, original }
    }

    fn set(&self, host: &str, port: u16) {
        sudo_networksetup(&["-setwebproxy", &self.service, host, &port.to_string()]);
    }
}

impl Drop for WebProxyGuard {
    fn drop(&mut self) {
        if self.original.server.is_empty() {
            try_sudo_networksetup(&["-setwebproxystate", &self.service, "off"]);
        } else {
            try_sudo_networksetup(&[
                "-setwebproxy",
                &self.service,
                &self.original.server,
                &self.original.port.to_string(),
            ]);
            if !self.original.enabled {
                try_sudo_networksetup(&["-setwebproxystate", &self.service, "off"]);
            }
        }
    }
}

fn config_mentions_http_proxy(config: &ProxyConfig, host: &str, port: u16) -> bool {
    let expected = format!("{host}:{port}");
    let mentions = |effective: Effective<'_>| {
        effective
            .manual()
            .and_then(|manual| manual.entry_for(Scheme::Http)?.endpoint())
            .is_some_and(|endpoint| endpoint.authority() == expected)
    };
    mentions(config.effective())
        || config
            .sources
            .iter()
            .any(|record| mentions(record.effective()))
}
