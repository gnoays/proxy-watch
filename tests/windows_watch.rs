#![cfg(windows)]

mod support;

use std::time::{Duration, Instant};

use proxy_watch::{
    Effective, PacSource, ProxyEntry, ProxyWatcher, Scheme, WatchEvent, WatchOptions,
    read_with_options,
};

use support::{Next, expect_config, next};

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, WIN32_ERROR};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_BINARY,
    REG_CREATE_KEY_DISPOSITION, REG_CREATED_NEW_KEY, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
    REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW, RegDeleteTreeW, RegDeleteValueW,
    RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};
use windows::core::PCWSTR;

const INTERNET_SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

const GROUP_POLICY_ANCESTORS: [&str; 6] = [
    r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings",
    r"Software\Policies\Microsoft\Windows\CurrentVersion",
    r"Software\Policies\Microsoft\Windows",
    r"Software\Policies\Microsoft",
    r"Software\Policies",
    "Software",
];

const MANAGED_VALUES: [&str; 5] = [
    "ProxyEnable",
    "ProxyServer",
    "ProxyOverride",
    "AutoConfigURL",
    "AutoDetect",
];

const TEST_PROXY: &str = "127.0.0.1:18080";

const TEST_PROXY_MOVED: &str = "127.0.0.1:18081";

const CONNECTIONS: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";

const CONNECTION_SETTINGS_VALUES: [&str; 2] = ["DefaultConnectionSettings", "SavedLegacySettings"];

const CONNECTION_FLAGS_OFFSET: usize = 8;

const PROXY_TYPE_AUTO_DETECT: u32 = 0x08;

const PROXY_TYPE_DIRECT: u32 = 0x01;

const PROXY_TYPE_KNOWN_BITS: u32 = 0x0f;

#[test]
#[ignore = "rewrites this machine's real Internet Settings"]
fn subscription_emits_the_current_configuration() {
    let guard = RegistryGuard::acquire();
    guard.write_direct_baseline();

    let mut watcher = ProxyWatcher::new().expect("watcher");
    let first = expect_config(&mut watcher, Duration::from_secs(1));

    assert_eq!(first, watcher.current());
    assert_eq!(first.effective(), Effective::Direct);
    assert!(
        first
            .source(proxy_watch::ProxyConfigSource::Registry)
            .is_some(),
        "the per-user registry must always appear in `sources`: {:?}",
        first.sources
    );
}

#[test]
#[ignore = "rewrites this machine's real Internet Settings"]
fn a_registry_change_is_emitted_exactly_once() {
    let guard = RegistryGuard::acquire();
    guard.write_direct_baseline();

    let mut watcher = ProxyWatcher::new().expect("watcher");
    let initial = expect_config(&mut watcher, Duration::from_secs(1));
    assert_eq!(initial.effective(), Effective::Direct);

    let started = Instant::now();
    guard
        .settings
        .write("ProxyServer", &Value::Sz(TEST_PROXY.to_owned()));
    guard.settings.write(
        "ProxyOverride",
        &Value::Sz("<local>;*.example.test".to_owned()),
    );
    guard.settings.write("ProxyEnable", &Value::Dword(1));

    let changed = expect_config(&mut watcher, Duration::from_secs(2));
    let latency = started.elapsed();
    println!("detection latency (debounce included): {latency:?}");

    let manual = changed.effective().manual().expect("static proxies");
    let endpoint = manual
        .entry_for(Scheme::Http)
        .and_then(|entry| entry.endpoint())
        .expect("a manual proxy endpoint");
    assert_eq!(endpoint.authority(), TEST_PROXY);
    let bypass = &manual.bypass;
    assert!(bypass.excludes_simple_hostnames());
    assert!(bypass.matches_authority("host.example.test"));

    assert!(
        latency < Duration::from_secs(1),
        "detection latency SLO violated: {latency:?}"
    );
    assert_eq!(changed, watcher.current());

    assert!(
        matches!(
            next(&mut watcher, Duration::from_millis(800)),
            Next::Timeout
        ),
        "a single logical change emitted more than one snapshot"
    );

    guard
        .settings
        .write("ProxyServer", &Value::Sz(TEST_PROXY_MOVED.to_owned()));
    let moved = expect_config(&mut watcher, Duration::from_secs(2));
    assert_eq!(
        moved
            .effective()
            .manual()
            .and_then(|manual| manual.entry_for(Scheme::Http)?.endpoint())
            .expect("a manual proxy endpoint")
            .authority(),
        TEST_PROXY_MOVED,
        "the watcher stopped listening after the change it already reported"
    );
}

#[test]
#[ignore = "rewrites this machine's real Internet Settings"]
fn a_storm_that_outlasts_the_window_is_still_reported_inside_it() {
    let guard = RegistryGuard::acquire();
    guard.write_direct_baseline();

    let mut watcher = ProxyWatcher::new().expect("watcher");
    assert_eq!(
        expect_config(&mut watcher, Duration::from_secs(1)).effective(),
        Effective::Direct
    );

    let started = Instant::now();
    let storm_until = started + Duration::from_secs(2);
    let mut arrived = None;
    let mut passes = 0usize;
    guard
        .settings
        .write("ProxyServer", &Value::Sz(TEST_PROXY.to_owned()));
    guard.settings.write("ProxyEnable", &Value::Dword(1));
    while Instant::now() < storm_until {
        let bypass = if passes.is_multiple_of(2) {
            "*.storm-a.example.test"
        } else {
            "*.storm-b.example.test"
        };
        guard
            .settings
            .write("ProxyOverride", &Value::Sz(bypass.to_owned()));
        passes += 1;
        if let Next::Item(WatchEvent::Snapshot { state, .. }) =
            next(&mut watcher, Duration::from_millis(25))
        {
            arrived = Some((state.config, started.elapsed()));
            break;
        }
    }
    println!("storm passes before the snapshot arrived: {passes}");

    let Some((config, latency)) = arrived else {
        panic!(
            "the storm held the read off past the window: nothing in {:?}",
            started.elapsed()
        );
    };
    println!("registry detection latency under a storm: {latency:?}");
    assert_eq!(
        config
            .effective()
            .manual()
            .and_then(|manual| manual.entry_for(Scheme::Http)?.endpoint())
            .expect("a manual proxy endpoint")
            .authority(),
        TEST_PROXY
    );
    assert!(
        latency < Duration::from_secs(1),
        "detection latency SLO violated under a storm: {latency:?}"
    );
}

#[test]
#[ignore = "rewrites this machine's real Internet Settings"]
fn the_last_snapshot_after_a_storm_carries_the_last_write() {
    let guard = RegistryGuard::acquire();
    guard.write_direct_baseline();
    guard
        .settings
        .write("ProxyServer", &Value::Sz(TEST_PROXY.to_owned()));
    guard.settings.write("ProxyEnable", &Value::Dword(1));
    settle();

    let options = WatchOptions::new().with_debounce(Duration::ZERO);
    let mut watcher = ProxyWatcher::with_options(options).expect("watcher");
    let _ = expect_config(&mut watcher, Duration::from_secs(1));

    for round in 0..10 {
        let until = Instant::now() + Duration::from_millis(150);
        let mut pass = 0usize;
        let mut last_written = String::new();
        while Instant::now() < until {
            last_written = format!("storm-{round}-{pass}.example.test");
            guard
                .settings
                .write("ProxyOverride", &Value::Sz(format!("*.{last_written}")));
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
#[ignore = "rewrites this machine's real Internet Settings"]
fn rewriting_an_identical_value_does_not_emit() {
    let guard = RegistryGuard::acquire();
    guard.write_manual_baseline();

    let mut watcher = ProxyWatcher::new().expect("watcher");
    let initial = expect_config(&mut watcher, Duration::from_secs(1));
    assert!(!initial.effective().is_direct());

    let unchanged = guard.settings.read("ProxyOverride");
    guard.settings.write("ProxyOverride", &unchanged);
    guard
        .settings
        .write("ProxyServer", &guard.settings.read("ProxyServer"));

    assert!(
        matches!(
            next(&mut watcher, Duration::from_millis(800)),
            Next::Timeout
        ),
        "an unchanged touch must not be emitted"
    );

    guard.settings.write("ProxyEnable", &Value::Dword(0));
    let after = expect_config(&mut watcher, Duration::from_secs(2));
    assert_eq!(after.effective(), Effective::Direct);
}

#[test]
#[ignore = "rewrites this machine's real Internet Settings"]
fn dropping_watchers_leaks_neither_threads_nor_handles() {
    let guard = RegistryGuard::acquire();
    guard.write_direct_baseline();

    drop(ProxyWatcher::new().expect("watcher"));

    let before = process_handle_count();
    let started = Instant::now();
    for _ in 0..30 {
        let watcher = ProxyWatcher::new().expect("watcher");
        let _ = watcher.current();
        drop(watcher);
    }
    let elapsed = started.elapsed();
    let after = process_handle_count();

    assert!(
        elapsed < Duration::from_secs(10),
        "30 create/drop cycles took {elapsed:?}; the watcher thread is not stopping promptly"
    );
    assert!(
        after <= before + 4,
        "handle count grew from {before} to {after} over 30 create/drop cycles"
    );
}

#[test]
#[ignore = "rewrites this machine's real Internet Settings"]
fn group_policy_watching_can_be_disabled() {
    let guard = RegistryGuard::acquire();
    guard.write_direct_baseline();

    let options = WatchOptions::new()
        .with_group_policy(false)
        .with_debounce(Duration::from_millis(20));
    let mut watcher = ProxyWatcher::with_options(options).expect("watcher");

    let initial = expect_config(&mut watcher, Duration::from_secs(1));
    assert!(
        initial
            .source(proxy_watch::ProxyConfigSource::GroupPolicy)
            .is_none(),
        "group policy must not be consulted when disabled: {:?}",
        initial.sources
    );
    assert!(
        initial
            .source(proxy_watch::ProxyConfigSource::Registry)
            .is_some(),
        "the per-user registry must still be consulted: {:?}",
        initial.sources
    );

    guard
        .settings
        .write("ProxyServer", &Value::Sz(TEST_PROXY.to_owned()));
    guard.settings.write("ProxyEnable", &Value::Dword(1));
    let changed = expect_config(&mut watcher, Duration::from_secs(2));
    assert_eq!(
        changed
            .effective()
            .manual()
            .and_then(|manual| manual.entry_for(Scheme::All)?.endpoint())
            .expect("endpoint")
            .authority(),
        TEST_PROXY
    );
}

#[test]
#[ignore = "rewrites this machine's real Internet Settings"]
fn turning_group_policy_off_suppresses_a_policy_that_is_really_there() {
    let registry = RegistryGuard::acquire();
    registry.write_direct_baseline();

    let Some(policy) = PolicyKeyGuard::prepare() else {
        return;
    };
    policy.write_manual_baseline();

    let seen = read_with_options(&WatchOptions::new()).expect("read with group policy on");
    assert!(
        seen.source(proxy_watch::ProxyConfigSource::GroupPolicy)
            .is_some(),
        "the policy just written must be visible, or the suppression below proves nothing: {:?}",
        seen.sources
    );
    assert_eq!(
        seen.effective(),
        Effective::Direct,
        "the direct HKCU baseline answers over a policy Windows itself does not read: {:?}",
        seen.sources
    );

    let suppressed = read_with_options(&WatchOptions::new().with_group_policy(false))
        .expect("read with group policy off");
    assert!(
        suppressed
            .source(proxy_watch::ProxyConfigSource::GroupPolicy)
            .is_none(),
        "an existing policy must not be consulted when the option is off: {:?}",
        suppressed.sources
    );
    assert_eq!(
        suppressed.effective(),
        Effective::Direct,
        "with the policy out of the way the direct HKCU baseline answers: {:?}",
        suppressed.sources
    );
}

#[test]
#[ignore = "rewrites this machine's real Internet Settings"]
fn an_auto_config_url_is_reported_as_pac() {
    let guard = RegistryGuard::acquire();
    guard.write_manual_baseline();

    let mut watcher = ProxyWatcher::new().expect("watcher");
    let _ = expect_config(&mut watcher, Duration::from_secs(1));

    guard.settings.write(
        "AutoConfigURL",
        &Value::Sz("http://pac.example.test/proxy.pac".to_owned()),
    );

    let changed = expect_config(&mut watcher, Duration::from_secs(2));
    match &changed.effective() {
        Effective::Pac(PacSource::Url(url)) => {
            assert_eq!(url.as_str(), "http://pac.example.test/proxy.pac")
        }
        other => panic!("expected a PAC URL, got {other:?}"),
    }
}

#[test]
#[ignore = "rewrites this machine's real Internet Settings"]
fn a_static_proxy_beside_an_auto_config_url_is_read_into_the_same_record() {
    let guard = RegistryGuard::acquire();
    guard.write_manual_baseline();
    guard.settings.write(
        "AutoConfigURL",
        &Value::Sz("http://pac.example.test/proxy.pac".to_owned()),
    );
    settle();

    let config = read_with_options(&WatchOptions::new()).expect("read");
    assert!(
        matches!(config.effective(), Effective::Pac(PacSource::Url(_))),
        "{:?}",
        config.effective()
    );
    let record = config.primary().expect("the per-user record");
    let manual = record
        .settings
        .manual
        .as_ref()
        .unwrap_or_else(|| panic!("the static proxy must sit beside the PAC URL: {config:?}"));
    assert_eq!(
        manual
            .entry_for(Scheme::Http)
            .and_then(ProxyEntry::endpoint)
            .unwrap_or_else(|| panic!("an HTTP endpoint: {manual:?}"))
            .authority(),
        TEST_PROXY
    );

    guard.settings.write("ProxyEnable", &Value::Dword(0));
    settle();
    let config = read_with_options(&WatchOptions::new()).expect("read");
    assert!(
        matches!(config.effective(), Effective::Pac(PacSource::Url(_))),
        "{:?}",
        config.effective()
    );
    assert_eq!(
        config
            .primary()
            .and_then(|record| record.settings.manual.as_ref()),
        None,
        "a static proxy switched off leaves its slot empty: {config:?}"
    );
}

#[test]
#[ignore = "rewrites this machine's real Internet Settings"]
fn a_group_policy_key_created_after_the_watcher_starts_is_detected() {
    let Some(guard) = PolicyKeyGuard::prepare() else {
        return;
    };

    let mut watcher = ProxyWatcher::new().expect("watcher");
    let initial = expect_config(&mut watcher, Duration::from_secs(1));
    assert!(
        initial
            .source(proxy_watch::ProxyConfigSource::GroupPolicy)
            .is_none(),
        "the group policy key must not exist yet, or this test would prove nothing: {:?}",
        initial.sources
    );

    guard.write_manual_baseline();

    let changed = expect_config(&mut watcher, Duration::from_secs(2));
    assert!(
        changed
            .source(proxy_watch::ProxyConfigSource::GroupPolicy)
            .is_some(),
        "creating the group policy key after the watcher started must still be detected \
         via the watched ancestor: {:?}",
        changed.sources
    );
}

#[test]
#[ignore = "rewrites this machine's real Internet Settings"]
fn lifting_a_group_policy_is_detected_and_leaves_the_route_alive() {
    let registry = RegistryGuard::acquire();
    registry.write_direct_baseline();

    let Some(policy) = PolicyKeyGuard::prepare() else {
        return;
    };
    policy.write_manual_baseline();

    let mut watcher = ProxyWatcher::new().expect("watcher");
    let initial = expect_config(&mut watcher, Duration::from_secs(1));
    assert!(
        initial
            .source(proxy_watch::ProxyConfigSource::GroupPolicy)
            .is_some(),
        "the policy was applied before the watcher started: {:?}",
        initial.sources
    );
    assert!(
        !initial
            .source(proxy_watch::ProxyConfigSource::GroupPolicy)
            .expect("just asserted")
            .effective()
            .is_direct(),
        "the policy entry must carry the static proxy that was written to it: {:?}",
        initial.sources
    );
    assert_eq!(
        initial.effective(),
        Effective::Direct,
        "a policy proxy Windows itself does not read must not answer over the per-user \
         Direct baseline: {:?}",
        initial.sources
    );

    delete_hklm_key_tree(GROUP_POLICY_ANCESTORS.first().expect("non-empty"));

    let lifted = expect_config(&mut watcher, Duration::from_secs(2));
    assert!(
        lifted
            .source(proxy_watch::ProxyConfigSource::GroupPolicy)
            .is_none(),
        "the policy is gone: {:?}",
        lifted.sources
    );
    assert_eq!(
        lifted.effective(),
        Effective::Direct,
        "the per-user Direct baseline answered before the lift and still answers after it, \
         unchanged by design, and asserted so a lift that broke the read is not read as \
         a lift that worked"
    );
    assert!(
        !watcher
            .health()
            .is_degraded(proxy_watch::ProxyConfigSource::GroupPolicy),
        "the deletion must not retire the group policy route: {:?}",
        watcher.health()
    );

    policy.write_manual_baseline();
    let reapplied = expect_config(&mut watcher, Duration::from_secs(2));
    assert!(
        reapplied
            .source(proxy_watch::ProxyConfigSource::GroupPolicy)
            .is_some(),
        "a policy re-applied after a lift must still be detected: {:?}",
        reapplied.sources
    );
}

#[test]
#[ignore = "rewrites this machine's real Internet Settings"]
fn health_reports_every_route_live_on_a_normal_machine() {
    let guard = RegistryGuard::acquire();
    guard.write_direct_baseline();

    let watcher = ProxyWatcher::new().expect("watcher");
    let health = watcher.health();

    assert!(
        health.is_fully_live(),
        "a freshly constructed watcher on a machine with no group policy applied and \
         full registry access must report every route live: {health:?}"
    );
    assert_eq!(
        health.poll_interval, None,
        "no poll interval was configured: {health:?}"
    );

    let state = watcher.state();
    assert_eq!(
        format!("{watcher:?}"),
        format!(
            "ProxyWatcher {{ current: {:?}, health: {:?}, .. }}",
            state.config.effective(),
            state.health
        )
    );
}

fn process_handle_count() -> u32 {
    let mut count = 0u32;
    // SAFETY: `GetCurrentProcess` returns a pseudo handle valid in the calling process, and
    // `count` is a valid out-parameter.
    unsafe {
        GetProcessHandleCount(GetCurrentProcess(), &raw mut count).expect("GetProcessHandleCount");
    }
    count
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Absent,
    Dword(u32),
    Sz(String),
    Raw(REG_VALUE_TYPE, Vec<u8>),
}

#[derive(Debug)]
struct Settings(HKEY);

impl Settings {
    fn open() -> Self {
        let path = wide(INTERNET_SETTINGS);
        let mut key = HKEY::default();
        // SAFETY: `path` is a NUL terminated UTF-16 buffer alive across the call and
        // `key` is a valid out-parameter.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(path.as_ptr()),
                None,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                &raw mut key,
            )
        };
        assert_eq!(status.0, 0, "opening {INTERNET_SETTINGS} for writing");
        Self(key)
    }

    fn read(&self, name: &str) -> Value {
        let name_w = wide(name);
        let mut kind = REG_VALUE_TYPE::default();
        let mut len = 0u32;
        // SAFETY: a null data pointer asks for the required size; all other pointers
        // are valid out-parameters.
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                PCWSTR(name_w.as_ptr()),
                None,
                Some(&raw mut kind),
                None,
                Some(&raw mut len),
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Value::Absent;
        }
        assert_eq!(status.0, 0, "sizing {name}");

        let mut data = vec![0u8; len as usize];
        // SAFETY: `data` has `len` writable bytes.
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                PCWSTR(name_w.as_ptr()),
                None,
                Some(&raw mut kind),
                Some(data.as_mut_ptr()),
                Some(&raw mut len),
            )
        };
        assert_eq!(status.0, 0, "reading {name}");
        data.truncate(len as usize);

        let modelled = if kind == REG_DWORD && data.len() == 4 {
            Some(Value::Dword(u32::from_le_bytes([
                data[0], data[1], data[2], data[3],
            ])))
        } else if kind == REG_SZ {
            let units: Vec<u16> = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .take_while(|unit| *unit != 0)
                .collect();
            let text = String::from_utf16_lossy(&units);
            let written: Vec<u8> = wide(&text)
                .iter()
                .flat_map(|unit| unit.to_le_bytes())
                .collect();
            (written == data).then_some(Value::Sz(text))
        } else {
            None
        };
        modelled.unwrap_or(Value::Raw(kind, data))
    }

    fn write(&self, name: &str, value: &Value) {
        let status = self.try_write(name, value);
        assert!(
            status.0 == 0 || (matches!(value, Value::Absent) && status.0 == 2),
            "writing {name}: error {}",
            status.0
        );
    }

    fn try_write(&self, name: &str, value: &Value) -> WIN32_ERROR {
        let name_w = wide(name);
        match value {
            Value::Absent => {
                // SAFETY: `name_w` is a NUL terminated UTF-16 buffer alive across the
                // call; deleting an absent value is reported, not undefined.
                unsafe { RegDeleteValueW(self.0, PCWSTR(name_w.as_ptr())) }
            }
            Value::Dword(number) => {
                let bytes = number.to_le_bytes();
                // SAFETY: as above; `bytes` is a live 4 byte buffer.
                unsafe {
                    RegSetValueExW(
                        self.0,
                        PCWSTR(name_w.as_ptr()),
                        None,
                        REG_DWORD,
                        Some(&bytes),
                    )
                }
            }
            Value::Sz(text) => {
                let text_w = wide(text);
                // SAFETY: `text_w` is a live UTF-16 buffer; the byte slice below covers
                // exactly its bytes, including the NUL terminator.
                let bytes = unsafe {
                    std::slice::from_raw_parts(text_w.as_ptr().cast::<u8>(), text_w.len() * 2)
                };
                // SAFETY: as above.
                unsafe {
                    RegSetValueExW(self.0, PCWSTR(name_w.as_ptr()), None, REG_SZ, Some(bytes))
                }
            }
            Value::Raw(kind, bytes) => {
                // SAFETY: `name_w` and `bytes` are both alive across the call.
                unsafe { RegSetValueExW(self.0, PCWSTR(name_w.as_ptr()), None, *kind, Some(bytes)) }
            }
        }
    }
}

impl Drop for Settings {
    fn drop(&mut self) {
        // SAFETY: the handle came from `RegOpenKeyExW` or `RegCreateKeyExW` and is owned by
        // `self` alone.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

#[derive(Debug)]
struct Connections {
    key: HKEY,
    created: bool,
}

impl Connections {
    fn open() -> Self {
        let path = wide(CONNECTIONS);
        let mut key = HKEY::default();
        let mut disposition = REG_CREATE_KEY_DISPOSITION::default();
        // SAFETY: `path` is a NUL terminated UTF-16 buffer alive across the call;
        // `key` and `disposition` are valid out-parameters. `Connections` is an
        // ordinary HKCU subkey, so creating it needs no special access or attributes.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(path.as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                None,
                &raw mut key,
                Some(&raw mut disposition),
            )
        };
        assert_eq!(status.0, 0, "opening/creating {CONNECTIONS}");
        Self {
            key,
            created: disposition == REG_CREATED_NEW_KEY,
        }
    }

    fn read_binary(&self, name: &str) -> Option<Vec<u8>> {
        let name_w = wide(name);
        let mut kind = REG_VALUE_TYPE::default();
        let mut len = 0u32;
        // SAFETY: a null data pointer asks for the required size; all other pointers
        // are valid out-parameters.
        let status = unsafe {
            RegQueryValueExW(
                self.key,
                PCWSTR(name_w.as_ptr()),
                None,
                Some(&raw mut kind),
                None,
                Some(&raw mut len),
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return None;
        }
        assert_eq!(status.0, 0, "sizing {name}");

        let mut data = vec![0u8; len as usize];
        // SAFETY: `data` has `len` writable bytes.
        let status = unsafe {
            RegQueryValueExW(
                self.key,
                PCWSTR(name_w.as_ptr()),
                None,
                Some(&raw mut kind),
                Some(data.as_mut_ptr()),
                Some(&raw mut len),
            )
        };
        assert_eq!(status.0, 0, "reading {name}");
        data.truncate(len as usize);
        assert_eq!(
            kind, REG_BINARY,
            "{name} is not REG_BINARY, so it cannot be restored"
        );
        Some(data)
    }

    fn write_binary(&self, name: &str, value: Option<&[u8]>) {
        let status = self.try_write_binary(name, value);
        assert!(
            status.0 == 0 || (value.is_none() && status.0 == 2),
            "writing {name}: error {}",
            status.0
        );
    }

    fn try_write_binary(&self, name: &str, value: Option<&[u8]>) -> WIN32_ERROR {
        let name_w = wide(name);
        match value {
            None => {
                // SAFETY: `name_w` is a NUL terminated UTF-16 buffer alive across the
                // call; deleting an absent value is reported, not undefined.
                unsafe { RegDeleteValueW(self.key, PCWSTR(name_w.as_ptr())) }
            }
            Some(bytes) => {
                // SAFETY: `name_w` and `bytes` are both alive across the call.
                unsafe {
                    RegSetValueExW(
                        self.key,
                        PCWSTR(name_w.as_ptr()),
                        None,
                        REG_BINARY,
                        Some(bytes),
                    )
                }
            }
        }
    }
}

impl Drop for Connections {
    fn drop(&mut self) {
        // SAFETY: the handle came from `RegCreateKeyExW` and is owned by `self`.
        unsafe {
            let _ = RegCloseKey(self.key);
        }
    }
}

fn minimal_direct_connection_settings() -> Vec<u8> {
    let mut blob = Vec::with_capacity(24);
    blob.extend_from_slice(&70u32.to_le_bytes());
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&PROXY_TYPE_DIRECT.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob
}

static REGISTRY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[derive(Debug)]
struct RegistryGuard {
    settings: Settings,
    saved: Vec<(&'static str, Value)>,
    connections: Connections,
    connections_saved: Vec<(&'static str, Option<Vec<u8>>)>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl RegistryGuard {
    fn acquire() -> Self {
        let _lock = REGISTRY_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let settings = Settings::open();
        let saved = MANAGED_VALUES
            .iter()
            .map(|name| (*name, settings.read(name)))
            .collect();

        let connections = Connections::open();
        let connections_saved = CONNECTION_SETTINGS_VALUES
            .iter()
            .map(|name| (*name, connections.read_binary(name)))
            .collect();

        let guard = Self {
            settings,
            saved,
            connections,
            connections_saved,
            _lock,
        };
        guard.force_wpad_auto_detect_off();
        guard
    }

    fn force_wpad_auto_detect_off(&self) {
        for name in CONNECTION_SETTINGS_VALUES {
            let flags_range = CONNECTION_FLAGS_OFFSET..CONNECTION_FLAGS_OFFSET + 4;
            let patched = match self.connections.read_binary(name) {
                Some(mut bytes) if bytes.len() >= flags_range.end => {
                    let flags = u32::from_le_bytes(
                        bytes[flags_range.clone()].try_into().expect("4 byte slice"),
                    );
                    assert!(
                        flags & PROXY_TYPE_DIRECT != 0 && flags & !PROXY_TYPE_KNOWN_BITS == 0,
                        "{name} does not look like INTERNET_PER_CONN_FLAGS at offset \
                         {CONNECTION_FLAGS_OFFSET}: got {flags:#010x}, which has bits \
                         outside {PROXY_TYPE_KNOWN_BITS:#x} or lacks PROXY_TYPE_DIRECT. \
                         The blob layout this fixture patches may have changed; see the \
                         doc on `force_wpad_auto_detect_off`"
                    );
                    bytes[flags_range]
                        .copy_from_slice(&(flags & !PROXY_TYPE_AUTO_DETECT).to_le_bytes());
                    bytes
                }
                _ => minimal_direct_connection_settings(),
            };
            self.connections.write_binary(name, Some(&patched));
        }
        settle();
    }

    fn write_direct_baseline(&self) {
        self.settings.write("AutoDetect", &Value::Absent);
        self.settings.write("AutoConfigURL", &Value::Absent);
        self.settings.write("ProxyServer", &Value::Absent);
        self.settings.write("ProxyOverride", &Value::Absent);
        self.settings.write("ProxyEnable", &Value::Dword(0));
        settle();
    }

    fn write_manual_baseline(&self) {
        self.settings.write("AutoDetect", &Value::Absent);
        self.settings.write("AutoConfigURL", &Value::Absent);
        self.settings
            .write("ProxyServer", &Value::Sz(TEST_PROXY.to_owned()));
        self.settings
            .write("ProxyOverride", &Value::Sz("<local>".to_owned()));
        self.settings.write("ProxyEnable", &Value::Dword(1));
        settle();
    }
}

impl Drop for RegistryGuard {
    fn drop(&mut self) {
        let mut failed = Vec::new();
        for (name, value) in &self.saved {
            let status = self.settings.try_write(name, value);
            if status.0 != 0 && !(matches!(value, Value::Absent) && status.0 == 2) {
                failed.push((*name, status.0));
            }
        }
        for (name, bytes) in &self.connections_saved {
            let status = self.connections.try_write_binary(name, bytes.as_deref());
            if status.0 != 0 && !(bytes.is_none() && status.0 == 2) {
                failed.push((*name, status.0));
            }
        }
        if self.connections.created {
            let path = wide(CONNECTIONS);
            // SAFETY: `path` is a NUL terminated UTF-16 buffer alive across the call.
            // `Connections` holds no subkeys of its own, only the values restored
            // above, so a plain delete (not `RegDeleteTreeW`) is enough; deleting a key
            // this guard itself just created cannot race a real policy the way the
            // HKLM group policy cleanup below has to guard against.
            unsafe {
                let _ = RegDeleteKeyExW(HKEY_CURRENT_USER, PCWSTR(path.as_ptr()), 0, None);
            }
        }
        if !failed.is_empty() {
            let report =
                format!("restoring these registry values failed (name, error): {failed:?}");
            if std::thread::panicking() {
                eprintln!("{report}");
            } else {
                panic!("{report}");
            }
        }
    }
}

struct PolicyKeyGuard {
    created_root: &'static str,
}

impl PolicyKeyGuard {
    fn prepare() -> Option<Self> {
        let leaf = *GROUP_POLICY_ANCESTORS.first().expect("non-empty");
        if hklm_key_exists(leaf) {
            eprintln!(
                "SKIPPED: a group policy Internet Settings key already exists on this \
                 machine; refusing to touch a real policy"
            );
            return None;
        }

        let created_root = GROUP_POLICY_ANCESTORS
            .iter()
            .rev()
            .copied()
            .find(|path| !hklm_key_exists(path))
            .expect("the leaf is confirmed absent above, so at least it is missing");

        if !try_create_hklm_key(created_root) {
            support::skip_or_fail(
                "cannot write HKLM\\Software\\Policies\\... (requires an elevated \
                 process; see this test's doc comment to run it for real)",
            );
            return None;
        }
        Some(Self { created_root })
    }

    fn write_manual_baseline(&self) {
        let leaf = *GROUP_POLICY_ANCESTORS.first().expect("non-empty");
        let handle = create_hklm_key(leaf);
        let settings = Settings(handle);
        settings.write("AutoDetect", &Value::Absent);
        settings.write("AutoConfigURL", &Value::Absent);
        settings.write("ProxyServer", &Value::Sz(TEST_PROXY.to_owned()));
        settings.write("ProxyOverride", &Value::Sz("<local>".to_owned()));
        settings.write("ProxyEnable", &Value::Dword(1));
        settle();
    }
}

impl Drop for PolicyKeyGuard {
    fn drop(&mut self) {
        delete_hklm_key_tree(self.created_root);
    }
}

fn hklm_key_exists(path: &str) -> bool {
    let path_w = wide(path);
    let mut key = HKEY::default();
    // SAFETY: `path_w` is a NUL terminated UTF-16 buffer alive across the call and
    // `key` is a valid out-parameter.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(path_w.as_ptr()),
            None,
            KEY_QUERY_VALUE,
            &raw mut key,
        )
    };
    if status.0 != 0 {
        return false;
    }
    // SAFETY: `key` was just opened above and is closed exactly once here.
    unsafe {
        let _ = RegCloseKey(key);
    }
    true
}

fn try_create_hklm_key(path: &str) -> bool {
    let path_w = wide(path);
    let mut key = HKEY::default();
    // SAFETY: `path_w` is a NUL terminated UTF-16 buffer alive across the call,
    // `key` is a valid out-parameter, and every other argument is `None`/default.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(path_w.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            None,
            &raw mut key,
            None,
        )
    };
    if status == ERROR_ACCESS_DENIED {
        return false;
    }
    assert_eq!(status.0, 0, "creating HKLM\\{path}: error {}", status.0);
    // SAFETY: `key` was just created/opened above and is closed exactly once here.
    unsafe {
        let _ = RegCloseKey(key);
    }
    true
}

fn create_hklm_key(path: &str) -> HKEY {
    let path_w = wide(path);
    let mut key = HKEY::default();
    // SAFETY: as `try_create_hklm_key` above.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(path_w.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            None,
            &raw mut key,
            None,
        )
    };
    assert_eq!(status.0, 0, "creating HKLM\\{path}: error {}", status.0);
    key
}

fn delete_hklm_key_tree(path: &str) {
    let path_w = wide(path);
    // SAFETY: `path_w` is a NUL terminated UTF-16 buffer alive across both calls.
    unsafe {
        let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(path_w.as_ptr()));
        let _ = RegDeleteKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(path_w.as_ptr()), 0, None);
    }
}

fn settle() {
    std::thread::sleep(Duration::from_millis(150));
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}
