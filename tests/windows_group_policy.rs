#![cfg(windows)]

use proxy_watch::{PacSource, ProxyConfigSource, ProxyStore, ProxyWatcher, Scheme};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_CREATE_SUB_KEY, KEY_QUERY_VALUE,
    KEY_SET_VALUE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW,
    RegDeleteKeyExW, RegDeleteTreeW, RegOverridePredefKey, RegSetValueExW,
};
use windows::core::PCWSTR;

const SHADOW_ROOT: &str = r"Software\proxy-watch-test-shadow-hklm";

const POLICY_INTERNET_SETTINGS: &str =
    r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";

const POLICY_PROXY: &str = "policy.invalid:9999";

const MALFORMED_PAC_URL: &str = "not a url";

#[test]
#[ignore = "redirects this process's HKEY_LOCAL_MACHINE"]
fn a_policy_proxy_is_reported_and_the_per_user_store_still_answers() {
    let unshadowed = proxy_watch::read().expect("reading this machine's own configuration");
    assert!(
        unshadowed.source(ProxyConfigSource::GroupPolicy).is_none(),
        "this machine has a real proxy group policy, so the shadow below would not be the \
         only thing this test measures: {:?}",
        unshadowed.sources
    );

    let shadow = Shadow::install(&[
        ("ProxyEnable", Value::Dword(1)),
        ("ProxyServer", Value::Sz(POLICY_PROXY)),
    ]);

    let config = proxy_watch::read().expect("reading through the shadowed HKLM");
    let policy = config
        .source(ProxyConfigSource::GroupPolicy)
        .unwrap_or_else(|| {
            panic!(
                "the shadowed policy key must be read at all, or nothing below is measured: \
                 {:?}",
                config.sources
            )
        });
    assert_eq!(
        policy
            .effective()
            .manual()
            .and_then(|manual| manual.entry_for(Scheme::Http)?.endpoint())
            .map(proxy_watch::ProxyEndpoint::authority)
            .as_deref(),
        Some(POLICY_PROXY),
        "the entry must carry the value written to the shadow, or the read reached some \
         other key: {policy:?}"
    );

    assert_ne!(
        config.effective(),
        policy.effective(),
        "a proxy under HKLM group policy must not become the effective configuration: \
         Windows does not read those values itself, so routing through one would send this \
         process somewhere nothing else on the machine goes ({:?})",
        config.sources
    );
    assert_eq!(
        config.effective(),
        unshadowed.effective(),
        "and what answers instead is the per-user store, unchanged by the policy: {:?}",
        config.sources
    );

    drop(shadow);

    let restored = proxy_watch::read().expect("reading after the override was lifted");
    assert!(
        restored.source(ProxyConfigSource::GroupPolicy).is_none(),
        "the override must be gone by the end of the test: {:?}",
        restored.sources
    );
}

#[test]
#[ignore = "redirects this process's HKEY_LOCAL_MACHINE"]
fn a_policy_url_that_does_not_parse_is_reported_as_unusable() {
    let unshadowed = proxy_watch::read().expect("reading this machine's own configuration");
    assert!(
        unshadowed.source(ProxyConfigSource::GroupPolicy).is_none(),
        "this machine has a real proxy group policy: {:?}",
        unshadowed.sources
    );
    assert!(
        unshadowed.unreadable.is_empty(),
        "this machine already fails to read one of its own sources, so the list below \
         would not be this test's doing: {:?}",
        unshadowed.unreadable
    );

    let shadow = Shadow::install(&[("AutoConfigURL", Value::Sz(MALFORMED_PAC_URL))]);
    let config =
        proxy_watch::read().expect("a policy URL that does not parse must not fail the read");
    drop(shadow);

    let policy = config
        .source(ProxyConfigSource::GroupPolicy)
        .unwrap_or_else(|| panic!("the policy key is reported: {:?}", config.sources));
    assert!(
        matches!(policy.settings.pac, Some(PacSource::Unusable(_))),
        "{policy:?}"
    );
    assert!(
        config.unreadable.is_empty(),
        "the policy key was read, so no store is listed as unread: {:?}",
        config.unreadable
    );
    assert_eq!(
        config.effective(),
        unshadowed.effective(),
        "the per-user store answers exactly as it did before: {:?}",
        config.sources
    );
}

#[test]
#[ignore = "redirects this process's HKEY_LOCAL_MACHINE"]
fn a_watcher_whose_secondary_routes_could_not_be_armed_reports_them_degraded() {
    let healthy = ProxyWatcher::new().expect("watching this machine");
    assert!(
        healthy.health().is_fully_live(),
        "this machine cannot arm one of its own routes, so the shadow is not what the \
         assertion below would be measuring: {:?}",
        healthy.health()
    );
    drop(healthy);

    let shadow = Shadow::install(&[]);
    let watcher = ProxyWatcher::new().expect("HKCU is untouched, so the watcher still builds");
    let health = watcher.health();
    drop(watcher);
    drop(shadow);

    assert_eq!(
        health.degraded,
        vec![ProxyStore::GroupPolicy, ProxyStore::WinHttpDefault],
        "the routes that could not be armed: {health:?}"
    );
    assert!(
        health.has_live_notifications,
        "the HKCU route is untouched and still delivers: {health:?}"
    );
    assert!(
        !health.is_fully_live(),
        "a caller reading this to decide whether it needs a poll interval must be told \
         that it does: {health:?}"
    );
}

enum Value<'a> {
    Dword(u32),
    Sz(&'a str),
}

struct Shadow(HKEY);

impl Shadow {
    fn install(values: &[(&str, Value<'_>)]) -> Self {
        let root = create_key(HKEY_CURRENT_USER, SHADOW_ROOT);
        if !values.is_empty() {
            let policy = create_key(
                HKEY_CURRENT_USER,
                &format!(r"{SHADOW_ROOT}\{POLICY_INTERNET_SETTINGS}"),
            );
            for (name, value) in values {
                match value {
                    Value::Dword(number) => write_dword(policy, name, *number),
                    Value::Sz(text) => write_sz(policy, name, text),
                }
            }
            // SAFETY: `policy` came from `create_key` and is not used again.
            unsafe {
                let _ = RegCloseKey(policy);
            }
        }

        // SAFETY: `root` is a live key handle, and the returned guard's `Drop` lifts the
        // override before it closes `root`.
        let status = unsafe { RegOverridePredefKey(HKEY_LOCAL_MACHINE, Some(root)) };
        assert_eq!(
            status.0, 0,
            "redirecting HKEY_LOCAL_MACHINE failed: error {}",
            status.0
        );
        Self(root)
    }
}

impl Drop for Shadow {
    fn drop(&mut self) {
        // SAFETY: `None` restores the predefined key; the handle is this guard's own.
        unsafe {
            let _ = RegOverridePredefKey(HKEY_LOCAL_MACHINE, None);
            let _ = RegCloseKey(self.0);
        }
        let path = wide(SHADOW_ROOT);
        // SAFETY: `path` is a NUL terminated UTF-16 buffer alive across both calls.
        unsafe {
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(path.as_ptr()));
            let _ = RegDeleteKeyExW(HKEY_CURRENT_USER, PCWSTR(path.as_ptr()), 0, None);
        }
    }
}

fn create_key(parent: HKEY, path: &str) -> HKEY {
    let path_w = wide(path);
    let mut key = HKEY::default();
    // SAFETY: `path_w` outlives the call and `key` is a live out-parameter.
    let status = unsafe {
        RegCreateKeyExW(
            parent,
            PCWSTR(path_w.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_CREATE_SUB_KEY,
            None,
            &raw mut key,
            None,
        )
    };
    assert_eq!(status.0, 0, "creating {path}: error {}", status.0);
    key
}

fn write_dword(key: HKEY, name: &str, value: u32) {
    let name_w = wide(name);
    // SAFETY: `name_w` outlives the call and the byte slice is a live `u32`.
    let status = unsafe {
        RegSetValueExW(
            key,
            PCWSTR(name_w.as_ptr()),
            None,
            REG_DWORD,
            Some(&value.to_ne_bytes()),
        )
    };
    assert_eq!(status.0, 0, "writing {name}: error {}", status.0);
}

fn write_sz(key: HKEY, name: &str, value: &str) {
    let name_w = wide(name);
    let value_w = wide(value);
    // SAFETY: `value_w` owns `len * 2` initialised bytes, `u8` needs no alignment, and
    // `value_w` outlives `bytes`.
    let bytes: &[u8] =
        unsafe { std::slice::from_raw_parts(value_w.as_ptr().cast::<u8>(), value_w.len() * 2) };
    // SAFETY: both buffers outlive the call.
    let status = unsafe { RegSetValueExW(key, PCWSTR(name_w.as_ptr()), None, REG_SZ, Some(bytes)) };
    assert_eq!(status.0, 0, "writing {name}: error {}", status.0);
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}
