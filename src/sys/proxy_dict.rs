#![cfg_attr(not(any(target_os = "macos", target_os = "ios")), allow(dead_code))]

use std::collections::HashMap;
use std::fmt;

use url::Url;

use crate::auth::ProxyAuth;
use crate::bypass::{BypassDialect, BypassRules, ImplicitBypass};
use crate::config::{ProxyConfig, ProxyConfigSource};
use crate::diagnostic::{RejectedValue, RejectionKind, RejectionSource};
use crate::endpoint::{ProxyEntry, Scheme};
use crate::error::Error;
use crate::settings::{ManualProxy, PacSource, ProxySettings, SourceRecord};
use crate::util::redact_offending_token;

const AUTO_DISCOVERY_ENABLE: &str = "ProxyAutoDiscoveryEnable";
const AUTO_CONFIG_ENABLE: &str = "ProxyAutoConfigEnable";
const AUTO_CONFIG_URL: &str = "ProxyAutoConfigURLString";
const AUTO_CONFIG_JAVASCRIPT: &str = "ProxyAutoConfigJavaScript";
const EXCEPTIONS_LIST: &str = "ExceptionsList";
const EXCLUDE_SIMPLE_HOSTNAMES: &str = "ExcludeSimpleHostnames";

struct SchemeKeys {
    scheme: Scheme,
    enable: &'static str,
    host: &'static str,
    port: &'static str,
    user: &'static str,
    default_port: u16,
}

const SCHEMES: [SchemeKeys; 3] = [
    SchemeKeys {
        scheme: Scheme::Http,
        enable: "HTTPEnable",
        host: "HTTPProxy",
        port: "HTTPPort",
        user: "HTTPUser",
        default_port: 80,
    },
    SchemeKeys {
        scheme: Scheme::Https,
        enable: "HTTPSEnable",
        host: "HTTPSProxy",
        port: "HTTPSPort",
        user: "HTTPSUser",
        default_port: 443,
    },
    SchemeKeys {
        scheme: Scheme::Socks,
        enable: "SOCKSEnable",
        host: "SOCKSProxy",
        port: "SOCKSPort",
        user: "SOCKSUser",
        default_port: 1080,
    },
];

struct RemovedKeys {
    enable: &'static str,
    host: &'static str,
    port: &'static str,
    kind: RejectionKind,
}

const REMOVED: [RemovedKeys; 3] = [
    RemovedKeys {
        enable: "FTPEnable",
        host: "FTPProxy",
        port: "FTPPort",
        kind: RejectionKind::UnsupportedMapping,
    },
    RemovedKeys {
        enable: "GopherEnable",
        host: "GopherProxy",
        port: "GopherPort",
        kind: RejectionKind::UnknownProxyScheme,
    },
    RemovedKeys {
        enable: "RTSPEnable",
        host: "RTSPProxy",
        port: "RTSPPort",
        kind: RejectionKind::UnknownProxyScheme,
    },
];

const UNREADABLE: &str = "<unreadable value>";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DictValue {
    Number(i64),
    Boolean(bool),
    Text(String),
    List {
        items: Vec<String>,
        unreadable: usize,
    },
    Unreadable,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct ProxyDict {
    entries: HashMap<String, DictValue>,
}

pub(super) fn is_known_key(key: &str) -> bool {
    const SINGLES: [&str; 6] = [
        AUTO_DISCOVERY_ENABLE,
        AUTO_CONFIG_ENABLE,
        AUTO_CONFIG_URL,
        AUTO_CONFIG_JAVASCRIPT,
        EXCEPTIONS_LIST,
        EXCLUDE_SIMPLE_HOSTNAMES,
    ];
    SINGLES.contains(&key)
        || SCHEMES
            .iter()
            .any(|keys| [keys.enable, keys.host, keys.port, keys.user].contains(&key))
        || REMOVED
            .iter()
            .any(|keys| [keys.enable, keys.host].contains(&key))
}

impl fmt::Debug for ProxyDict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut keys: Vec<&str> = self.entries.keys().map(String::as_str).collect();
        keys.sort_unstable();

        let mut map = f.debug_map();
        for key in keys {
            let value = &self.entries[key];
            match (key, value) {
                (AUTO_CONFIG_JAVASCRIPT, DictValue::Text(script)) => map.entry(
                    &key,
                    &format_args!(
                        "<{} bytes, fnv1a {:016x}>",
                        script.len(),
                        crate::util::fnv1a(script.as_bytes())
                    ),
                ),
                (AUTO_CONFIG_URL, DictValue::Text(url)) => {
                    map.entry(&key, &format_args!("{}", redact_offending_token(url)))
                }
                (AUTO_CONFIG_JAVASCRIPT | AUTO_CONFIG_URL, _) => {
                    map.entry(&key, &format_args!("<unmodelled type, withheld>"))
                }
                (_, DictValue::Unreadable) => map.entry(&key, &format_args!("{UNREADABLE}")),
                (_, DictValue::Text(text)) if !is_known_key(key) => {
                    map.entry(&key, &format_args!("<{} bytes, key not read>", text.len()))
                }
                (_, DictValue::List { items, .. }) if !is_known_key(key) => map.entry(
                    &key,
                    &format_args!("<{} strings, key not read>", items.len()),
                ),
                (_, DictValue::Number(_) | DictValue::Boolean(_)) if !is_known_key(key) => {
                    map.entry(&key, &format_args!("<number, key not read>"))
                }
                (_, DictValue::Text(text)) => {
                    map.entry(&key, &format_args!("{}", redact_offending_token(text)))
                }
                (_, DictValue::List { items, .. }) => map.entry(
                    &key,
                    &items
                        .iter()
                        .map(|item| redact_offending_token(item))
                        .collect::<Vec<_>>(),
                ),
                (_, DictValue::Number(number)) => map.entry(&key, number),
                (_, DictValue::Boolean(flag)) => map.entry(&key, flag),
            };
        }
        map.finish()
    }
}

impl ProxyDict {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn insert(&mut self, key: impl Into<String>, value: DictValue) {
        self.entries.insert(key.into(), value);
    }

    fn flag(&self, key: &str) -> Option<bool> {
        match self.entries.get(key)? {
            DictValue::Number(value) => Some(*value != 0),
            _ => None,
        }
    }

    fn text(&self, key: &str) -> Option<&str> {
        match self.entries.get(key)? {
            DictValue::Text(text) => Some(text.trim()).filter(|text| !text.is_empty()),
            _ => None,
        }
    }

    fn raw_text(&self, key: &str) -> Option<&str> {
        match self.entries.get(key)? {
            DictValue::Text(text) => Some(text.as_str()).filter(|text| !text.trim().is_empty()),
            _ => None,
        }
    }

    fn text_is_unusable(&self, key: &str) -> Option<String> {
        match self.entries.get(key)? {
            DictValue::Text(_) => None,
            value => Some(describe(value)),
        }
    }

    fn port(&self, key: &str) -> Option<u16> {
        match self.entries.get(key)? {
            DictValue::Number(value) => u16::try_from(*value).ok().filter(|port| *port != 0),
            _ => None,
        }
    }

    fn port_is_unusable(&self, key: &str) -> Option<String> {
        let value = self.entries.get(key)?;
        if self.port(key).is_some() {
            return None;
        }
        match value {
            DictValue::Number(0) => None,
            value => Some(describe(value)),
        }
    }

    fn list(&self, key: &str) -> Option<(&[String], usize)> {
        match self.entries.get(key)? {
            DictValue::List { items, unreadable } => Some((items.as_slice(), *unreadable)),
            _ => None,
        }
    }

    fn list_is_unusable(&self, key: &str) -> Option<String> {
        match self.entries.get(key)? {
            DictValue::List { .. } => None,
            DictValue::Text(text) => Some(text.trim().to_owned()).filter(|text| !text.is_empty()),
            value => Some(describe(value)),
        }
    }
}

fn describe(value: &DictValue) -> String {
    match value {
        DictValue::Number(value) => value.to_string(),
        DictValue::Boolean(flag) => flag.to_string(),
        DictValue::Text(text) => text.trim().to_owned(),
        DictValue::List { items, .. } => format!("<{} strings>", items.len()),
        DictValue::Unreadable => UNREADABLE.to_owned(),
    }
}

impl FromIterator<(String, DictValue)> for ProxyDict {
    fn from_iter<I: IntoIterator<Item = (String, DictValue)>>(iter: I) -> Self {
        Self {
            entries: iter.into_iter().collect(),
        }
    }
}

pub(crate) fn record_from_dict(source: ProxyConfigSource, dict: &ProxyDict) -> SourceRecord {
    let (dict, normalized) = normalize(dict);
    let dict = &dict;
    let mut rejected = Vec::new();

    let auto_detect = dict.flag(AUTO_DISCOVERY_ENABLE) == Some(true);
    let reads_pac = !auto_detect || source == ProxyConfigSource::SystemConfigurationSetup;

    let mut pac = None;
    let mut unusable_pac = None;
    if reads_pac && dict.flag(AUTO_CONFIG_ENABLE) == Some(true) {
        if let Some(script) = dict.raw_text(AUTO_CONFIG_JAVASCRIPT) {
            pac = Some(PacSource::Inline(script.to_owned()));
        } else if let Some(DictValue::Text(url)) = dict
            .entries
            .get(AUTO_CONFIG_URL)
            .filter(|value| matches!(value, DictValue::Text(text) if !text.is_empty()))
        {
            match Url::parse(url.trim()) {
                Ok(parsed) => pac = Some(PacSource::Url(parsed)),
                #[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
                Err(error) => {
                    crate::trace::warning!(
                        error = %error,
                        "ProxyAutoConfigURLString does not parse; every request fails to resolve"
                    );
                    let cause = RejectedValue::new(
                        RejectionKind::InvalidProxyEndpoint,
                        RejectionSource::SystemConfiguration(AUTO_CONFIG_URL.to_owned()),
                        url,
                    );
                    pac = Some(PacSource::Unusable(cause.clone()));
                    unusable_pac = Some(cause);
                }
            }
        } else {
            let first = rejected.len();
            record_unreadable_text(dict, AUTO_CONFIG_JAVASCRIPT, None, &mut rejected);
            record_unreadable_text(dict, AUTO_CONFIG_URL, None, &mut rejected);
            if let Some(cause) = rejected.get(first) {
                pac = Some(PacSource::Unusable(cause.clone()));
            }
        }
    }

    let mut dropped = Vec::new();
    let manual = manual_from_dict(dict, &mut dropped);
    rejected.extend(dropped);
    if let Some(cause) = unusable_pac {
        rejected.insert(0, cause);
    }
    rejected.extend(normalized);
    let settings = ProxySettings {
        auto_detect: auto_detect && pac.is_none(),
        pac,
        manual,
    };
    SourceRecord::new(source, settings).with_rejected(rejected)
}

fn manual_from_dict(dict: &ProxyDict, rejected: &mut Vec<RejectedValue>) -> Option<ManualProxy> {
    let mut per_scheme = HashMap::new();
    let mut any_enabled = false;
    for keys in &SCHEMES {
        let attributed_scheme = crate::parse::scope_of_a_drop(keys.scheme);
        let Some(enabled) = dict.flag(keys.enable) else {
            continue;
        };
        let host = if enabled { dict.text(keys.host) } else { None };
        let Some(host) = host else {
            if enabled && record_unreadable_text(dict, keys.host, Some(attributed_scheme), rejected)
            {
                continue;
            }
            if enabled && let Some(DictValue::Text(blank)) = dict.entries.get(keys.host) {
                crate::trace::warning!(key = keys.host, "<Scheme>Proxy host is only spaces");
                rejected.push(
                    RejectedValue::new(
                        RejectionKind::InvalidProxyEndpoint,
                        RejectionSource::SystemConfiguration(keys.host.to_owned()),
                        blank,
                    )
                    .for_scheme(Some(attributed_scheme)),
                );
                continue;
            }
            continue;
        };

        let mut endpoint =
            match crate::parse::parse_stored_slot(host, keys.scheme, keys.default_port) {
                Ok(endpoint) => endpoint,
                #[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
                Err(err) => {
                    crate::trace::warning!(
                        error = %crate::trace::SafeError(&err),
                        "<Scheme>Proxy host does not parse"
                    );
                    rejected.push(
                        RejectedValue::new(
                            RejectionKind::InvalidProxyEndpoint,
                            RejectionSource::SystemConfiguration(keys.host.to_owned()),
                            host,
                        )
                        .for_scheme(Some(attributed_scheme)),
                    );
                    continue;
                }
            };
        if let Some(port) = dict.port(keys.port) {
            endpoint.port = port;
        } else if let Some(value) = dict.port_is_unusable(keys.port) {
            crate::trace::warning!(key = keys.port, "<Scheme>Proxy port is not a port");
            rejected.push(
                RejectedValue::new(
                    RejectionKind::InvalidProxyEndpoint,
                    RejectionSource::SystemConfiguration(keys.port.to_owned()),
                    &value,
                )
                .for_scheme(Some(attributed_scheme)),
            );
            continue;
        }
        if let Some(user) = dict.text(keys.user) {
            endpoint = endpoint.with_auth(ProxyAuth::from_username(user).password_in_keychain());
        } else if dict.text_is_unusable(keys.user).is_some() {
            warn_unusable_username(keys.user);
        }
        per_scheme.insert(keys.scheme, ProxyEntry::Use(endpoint));
        any_enabled = true;
    }

    crate::parse::apply_socks_catch_all(&mut per_scheme);

    if !any_enabled && rejected.is_empty() {
        return None;
    }
    Some(ManualProxy::with_drops(
        per_scheme,
        bypass_from_dict(dict),
        rejected,
    ))
}

fn normalize(dict: &ProxyDict) -> (ProxyDict, Vec<RejectedValue>) {
    let mut dict = dict.clone();
    let mut dropped = Vec::new();
    for keys in &REMOVED {
        let enabled = dict.entries.get(keys.enable).and_then(int_of);
        if enabled.is_some_and(|enabled| enabled != 0)
            && let Some(host) = dict.text(keys.host)
        {
            crate::trace::warning!(
                key = keys.enable,
                "skipping an enabled proxy whose keys configd removes"
            );
            dropped.push(RejectedValue::new(
                keys.kind,
                RejectionSource::SystemConfiguration(keys.host.to_owned()),
                host,
            ));
        }
        for key in [keys.enable, keys.host, keys.port] {
            dict.entries.remove(key);
        }
    }
    for keys in &SCHEMES {
        if matches!(
            switch_off_cause(&dict, keys.enable, Some(keys.host), Some(keys.port)),
            Some(Some((key, _))) if key != keys.enable
        ) {
            continue;
        }
        validate_switch(
            &mut dict,
            keys.enable,
            Some(keys.host),
            Some(keys.port),
            &mut dropped,
        );
    }
    if dict.entries.contains_key(AUTO_CONFIG_URL) {
        validate_switch(
            &mut dict,
            AUTO_CONFIG_ENABLE,
            Some(AUTO_CONFIG_URL),
            None,
            &mut dropped,
        );
        dict.entries.remove(AUTO_CONFIG_JAVASCRIPT);
    } else {
        validate_switch(
            &mut dict,
            AUTO_CONFIG_ENABLE,
            Some(AUTO_CONFIG_JAVASCRIPT),
            None,
            &mut dropped,
        );
    }
    validate_switch(&mut dict, AUTO_DISCOVERY_ENABLE, None, None, &mut dropped);
    (dict, dropped)
}

fn int_of(value: &DictValue) -> Option<i64> {
    match value {
        DictValue::Number(value) => i32::try_from(*value).ok().map(i64::from),
        _ => None,
    }
}

fn validate_switch(
    dict: &mut ProxyDict,
    enable: &str,
    host: Option<&str>,
    port: Option<&str>,
    dropped: &mut Vec<RejectedValue>,
) {
    let Some(cause) = switch_off_cause(dict, enable, host, port) else {
        return;
    };
    if let Some((key, kind)) = cause {
        let value = describe(&dict.entries[key]);
        crate::trace::warning!(
            key,
            "configd turns this proxy setting off: a value has a type or range it does not accept"
        );
        dropped.push(RejectedValue::new(
            kind,
            RejectionSource::SystemConfiguration(key.to_owned()),
            &value,
        ));
    }
    dict.insert(enable, DictValue::Number(0));
    for key in [host, port].into_iter().flatten() {
        dict.entries.remove(key);
    }
}

fn switch_off_cause<'k>(
    dict: &ProxyDict,
    enable: &'k str,
    host: Option<&'k str>,
    port: Option<&'k str>,
) -> Option<Option<(&'k str, RejectionKind)>> {
    let enabled = match dict.entries.get(enable) {
        None => 0,
        Some(value) => match int_of(value) {
            Some(enabled) => enabled,
            None if reads_as_off(value) => return Some(None),
            None => return Some(Some((enable, RejectionKind::UnsupportedMapping))),
        },
    };
    if enabled == 0 {
        let governs_a_value = [host, port]
            .into_iter()
            .flatten()
            .any(|key| dict.entries.contains_key(key));
        return governs_a_value.then_some(None);
    }
    if let Some(host) = host {
        match dict.entries.get(host)? {
            DictValue::Text(text) if !text.is_empty() => {}
            DictValue::Unreadable => {}
            DictValue::Text(_) => return Some(None),
            DictValue::Number(_) | DictValue::Boolean(_) | DictValue::List { .. } => {
                return Some(Some((host, RejectionKind::UnsupportedMapping)));
            }
        }
    }
    if let Some(port) = port {
        match dict.entries.get(port) {
            None => {}
            Some(DictValue::Number(value))
                if i32::try_from(*value).is_ok_and(|port| port <= i32::from(u16::MAX)) => {}
            Some(_) => return Some(Some((port, RejectionKind::InvalidProxyEndpoint))),
        }
    }
    None
}

fn reads_as_off(value: &DictValue) -> bool {
    match value {
        DictValue::Boolean(flag) => !flag,
        DictValue::Text(text) => text.trim().parse::<i64>() == Ok(0),
        _ => false,
    }
}

fn record_unreadable_text(
    dict: &ProxyDict,
    key: &str,
    scheme: Option<Scheme>,
    rejected: &mut Vec<RejectedValue>,
) -> bool {
    let Some(value) = dict.text_is_unusable(key) else {
        return false;
    };
    crate::trace::warning!(key, "value is not a string");
    rejected.push(
        RejectedValue::new(
            RejectionKind::UnsupportedMapping,
            RejectionSource::SystemConfiguration(key.to_owned()),
            &value,
        )
        .for_scheme(scheme),
    );
    true
}

#[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
fn warn_unusable_username(key: &str) {
    crate::trace::warning!(key, "ignoring a username key that is not a string");
}

#[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
fn warn_unusable_exceptions_list(key: &str) {
    crate::trace::warning!(key, "ignoring a bypass list that is not an array");
}

#[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
fn warn_dropped_exceptions_list(key: &str) {
    crate::trace::warning!(
        key,
        "ignoring the whole bypass list: an element is empty or not a string, and macOS \
         drops such a list before CFNetwork reads it"
    );
}

fn bypass_from_dict(dict: &ProxyDict) -> BypassRules {
    let mut rules = BypassRules::for_dialect(BypassDialect::MacOs);
    let list = dict.list(EXCEPTIONS_LIST);
    let list_is_dropped = list
        .is_some_and(|(items, unreadable)| unreadable > 0 || items.iter().any(String::is_empty));
    let has_bypass_key = list.is_some_and(|(items, _)| !items.is_empty() && !list_is_dropped)
        || simple_hostnames_switch_is_set(dict);
    if !has_bypass_key {
        rules.implicit = ImplicitBypass::Empty;
    }
    if let Some(value) = dict.list_is_unusable(EXCEPTIONS_LIST) {
        warn_unusable_exceptions_list(EXCEPTIONS_LIST);
        rules.rejected.push(RejectedValue::new(
            RejectionKind::UnsupportedMapping,
            RejectionSource::SystemConfiguration(EXCEPTIONS_LIST.to_owned()),
            &value,
        ));
    }
    let (entries, unreadable) = list.unwrap_or((&[], 0));
    if list_is_dropped {
        warn_dropped_exceptions_list(EXCEPTIONS_LIST);
        for _ in entries.iter().filter(|entry| entry.is_empty()) {
            rules.rejected.push(RejectedValue::new(
                RejectionKind::UnsupportedMapping,
                RejectionSource::SystemConfiguration(EXCEPTIONS_LIST.to_owned()),
                "",
            ));
        }
    } else {
        for entry in entries {
            rules.push_entry_in(entry, BypassDialect::MacOs.rules());
        }
        rules.dedup_patterns();
    }
    for _ in 0..unreadable {
        rules.rejected.push(RejectedValue::new(
            RejectionKind::UnsupportedMapping,
            RejectionSource::SystemConfiguration(EXCEPTIONS_LIST.to_owned()),
            UNREADABLE,
        ));
    }
    rules.exclude_simple_hostnames = simple_hostnames_switch_is_set(dict);
    rules
}

fn simple_hostnames_switch_is_set(dict: &ProxyDict) -> bool {
    dict.entries.contains_key(EXCLUDE_SIMPLE_HOSTNAMES)
}

#[cfg_attr(all(target_os = "ios", not(test)), expect(dead_code))]
pub(crate) fn merge_setup_and_state(
    setup: Result<Option<SourceRecord>, Error>,
    state: Option<SourceRecord>,
) -> Result<ProxyConfig, Error> {
    let mut unreadable = Vec::new();
    let setup = match setup {
        Ok(setup) => setup,
        #[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
        Err(error) if state.is_some() => {
            crate::trace::warning!(
                error = %crate::trace::SafeError(&error),
                "the Setup: proxies scope could not be read; reporting the State: scope \
                 alone, which is the one in effect"
            );
            unreadable.push(ProxyConfigSource::SystemConfigurationSetup);
            None
        }
        Err(error) => return Err(error),
    };

    let sources = state.into_iter().chain(setup).collect();
    Ok(ProxyConfig::from_records(sources).with_unreadable(unreadable))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::PasswordState;
    use crate::endpoint::{ProxyEndpoint, ProxyScheme};
    use crate::settings::{Effective, ManualProxy, PacSource};

    fn read(dict: &ProxyDict) -> SourceRecord {
        record_from_dict(ProxyConfigSource::SystemConfigurationState, dict)
    }

    fn manual(record: &SourceRecord) -> &ManualProxy {
        record.settings.manual.as_ref().expect("static proxies")
    }

    fn endpoint(record: &SourceRecord, scheme: Scheme) -> Option<&ProxyEndpoint> {
        record.effective().manual()?.entry_for(scheme)?.endpoint()
    }

    fn entry(record: &SourceRecord, scheme: Scheme) -> Option<&ProxyEntry> {
        record.effective().manual()?.entry_for(scheme)
    }

    #[test]
    fn debug_masks_credentials_and_scripts_in_every_shape() {
        const SECRET: &str = "s3cr3t-hunter2-do-not-print";
        let url = format!("https://alice:{SECRET}@wpad.corp:8080/proxy.pac");
        let script =
            format!("function FindProxyForURL(u, h) {{ return \"PROXY alice:{SECRET}@p\"; }}");
        let list = |item: String| DictValue::List {
            items: vec![item],
            unreadable: 0,
        };
        type Case<'a> = (Vec<(&'a str, DictValue)>, &'a [&'a str]);
        let cases: [Case; 4] = [
            (
                vec![
                    ("ProxyAutoConfigURLString", DictValue::Text(url.clone())),
                    ("ProxyAutoConfigJavaScript", DictValue::Text(script.clone())),
                ],
                &["wpad.corp", "***", "fnv1a"],
            ),
            (
                vec![(
                    "ProxyAutoConfigURLString",
                    DictValue::Text(format!("http://alice:my {SECRET}@wpad.corp:8080/proxy.pac")),
                )],
                &["http://***@wpad.corp:8080/proxy.pac"],
            ),
            (
                vec![
                    (
                        "HTTPProxy",
                        DictValue::Text(format!("alice:{SECRET}@proxy.corp:8080")),
                    ),
                    (
                        "ExceptionsList",
                        DictValue::List {
                            items: vec!["example.com".to_owned(), format!("[bob:{SECRET}]")],
                            unreadable: 0,
                        },
                    ),
                ],
                &["proxy.corp", "***", "example.com", "withheld"],
            ),
            (
                vec![
                    ("ProxyAutoConfigURLString", list(url)),
                    ("ProxyAutoConfigJavaScript", list(script)),
                ],
                &["withheld"],
            ),
        ];
        for (entries, keeps) in cases {
            let mut dict = ProxyDict::new();
            for (key, value) in entries {
                dict.insert(key, value);
            }
            let rendered = format!("{dict:?}");
            assert!(!rendered.contains(SECRET), "{rendered}");
            for kept in keeps {
                assert!(rendered.contains(kept), "{kept:?} is gone: {rendered}");
            }
        }
    }

    macro_rules! dict {
        ($($key:literal => $value:expr),* $(,)?) => {{
            #[allow(unused_mut)]
            let mut dict = ProxyDict::new();
            $(dict.insert($key, $value.into_dict_value());)*
            dict
        }};
    }

    trait IntoDictValue {
        fn into_dict_value(self) -> DictValue;
    }
    impl IntoDictValue for &str {
        fn into_dict_value(self) -> DictValue {
            DictValue::Text(self.to_owned())
        }
    }
    impl IntoDictValue for i64 {
        fn into_dict_value(self) -> DictValue {
            DictValue::Number(self)
        }
    }
    impl IntoDictValue for &[&str] {
        fn into_dict_value(self) -> DictValue {
            DictValue::List {
                items: self.iter().map(|s| (*s).to_owned()).collect(),
                unreadable: 0,
            }
        }
    }

    #[test]
    fn debug_never_prints_an_unvetted_value() {
        const SECRET: &str = "hunter2";

        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "HTTPPort" => 8080i64,
            "HTTPUser" => "alice",
            "HTTPProxyPassword" => SECRET,
            "SomeFutureList" => &[SECRET][..],
            "GopherPort" => 7070i64,
            "ProxyAutoConfigURLString" => "http://alice:hunter2@wpad.corp/proxy.pac",
            "ProxyAutoConfigJavaScript" => "function FindProxyForURL(u, h) { return 'DIRECT'; }",
        };

        let rendered = format!("{dict:?}");
        assert!(
            !rendered.contains(SECRET),
            "an unread key's value reached Debug: {rendered}"
        );
        assert!(
            !rendered.contains("7070"),
            "an unread key's number reached Debug: {rendered}"
        );
        assert!(rendered.contains("proxy.corp"), "{rendered}");
        assert!(rendered.contains("alice"), "{rendered}");
        assert!(rendered.contains("wpad.corp"), "{rendered}");
        assert!(rendered.contains("fnv1a"), "{rendered}");
        assert!(
            !rendered.contains("FindProxyForURL"),
            "the inline PAC body reached Debug: {rendered}"
        );
    }

    #[test]
    fn a_sensitive_key_is_reduced_even_when_its_value_is_the_wrong_type() {
        const SECRET: &str = "hunter2";
        let carrier = format!("http://alice:{SECRET}@wpad.corp/proxy.pac");

        for key in [AUTO_CONFIG_JAVASCRIPT, AUTO_CONFIG_URL] {
            let mut dict = ProxyDict::new();
            dict.insert(
                key,
                DictValue::List {
                    items: vec![carrier.clone()],
                    unreadable: 0,
                },
            );
            let rendered = format!("{dict:?}");
            assert!(
                !rendered.contains(SECRET),
                "{key} as a list reached Debug: {rendered}"
            );
            assert!(rendered.contains(key), "the key itself is not the secret");

            let mut dict = ProxyDict::new();
            dict.insert(key, DictValue::Number(7070));
            let rendered = format!("{dict:?}");
            assert!(!rendered.contains("7070"), "{rendered}");
        }

        let mut dict = ProxyDict::new();
        dict.insert(AUTO_CONFIG_URL, DictValue::Text(carrier.clone()));
        dict.insert(
            "SomeFutureList",
            DictValue::List {
                items: vec![carrier.clone()],
                unreadable: 0,
            },
        );
        let rendered = format!("{dict:?}");
        assert!(!rendered.contains(SECRET), "{rendered}");
        assert!(rendered.contains("wpad.corp/proxy.pac"), "{rendered}");
        assert!(rendered.contains("1 strings, key not read"), "{rendered}");
    }

    #[test]
    fn an_empty_dictionary_is_direct() {
        assert_eq!(read(&ProxyDict::new()).effective(), Effective::Direct);
    }

    #[test]
    fn all_enable_keys_zero_is_direct() {
        let dict = dict! {
            "HTTPEnable" => 0i64,
            "HTTPSEnable" => 0i64,
            "FTPEnable" => 0i64,
            "SOCKSEnable" => 0i64,
            "ProxyAutoConfigEnable" => 0i64,
            "ProxyAutoDiscoveryEnable" => 0i64,
        };
        assert_eq!(read(&dict).effective(), Effective::Direct);
    }

    #[test]
    fn an_enabled_proxy_this_crate_cannot_route_through_is_still_recorded() {
        let dict = dict! {
            "GopherEnable" => 1i64,
            "GopherProxy" => "gopher.corp",
            "GopherPort" => 7070i64,
        };
        let record = read(&dict);

        let rejected = record.rejected();
        assert_eq!(rejected.len(), 1, "{rejected:?}");
        assert_eq!(rejected[0].kind(), RejectionKind::UnknownProxyScheme);
        assert_eq!(
            *rejected[0].source(),
            RejectionSource::SystemConfiguration("GopherProxy".to_owned())
        );
        assert_eq!(rejected[0].redacted_input(), "gopher.corp");
        for scheme in Scheme::ALL {
            assert!(endpoint(&record, scheme).is_none(), "{scheme:?}");
        }
    }

    #[test]
    fn a_family_this_crate_cannot_route_through_takes_no_answer_away() {
        let mut unreadable_host = dict! { "GopherEnable" => 1i64 };
        unreadable_host.insert("GopherProxy", DictValue::Unreadable);

        for (dict, records) in [
            (
                dict! { "GopherEnable" => 1i64, "GopherProxy" => "gopher.corp" },
                1,
            ),
            (
                ProxyDict::from_iter([("GopherEnable".to_owned(), DictValue::Unreadable)]),
                0,
            ),
            (unreadable_host, 0),
            (dict! { "GopherEnable" => 1i64, "GopherProxy" => 70i64 }, 0),
        ] {
            let record = read(&dict);
            let rejected = record.rejected();
            assert_eq!(rejected.len(), records, "{dict:?}: {rejected:?}");
            assert!(
                rejected
                    .iter()
                    .all(|value| value.affected_scheme().is_none()),
                "{rejected:?}"
            );

            #[cfg(feature = "resolve")]
            {
                let config = crate::ProxyConfig::from_records(vec![record.clone()]);
                let url = url::Url::parse("http://intranet.corp/x").unwrap();
                assert_eq!(
                    crate::resolve(&config, &url).unwrap(),
                    vec![crate::ProxyStep::Direct],
                    "{rejected:?}"
                );
            }
        }
    }

    #[test]
    fn a_list_where_configd_reads_a_host_is_quoted_by_its_shape() {
        let listed = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => &["proxy.corp", "other.corp"][..],
        };
        let record = record_from_dict(ProxyConfigSource::SystemConfigurationState, &listed);
        assert_eq!(record.rejected().len(), 1, "{:?}", record.rejected());
        assert_eq!(record.rejected()[0].redacted_input(), "<2 strings>");
        assert_eq!(record.rejected()[0].affected_scheme(), Some(Scheme::Http));
        assert!(
            matches!(entry(&record, Scheme::Http), Some(ProxyEntry::Unusable(_))),
            "{record:?}"
        );
    }

    #[test]
    fn a_value_lost_at_the_core_foundation_boundary_is_recorded_under_every_reader() {
        for (key, kind, scheme) in [
            ("HTTPEnable", RejectionKind::UnsupportedMapping, None),
            (
                "HTTPProxy",
                RejectionKind::UnsupportedMapping,
                Some(Scheme::Http),
            ),
            (
                "HTTPPort",
                RejectionKind::InvalidProxyEndpoint,
                Some(Scheme::Http),
            ),
            (AUTO_CONFIG_ENABLE, RejectionKind::UnsupportedMapping, None),
        ] {
            let mut dict = dict! { "HTTPEnable" => 1, "HTTPProxy" => "proxy.corp" };
            dict.insert(key, DictValue::Unreadable);

            let record = read(&dict);
            let rejected = record.rejected();
            assert_eq!(rejected.len(), 1, "{key}: {rejected:?}");
            assert_eq!(
                *rejected[0].source(),
                RejectionSource::SystemConfiguration(key.to_owned())
            );
            assert_eq!(rejected[0].kind(), kind, "{key}");
            assert_eq!(rejected[0].affected_scheme(), scheme, "{key}");
            assert_eq!(rejected[0].redacted_input(), UNREADABLE, "{key}");
        }

        let mut dict = dict! { "HTTPEnable" => 1, "HTTPProxy" => "proxy.corp" };
        dict.insert("HTTPPort", DictValue::Unreadable);
        let record = read(&dict);
        assert!(
            matches!(entry(&record, Scheme::Http), Some(ProxyEntry::Unusable(_))),
            "{record:?}"
        );

        let mut dict = dict! { "HTTPEnable" => 1, "HTTPProxy" => "proxy.corp" };
        dict.insert(EXCEPTIONS_LIST, DictValue::Unreadable);
        let record = read(&dict);
        let rejected = &manual(&record).bypass.rejected;
        assert_eq!(rejected.len(), 1, "{rejected:?}");
        assert_eq!(
            *rejected[0].source(),
            RejectionSource::SystemConfiguration(EXCEPTIONS_LIST.to_owned())
        );
        assert_eq!(rejected[0].redacted_input(), UNREADABLE);
    }

    #[test]
    fn a_bypass_list_with_a_blank_or_unreadable_element_is_dropped_whole() {
        for (items, unreadable, expected) in [
            (vec!["*.internal", ""], 0, vec![""]),
            (vec!["*.internal"], 2, vec![UNREADABLE, UNREADABLE]),
        ] {
            let mut dict = dict! { "HTTPEnable" => 1, "HTTPProxy" => "proxy.corp" };
            dict.insert(
                EXCEPTIONS_LIST,
                DictValue::List {
                    items: items.iter().map(|item| (*item).to_owned()).collect(),
                    unreadable,
                },
            );

            let record = read(&dict);
            let rules = &manual(&record).bypass;
            for host in ["db.internal", "127.0.0.1", "localhost"] {
                assert!(!rules.matches_authority(host), "{host}: {rules:?}");
            }
            let inputs: Vec<_> = rules
                .rejected
                .iter()
                .map(RejectedValue::redacted_input)
                .collect();
            assert_eq!(inputs, expected, "{:?}", rules.rejected);
            for record in &rules.rejected {
                assert_eq!(
                    *record.source(),
                    RejectionSource::SystemConfiguration(EXCEPTIONS_LIST.to_owned())
                );
                assert_eq!(record.kind(), RejectionKind::UnsupportedMapping);
            }
        }
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn a_drop_under_one_scheme_takes_no_other_schemes_answer() {
        let mut unreadable_host = dict! { "HTTPSEnable" => 1i64 };
        unreadable_host.insert("HTTPSProxy", DictValue::Unreadable);
        let cases = [
            (unreadable_host, Scheme::Https, "https"),
            (
                dict! {
                    "HTTPSEnable" => 1i64,
                    "HTTPSProxy" => "secure.corp",
                    "HTTPSPort" => -1i64,
                },
                Scheme::Https,
                "https",
            ),
        ];
        for (dict, scheme, dropped) in cases {
            let config = crate::ProxyConfig::from_records(vec![read(&dict)]);
            let url = url::Url::parse(&format!("{dropped}://intranet.corp/x")).unwrap();
            let err = crate::resolve(&config, &url).unwrap_err();
            assert!(
                matches!(&err, crate::Error::ProxyEntryUnusable { scheme: got, .. }
                    if *got == scheme),
                "{dropped}: {err:?}"
            );

            let other = url::Url::parse("http://intranet.corp/x").unwrap();
            assert_eq!(
                crate::resolve(&config, &other).unwrap(),
                vec![crate::ProxyStep::Direct],
                "{dropped} took http's answer away too"
            );
        }
    }

    fn assert_direct_and_unrecorded(dict: &ProxyDict) {
        let record = read(dict);
        assert_eq!(record.effective(), Effective::Direct, "{record:?}");
        assert_eq!(record.rejected_all().count(), 0, "{record:?}");
    }

    #[test]
    fn a_switched_off_host_is_not_recorded() {
        assert_direct_and_unrecorded(&dict! {
            "HTTPEnable" => 0i64,
            "HTTPProxy" => 8080i64,
        });
    }

    #[test]
    fn a_switched_off_scheme_is_direct_here_and_on_windows() {
        let dict = dict! {
            "HTTPEnable" => 0i64,
            "HTTPProxy" => "proxy.corp",
        };
        let mac = read(&dict);
        let windows = crate::parse::windows_manual(ProxyConfigSource::Registry, "http=", "");

        assert!(mac.effective().is_direct(), "{mac:?}");
        assert!(windows.effective().is_direct(), "{windows:?}");

        #[cfg(feature = "resolve")]
        {
            let url = url::Url::parse("http://example.net/").unwrap();
            for record in [mac, windows] {
                let config = ProxyConfig::from_records(vec![record]);
                assert_eq!(
                    crate::resolve::resolve(&config, &url).unwrap(),
                    vec![crate::resolve::ProxyStep::Direct]
                );
            }
        }
    }

    #[test]
    fn a_flag_that_is_absent_or_readable_is_not_recorded() {
        assert_direct_and_unrecorded(&dict! { "HTTPProxy" => "proxy.corp" });
        assert_direct_and_unrecorded(&dict! {
            "HTTPEnable" => "0",
            "HTTPProxy" => "proxy.corp",
        });
    }

    #[test]
    fn an_unroutable_proxy_that_is_off_or_hostless_is_not_recorded() {
        assert_direct_and_unrecorded(&dict! {
            "RTSPEnable" => 0i64,
            "RTSPProxy" => "stream.corp",
        });
        assert_direct_and_unrecorded(&dict! { "RTSPEnable" => 1i64 });
    }

    #[test]
    fn http_enable_with_host_and_port_is_manual() {
        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "HTTPPort" => 8080i64,
        };
        let record = read(&dict);
        let http = endpoint(&record, Scheme::Http).expect("http endpoint");
        assert_eq!(http.authority(), "proxy.corp:8080");
        assert_eq!(http.scheme, ProxyScheme::Http);
        assert!(endpoint(&record, Scheme::Ftp).is_none());
    }

    #[test]
    fn a_missing_port_falls_back_to_the_scheme_default() {
        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "HTTPSEnable" => 1i64,
            "HTTPSProxy" => "secure.corp",
            "SOCKSEnable" => 1i64,
            "SOCKSProxy" => "socks.corp",
        };
        let record = read(&dict);
        assert_eq!(endpoint(&record, Scheme::Http).unwrap().port, 80);
        assert_eq!(endpoint(&record, Scheme::Https).unwrap().port, 443);
        let socks = endpoint(&record, Scheme::Socks).unwrap();
        assert_eq!(socks.port, 1080);
        assert_eq!(socks.scheme, ProxyScheme::Socks5h);
    }

    #[test]
    fn a_zero_port_is_treated_as_unset() {
        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "HTTPPort" => 0i64,
            "HTTPSEnable" => 1i64,
            "HTTPSProxy" => "secure.corp",
            "HTTPSPort" => 0i64,
        };
        let record = read(&dict);
        assert_eq!(endpoint(&record, Scheme::Http).unwrap().port, 80);
        assert_eq!(endpoint(&record, Scheme::Https).unwrap().port, 443);
        assert!(dict.port_is_unusable("HTTPPort").is_none());
        assert!(dict.port_is_unusable("HTTPSPort").is_none());
    }

    #[test]
    fn a_negative_port_drops_the_scheme_and_is_recorded() {
        {
            let value = -1i64;
            let dict = dict! {
                "HTTPEnable" => 1i64,
                "HTTPProxy" => "proxy.corp",
                "HTTPPort" => value,
            };
            let record = read(&dict);
            assert!(
                matches!(entry(&record, Scheme::Http), Some(ProxyEntry::Unusable(_))),
                "{value}"
            );
            assert_eq!(
                dict.port_is_unusable("HTTPPort").as_deref(),
                Some(value.to_string().as_str()),
                "{value}"
            );

            let rejected = record.rejected();
            assert_eq!(rejected.len(), 1, "{rejected:?}");
            assert_eq!(rejected[0].kind(), RejectionKind::InvalidProxyEndpoint);
            assert_eq!(
                *rejected[0].source(),
                RejectionSource::SystemConfiguration("HTTPPort".to_owned())
            );
            assert_eq!(rejected[0].affected_scheme(), Some(Scheme::Http), "{value}");
        }
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn an_unusable_port_under_an_enabled_scheme_is_reported_rather_than_resolved_direct() {
        for (prefix, port) in [("HTTP", -1i64), ("HTTP", 65536), ("SOCKS", 65536)] {
            let mut dict = ProxyDict::default();
            dict.insert(format!("{prefix}Enable"), DictValue::Number(1));
            dict.insert(format!("{prefix}Proxy"), "proxy.corp".into_dict_value());
            dict.insert(format!("{prefix}Port"), DictValue::Number(port));
            let config = crate::ProxyConfig::from_records(vec![read(&dict)]);
            let url = url::Url::parse("http://intranet.corp/x").unwrap();
            let err = crate::resolve(&config, &url).unwrap_err();
            assert!(
                matches!(&err, crate::Error::ProxyEntryUnusable { .. }),
                "{prefix}Port = {port}: {err:?}"
            );
        }
    }

    #[test]
    fn an_enabled_scheme_without_a_host_has_no_entry() {
        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPSEnable" => 1i64,
            "HTTPSProxy" => "secure.corp",
        };
        let record = read(&dict);
        assert!(entry(&record, Scheme::Http).is_none());
        assert!(endpoint(&record, Scheme::Https).is_some());
    }

    #[test]
    fn a_socks_only_dictionary_routes_every_scheme_through_socks() {
        let dict = dict! {
            "HTTPEnable" => 0i64,
            "HTTPSEnable" => 0i64,
            "FTPEnable" => 0i64,
            "SOCKSEnable" => 1i64,
            "SOCKSProxy" => "socks.corp",
            "SOCKSPort" => 1080i64,
        };
        let record = read(&dict);
        for scheme in [
            Scheme::Http,
            Scheme::Https,
            Scheme::Ftp,
            Scheme::Socks,
            Scheme::All,
        ] {
            let endpoint = endpoint(&record, scheme)
                .unwrap_or_else(|| panic!("{scheme:?} must fall back to SOCKS"));
            assert_eq!(endpoint.authority(), "socks.corp:1080");
            assert_eq!(endpoint.scheme, ProxyScheme::Socks5h);
        }
    }

    #[test]
    fn an_explicit_socks_scheme_is_not_overwritten_by_the_default_hint() {
        let dict = dict! {
            "SOCKSEnable" => 1i64,
            "SOCKSProxy" => "socks4://socks.corp",
            "SOCKSPort" => 1080i64,
        };
        let record = read(&dict);
        let socks = endpoint(&record, Scheme::Socks).unwrap();
        assert_eq!(
            socks.scheme,
            ProxyScheme::Socks4,
            "an explicit scheme in SOCKSProxy must not be overwritten by the SOCKS5 default"
        );
    }

    #[test]
    fn a_socks5_scheme_in_the_host_key_has_the_proxy_look_the_name_up() {
        let dict = dict! {
            "SOCKSEnable" => 1i64,
            "SOCKSProxy" => "socks5://socks.corp",
            "SOCKSPort" => 1080i64,
        };
        let record = read(&dict);
        assert_eq!(
            endpoint(&record, Scheme::Socks).unwrap().scheme,
            ProxyScheme::Socks5h
        );
    }

    #[test]
    fn a_scheme_with_its_own_proxy_is_not_overwritten_by_socks() {
        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "HTTPPort" => 8080i64,
            "HTTPSEnable" => 0i64,
            "SOCKSEnable" => 1i64,
            "SOCKSProxy" => "socks.corp",
        };
        let record = read(&dict);
        assert_eq!(
            endpoint(&record, Scheme::Http).unwrap().authority(),
            "proxy.corp:8080",
            "an explicit HTTP proxy outranks the SOCKS fallback"
        );
        assert_eq!(
            endpoint(&record, Scheme::Https).unwrap().authority(),
            "socks.corp:1080",
            "HTTPS has none of its own, so the fallback covers it"
        );
    }

    #[test]
    fn a_malformed_socks_host_does_not_become_the_fallback() {
        let dict = dict! {
            "HTTPEnable" => 0i64,
            "SOCKSEnable" => 1i64,
            "SOCKSProxy" => "http://[not-an-address/",
        };
        let record = read(&dict);
        assert!(endpoint(&record, Scheme::Http).is_none());
        assert!(endpoint(&record, Scheme::Socks).is_none());
        assert!(
            !record.rejected().is_empty(),
            "the drop still has to be recorded"
        );
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn an_unusable_socks_endpoint_is_reported_for_a_scheme_it_would_have_covered() {
        let dict = dict! {
            "SOCKSEnable" => 1i64,
            "SOCKSProxy" => "http://[not-an-address/",
        };
        let config = crate::ProxyConfig::from_records(vec![read(&dict)]);
        let url = url::Url::parse("http://intranet.corp/x").unwrap();
        let err = crate::resolve(&config, &url).unwrap_err();
        assert!(
            matches!(&err, crate::Error::ProxyEntryUnusable { scheme, .. }
                if *scheme == Scheme::All),
            "{err:?}"
        );
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn an_off_switch_does_not_answer_direct_for_a_drop_that_would_have_covered_it() {
        let dict = dict! {
            "HTTPEnable" => 0i64,
            "SOCKSEnable" => 1i64,
            "SOCKSProxy" => "http://[not-an-address/",
        };
        let config = crate::ProxyConfig::from_records(vec![read(&dict)]);
        let url = url::Url::parse("http://intranet.corp/x").unwrap();
        let err = crate::resolve(&config, &url).unwrap_err();
        assert!(
            matches!(&err, crate::Error::ProxyEntryUnusable { scheme, .. }
                if *scheme == Scheme::All),
            "{err:?}"
        );
    }

    #[test]
    fn ipv6_hosts_are_bracketed_back() {
        let dict = dict! {
            "SOCKSEnable" => 1i64,
            "SOCKSProxy" => "::1",
            "SOCKSPort" => 1081i64,
        };
        let record = read(&dict);
        assert_eq!(
            endpoint(&record, Scheme::Socks).unwrap().authority(),
            "[::1]:1081"
        );
    }

    #[test]
    fn every_scheme_reads_its_own_port_and_user_key() {
        for (scheme, enable, host, port, user, dialled) in [
            (
                Scheme::Http,
                "HTTPEnable",
                "HTTPProxy",
                "HTTPPort",
                "HTTPUser",
                8080u16,
            ),
            (
                Scheme::Https,
                "HTTPSEnable",
                "HTTPSProxy",
                "HTTPSPort",
                "HTTPSUser",
                8443,
            ),
            (
                Scheme::Socks,
                "SOCKSEnable",
                "SOCKSProxy",
                "SOCKSPort",
                "SOCKSUser",
                1081,
            ),
        ] {
            let mut dict = ProxyDict::new();
            dict.insert(enable, DictValue::Number(1));
            dict.insert(host, DictValue::Text("proxy.corp".to_owned()));
            dict.insert(port, DictValue::Number(i64::from(dialled)));
            dict.insert(user, DictValue::Text("alice".to_owned()));

            let record = read(&dict);
            let endpoint = endpoint(&record, scheme)
                .unwrap_or_else(|| panic!("{scheme:?} must be configured"));
            assert_eq!(endpoint.port, dialled, "{scheme:?} read {port}");
            let auth = endpoint
                .auth
                .as_ref()
                .unwrap_or_else(|| panic!("{scheme:?} must read {user}"));
            assert_eq!(auth.username(), "alice", "{scheme:?}");
            assert!(!auth.has_password(), "{scheme:?}");
            assert_eq!(
                auth.password_state(),
                PasswordState::InKeychain,
                "{scheme:?}"
            );
        }
    }

    #[test]
    fn pac_url_becomes_pac() {
        let dict = dict! {
            "ProxyAutoConfigEnable" => 1i64,
            "ProxyAutoConfigURLString" => "http://wpad.corp/proxy.pac",
        };
        let record = read(&dict);
        match record.effective() {
            Effective::Pac(PacSource::Url(url)) => {
                assert_eq!(url.as_str(), "http://wpad.corp/proxy.pac")
            }
            other => panic!("expected Pac, got {other:?}"),
        }
    }

    #[test]
    fn an_inline_script_keeps_its_leading_whitespace() {
        let script = "  \n  function FindProxyForURL(u, h) { return \"DIRECT\"; }";
        let dict = dict! {
            "ProxyAutoConfigEnable" => 1i64,
            "ProxyAutoConfigJavaScript" => script,
        };
        match read(&dict).effective() {
            Effective::Pac(PacSource::Inline(got)) => assert_eq!(got, script),
            other => panic!("expected PacInline, got {other:?}"),
        }
    }

    #[test]
    fn a_drop_on_the_way_to_a_pac_answer_survives_it() {
        let cases = [
            (
                "url",
                dict! {
                    "ProxyAutoDiscoveryEnable" => "yes",
                    "ProxyAutoConfigEnable" => 1i64,
                    "ProxyAutoConfigURLString" => "http://wpad.corp/proxy.pac",
                },
            ),
            (
                "inline",
                dict! {
                    "ProxyAutoDiscoveryEnable" => "yes",
                    "ProxyAutoConfigEnable" => 1i64,
                    "ProxyAutoConfigJavaScript" => "function FindProxyForURL(u, h) { return \"DIRECT\"; }",
                },
            ),
        ];
        for (label, dict) in cases {
            let record = read(&dict);
            let rejected = record.rejected();
            assert_eq!(rejected.len(), 1, "{label}: {rejected:?}");
            assert_eq!(
                *rejected[0].source(),
                RejectionSource::SystemConfiguration(AUTO_DISCOVERY_ENABLE.to_owned()),
                "{label}"
            );
            assert_eq!(rejected[0].redacted_input(), "yes", "{label}");
        }
    }

    #[test]
    fn auto_discovery_wins_over_everything() {
        let dict = dict! {
            "ProxyAutoDiscoveryEnable" => 1i64,
            "ProxyAutoConfigEnable" => 1i64,
            "ProxyAutoConfigURLString" => "http://wpad.corp/proxy.pac",
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
        };
        assert_eq!(
            read(&dict).effective(),
            Effective::AutoDetect,
            "auto-discovery must win, exactly as it does on Windows"
        );
    }

    #[test]
    fn pac_enabled_but_empty_falls_through_to_the_manual_entries() {
        let dict = dict! {
            "ProxyAutoConfigEnable" => 1i64,
            "ProxyAutoConfigURLString" => "",
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "HTTPPort" => 3128i64,
        };
        let record = read(&dict);
        assert_eq!(
            endpoint(&record, Scheme::Http).unwrap().authority(),
            "proxy.corp:3128"
        );
    }

    #[test]
    fn the_pac_switch_alone_is_direct_because_no_pac_was_ever_named() {
        for dict in [
            dict! { "ProxyAutoConfigEnable" => 1i64 },
            dict! {
                "ProxyAutoConfigEnable" => 1i64,
                "ProxyAutoConfigURLString" => "",
                "ProxyAutoConfigJavaScript" => "   ",
            },
        ] {
            assert_eq!(read(&dict).effective(), Effective::Direct);
        }
    }

    #[test]
    fn a_malformed_pac_url_reads_as_a_record_naming_no_slot() {
        let dict = dict! {
            "ProxyAutoDiscoveryEnable" => "yes",
            "ProxyAutoConfigEnable" => 1i64,
            "ProxyAutoConfigURLString" => "not a url",
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
        };
        let record = read(&dict);
        assert!(endpoint(&record, Scheme::Http).is_none(), "{record:?}");
        let rejected = record.rejected();
        assert_eq!(rejected[0].kind(), RejectionKind::InvalidProxyEndpoint);
        assert_eq!(rejected[0].affected_scheme(), None);
        assert_eq!(
            rejected[0].source(),
            &RejectionSource::SystemConfiguration(AUTO_CONFIG_URL.to_owned())
        );
        assert_eq!(
            rejected[1].source(),
            &RejectionSource::SystemConfiguration(AUTO_DISCOVERY_ENABLE.to_owned())
        );
    }

    fn manual_http(record: &SourceRecord) -> Option<String> {
        match record
            .settings
            .manual
            .as_ref()?
            .per_scheme
            .get(&Scheme::Http)?
        {
            ProxyEntry::Use(endpoint) => Some(endpoint.authority()),
            _ => None,
        }
    }

    #[test]
    fn a_manual_proxy_beside_a_pac_url_stays_in_the_record() {
        let dict = dict! {
            "ProxyAutoConfigEnable" => 1i64,
            "ProxyAutoConfigURLString" => "http://wpad.corp/proxy.pac",
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "HTTPPort" => 3128i64,
        };
        let record = read(&dict);
        assert_eq!(
            record.settings.pac,
            Some(PacSource::Url(
                Url::parse("http://wpad.corp/proxy.pac").unwrap()
            ))
        );
        assert_eq!(manual_http(&record).as_deref(), Some("proxy.corp:3128"));
        assert!(matches!(
            record.effective(),
            Effective::Pac(PacSource::Url(_))
        ));
    }

    #[test]
    fn a_malformed_pac_url_fills_the_pac_slot_as_unusable() {
        let dict = dict! {
            "ProxyAutoConfigEnable" => 1i64,
            "ProxyAutoConfigURLString" => "not a url",
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
        };
        let record = read(&dict);
        match &record.settings.pac {
            Some(PacSource::Unusable(cause)) => {
                assert_eq!(cause.affected_scheme(), None);
                assert_eq!(
                    cause.source(),
                    &RejectionSource::SystemConfiguration(AUTO_CONFIG_URL.to_owned())
                );
                assert_eq!(record.rejected(), std::slice::from_ref(cause));
            }
            other => panic!("expected an unusable script, got {other:?}"),
        }
        assert_eq!(manual_http(&record).as_deref(), Some("proxy.corp:80"));
        let manual = record.settings.manual.as_ref().unwrap();
        assert_eq!(
            manual.per_scheme.keys().collect::<Vec<_>>(),
            [&Scheme::Http],
            "the script's record is not a static proxy: {manual:?}"
        );
    }

    #[test]
    fn a_pac_url_beside_discovery_is_used_in_the_setup_scope_only() {
        let dict = dict! {
            "ProxyAutoDiscoveryEnable" => 1i64,
            "ProxyAutoConfigEnable" => 1i64,
            "ProxyAutoConfigURLString" => "http://wpad.corp/proxy.pac",
        };
        let setup = record_from_dict(ProxyConfigSource::SystemConfigurationSetup, &dict);
        assert!(!setup.settings.auto_detect);
        assert!(matches!(
            setup.effective(),
            Effective::Pac(PacSource::Url(_))
        ));

        let state = record_from_dict(ProxyConfigSource::SystemConfigurationState, &dict);
        assert!(state.settings.auto_detect);
        assert_eq!(state.settings.pac, None);
        assert_eq!(state.effective(), Effective::AutoDetect);
    }

    #[test]
    fn a_malformed_pac_url_beside_discovery_in_setup_scope_is_unusable() {
        let dict = dict! {
            "ProxyAutoDiscoveryEnable" => 1i64,
            "ProxyAutoConfigEnable" => 1i64,
            "ProxyAutoConfigURLString" => "not a url",
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
        };
        let record = record_from_dict(ProxyConfigSource::SystemConfigurationSetup, &dict);
        assert!(!record.settings.auto_detect);
        match &record.settings.pac {
            Some(PacSource::Unusable(cause)) => {
                assert_eq!(cause.affected_scheme(), None);
                assert_eq!(
                    cause.source(),
                    &RejectionSource::SystemConfiguration(AUTO_CONFIG_URL.to_owned())
                );
            }
            other => panic!("expected an unusable script, got {other:?}"),
        }
        assert_ne!(record.effective(), Effective::AutoDetect);
        #[cfg(feature = "resolve")]
        {
            let config = crate::ProxyConfig::from_records(vec![record]);
            let url = url::Url::parse("http://intranet.corp/x").unwrap();
            assert!(matches!(
                crate::resolve(&config, &url),
                Err(crate::Error::PacUnusable { .. })
            ));
        }
    }

    #[test]
    fn an_unreadable_switch_beside_a_script_or_discovery_leaves_manual_alone() {
        let pac_url = dict! {
            "ProxyAutoConfigEnable" => 1i64,
            "ProxyAutoConfigURLString" => "http://wpad.corp/proxy.pac",
        };
        let pac_beside_static = dict! {
            "ProxyAutoConfigEnable" => 1i64,
            "ProxyAutoConfigURLString" => "http://wpad.corp/proxy.pac",
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "HTTPSEnable" => 0i64,
        };
        let discovery = dict! { "ProxyAutoDiscoveryEnable" => 1i64 };
        let cases = [
            (
                ProxyConfigSource::SystemConfigurationState,
                &pac_url,
                AUTO_DISCOVERY_ENABLE,
            ),
            (
                ProxyConfigSource::SystemConfigurationState,
                &pac_beside_static,
                AUTO_DISCOVERY_ENABLE,
            ),
            (
                ProxyConfigSource::SystemConfigurationSetup,
                &discovery,
                AUTO_CONFIG_ENABLE,
            ),
        ];
        for (source, readable, switch) in cases {
            let mut unreadable = readable.clone();
            unreadable.insert(switch, "yes".into_dict_value());
            let clean = record_from_dict(source, readable);
            let record = record_from_dict(source, &unreadable);
            assert_eq!(record.settings, clean.settings, "{switch}: {record:?}");
            assert_eq!(record.rejected().len(), 1, "{switch}: {record:?}");
            assert_eq!(
                record.rejected()[0].source(),
                &RejectionSource::SystemConfiguration(switch.to_owned())
            );
        }
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn a_malformed_pac_url_fails_every_resolve() {
        let dict = dict! {
            "ProxyAutoConfigEnable" => 1i64,
            "ProxyAutoConfigURLString" => "not a url",
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
        };
        let config = crate::ProxyConfig::from_records(vec![read(&dict)]);
        for u in [
            "http://example.net/",
            "https://example.net/",
            "http://localhost/",
        ] {
            let err = crate::resolve(&config, &Url::parse(u).unwrap()).unwrap_err();
            assert!(
                matches!(&err, crate::Error::PacUnusable { .. }),
                "{u}: {err:?}"
            );
        }
    }

    #[test]
    fn the_implicit_set_follows_the_presence_of_a_bypass_key() {
        let empty: &[&str] = &[];
        let blank: &[&str] = &[""];
        for (dict, expected) in [
            (
                dict! { "HTTPEnable" => 1i64, "HTTPProxy" => "proxy.corp" },
                ImplicitBypass::Empty,
            ),
            (
                dict! {
                    "HTTPEnable" => 1i64,
                    "HTTPProxy" => "proxy.corp",
                    "ExceptionsList" => empty,
                },
                ImplicitBypass::Empty,
            ),
            (
                dict! {
                    "HTTPEnable" => 1i64,
                    "HTTPProxy" => "proxy.corp",
                    "ExceptionsList" => blank,
                },
                ImplicitBypass::Empty,
            ),
            (
                dict! {
                    "HTTPEnable" => 1i64,
                    "HTTPProxy" => "proxy.corp",
                    "ExceptionsList" => blank,
                    "ExcludeSimpleHostnames" => 1i64,
                },
                ImplicitBypass::CfNetwork,
            ),
            (
                dict! {
                    "HTTPEnable" => 1i64,
                    "HTTPProxy" => "proxy.corp",
                    "ExcludeSimpleHostnames" => 1i64,
                },
                ImplicitBypass::CfNetwork,
            ),
            (
                dict! {
                    "HTTPEnable" => 1i64,
                    "HTTPProxy" => "proxy.corp",
                    "ExcludeSimpleHostnames" => 0i64,
                },
                ImplicitBypass::CfNetwork,
            ),
            (
                dict! {
                    "HTTPEnable" => 1i64,
                    "HTTPProxy" => "proxy.corp",
                    "ExcludeSimpleHostnames" => "0",
                },
                ImplicitBypass::CfNetwork,
            ),
        ] {
            let record = read(&dict);
            let bypass = &manual(&record).bypass;
            assert_eq!(bypass.implicit, expected, "{dict:?}");
            assert_eq!(
                bypass.matches_authority("127.0.0.1"),
                expected == ImplicitBypass::CfNetwork,
                "{dict:?}"
            );
        }
    }

    #[test]
    fn an_exception_sheds_a_root_dot_and_reads_a_mapped_destination_as_written() {
        let list: &[&str] = &["intra.example", "10.0.0.1", "dotted.example."];
        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "ExceptionsList" => list,
        };
        let record = read(&dict);
        let bypass = &manual(&record).bypass;
        assert!(bypass.matches_authority("intra.example"));
        assert!(bypass.matches_authority("intra.example."));
        assert!(bypass.matches_authority("10.0.0.1"));
        assert!(!bypass.matches_authority("[::ffff:10.0.0.1]"));
        assert!(bypass.matches_authority("dotted.example"));
        assert!(bypass.matches_authority("dotted.example."));
        assert!(bypass.rejected.is_empty(), "{:?}", bypass.rejected);
        assert!(bypass.matches_authority("localhost"));
        assert!(!bypass.matches_authority("localhost."));
    }

    #[test]
    fn exclude_simple_hostnames_bypasses_a_dotless_ipv6_literal() {
        let empty: &[&str] = &[];
        for (switch, simple) in [(1i64, true), (0i64, true)] {
            let dict = dict! {
                "HTTPEnable" => 1i64,
                "HTTPProxy" => "proxy.corp",
                "ExceptionsList" => empty,
                "ExcludeSimpleHostnames" => switch,
            };
            let record = read(&dict);
            let bypass = &manual(&record).bypass;
            for host in ["[fe80::1]", "[febf::1]", "[fec0::1]", "intranet"] {
                assert_eq!(bypass.matches_authority(host), simple, "{host} {dict:?}");
            }
            for host in ["[::ffff:127.0.0.1]", "127.0.0.2", "169.254.1.1"] {
                assert!(!bypass.matches_authority(host), "{host} {dict:?}");
            }
        }
    }

    #[test]
    fn a_non_decimal_ipv4_exception_is_refused() {
        let list: &[&str] = &[
            "012.1.2.3",
            "0xa.1.2.3",
            "10.66051",
            "10.1.2.03",
            "012.1.2.0/24",
            "010.1.2.0/24",
            "0xa.1.2.0/24",
            "10.1.2.4",
        ];
        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "ExceptionsList" => list,
        };
        let record = read(&dict);
        let bypass = &manual(&record).bypass;
        assert_eq!(bypass.patterns.len(), 1, "{bypass:?}");
        assert_eq!(bypass.rejected.len(), 7, "{bypass:?}");
        for dest in ["10.1.2.3", "10.1.2.5", "12.1.2.5"] {
            assert!(!bypass.matches_authority(dest), "{dest}: {bypass:?}");
        }
        assert!(bypass.matches_authority("10.1.2.4"));
    }

    #[test]
    fn exceptions_and_simple_hostnames_become_bypass_rules() {
        let list: &[&str] = &[
            "*.local",
            "169.254/16",
            "192.168.7/24",
            "example.com",
            "10.0.0.0/8",
        ];
        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "ExceptionsList" => list,
            "ExcludeSimpleHostnames" => 1i64,
        };
        let record = read(&dict);
        let bypass = &manual(&record).bypass;
        assert!(bypass.excludes_simple_hostnames());
        assert!(bypass.matches_authority("printer.local"));
        assert!(bypass.matches_authority("intranet"), "<local> equivalent");
        assert!(
            bypass.matches_authority("169.254.1.2"),
            "abbreviated CIDR, Apple's"
        );
        assert!(bypass.matches_authority("192.168.7.9"), "abbreviated CIDR");
        assert!(
            !bypass.matches_authority("192.168.8.9"),
            "and only that /24"
        );
        assert!(!bypass.matches_authority("169.0.0.254"), "Chromium");
        assert!(bypass.matches_authority("example.com"));
        assert!(!bypass.matches_authority("www.example.com"));
        assert!(bypass.matches_authority("10.1.2.3:443"));
        assert!(!bypass.matches_authority("example.net"));
    }

    #[test]
    fn an_exception_entry_macos_matches_nothing_with_is_recorded_rather_than_stored() {
        let list: &[&str] = &[
            "*",
            "*ample*",
            "cor*.example",
            "*.co*p.example",
            ".corp.*",
            "example.com:8080",
            "corp.*",
        ];
        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "ExceptionsList" => list,
        };
        let record = read(&dict);
        let bypass = &manual(&record).bypass;

        assert!(!bypass.matches_authority("anything.example"));
        assert!(!bypass.matches_authority("www.example.com"));
        assert!(!bypass.matches_authority("www.corp.example"));
        assert!(!bypass.matches_authority("example.com:8080"));

        assert!(bypass.matches_authority("corp.example"));
        assert!(!bypass.matches_authority("corp"));

        assert_eq!(bypass.rejected.len(), 6, "{:?}", bypass.rejected);
    }

    #[test]
    fn an_exception_entry_with_an_empty_port_is_recorded_rather_than_stored() {
        let list: &[&str] = &[
            "example.com:",
            "[2001:db8::1]:",
            "[2001:db8::2]",
            "fe80::",
            "corp.example",
        ];
        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "ExceptionsList" => list,
        };
        let record = read(&dict);
        let bypass = &manual(&record).bypass;

        assert!(!bypass.matches_authority("example.com"));
        assert!(!bypass.matches_authority("[2001:db8::1]:8080"));
        assert!(bypass.matches_authority("corp.example"));
        assert_eq!(bypass.rejected.len(), 2, "{:?}", bypass.rejected);
    }

    #[test]
    fn every_cidr_block_in_an_exceptions_list_is_read_as_a_network() {
        let list: &[&str] = &[
            "10.0.0.0/7",
            "172.16.0.0/12",
            "10.1.2.2/31",
            "169.254/16",
            "192.0.2.7/32",
            "10.1.2.3/8",
            "127.78.78/7",
            "fe80::/10",
            "2001:db8::/32",
        ];
        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "ExceptionsList" => list,
        };
        let record = read(&dict);
        let bypass = &manual(&record).bypass;

        assert!(bypass.rejected.is_empty(), "{:?}", bypass.rejected);
        for matched in [
            "11.255.0.1",
            "172.31.0.1",
            "10.9.9.9",
            "169.254.1.1",
            "192.0.2.7",
            "127.1.2.3",
            "[fe80::1]",
            "[2001:db8::1]",
        ] {
            assert!(bypass.matches_authority(matched), "{matched}: {bypass:?}");
        }
        for proxied in ["12.0.0.1", "8.8.8.8", "192.0.2.8", "[2001:db9::1]"] {
            assert!(!bypass.matches_authority(proxied), "{proxied}: {bypass:?}");
        }

        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "ExceptionsList" => &["0.0.0.0/0"][..],
        };
        let record = read(&dict);
        let bypass = &manual(&record).bypass;
        assert!(bypass.rejected.is_empty(), "{:?}", bypass.rejected);
        assert!(bypass.matches_authority("8.8.8.8"));
        assert!(!bypass.matches_authority("[2001:db8::1]"));
    }

    #[test]
    fn an_exception_entry_padded_with_whitespace_is_dead_on_macos_and_recorded() {
        let list: &[&str] = &[" example.com", "example.com ", " 10.0/16"];
        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "ExceptionsList" => list,
        };
        let record = read(&dict);
        let bypass = &manual(&record).bypass;

        assert!(!bypass.matches_authority("example.com"));
        assert!(!bypass.matches_authority("10.0.1.1"));

        assert_eq!(bypass.rejected.len(), 3, "{:?}", bypass.rejected);
    }

    #[test]
    fn a_malformed_scheme_host_is_dropped_and_recorded_while_the_rest_survive() {
        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "HTTPSEnable" => 1i64,
            "HTTPSProxy" => "not a host with spaces",
        };
        let record = read(&dict);
        assert_eq!(
            endpoint(&record, Scheme::Http).unwrap().authority(),
            "proxy.corp:80"
        );
        assert!(endpoint(&record, Scheme::Https).is_none());
        assert_eq!(
            record.rejected()[0].redacted_input(),
            "not a host with spaces"
        );
        assert_eq!(record.rejected()[0].affected_scheme(), Some(Scheme::Https));
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn an_unreadable_host_under_an_enabled_scheme_is_reported_rather_than_resolved_direct() {
        let mut dict = dict! { "HTTPEnable" => 1i64 };
        dict.insert("HTTPProxy", DictValue::Unreadable);
        let config = crate::ProxyConfig::from_records(vec![read(&dict)]);
        let url = url::Url::parse("http://intranet.corp/x").unwrap();
        let err = crate::resolve(&config, &url).unwrap_err();
        assert!(
            matches!(&err, crate::Error::ProxyEntryUnusable { scheme, .. }
                if *scheme == Scheme::Http),
            "{err:?}"
        );
    }

    #[test]
    fn a_dictionary_with_only_a_malformed_host_keeps_the_record() {
        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "not a host with spaces",
        };
        let record = read(&dict);
        assert!(!record.effective().is_direct());
        assert_eq!(
            record.rejected()[0].redacted_input(),
            "not a host with spaces"
        );
    }

    #[test]
    fn a_malformed_exception_entry_is_dropped_and_recorded_while_the_rest_survive() {
        let list: &[&str] = &["example.com", "[::1:broken", "10.0.0.0/8"];
        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "ExceptionsList" => list,
        };
        let record = read(&dict);
        let bypass = &manual(&record).bypass;
        assert!(bypass.matches_authority("example.com"));
        assert!(bypass.matches_authority("10.1.2.3"));
        assert_eq!(bypass.rejected.len(), 1);
        assert!(
            bypass.rejected[0].redacted_input().contains("withheld"),
            "{:?}",
            bypass.rejected
        );
    }

    #[test]
    fn a_bypass_key_of_the_wrong_type_is_recorded_rather_than_read_as_absent() {
        for (value, expected) in [
            (
                DictValue::Text("*.corp.example".to_owned()),
                "*.corp.example",
            ),
            (DictValue::Number(1), "1"),
        ] {
            let mut dict = dict! {
                "HTTPEnable" => 1i64,
                "HTTPProxy" => "proxy.corp",
                "ExcludeSimpleHostnames" => "sometimes",
            };
            dict.insert(EXCEPTIONS_LIST, value);
            let record = read(&dict);
            let bypass = &manual(&record).bypass;
            assert!(!bypass.matches_authority("www.corp.example"));
            assert_eq!(bypass.rejected.len(), 1, "{:?}", bypass.rejected);
            assert_eq!(bypass.rejected[0].redacted_input(), expected);
            assert!(bypass.excludes_simple_hostnames());
        }

        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "ExceptionsList" => "   ",
        };
        let record = read(&dict);
        assert!(manual(&record).bypass.rejected.is_empty());
    }

    #[test]
    fn a_short_cidr_exception_is_padded_on_the_right_and_rejected_as_written() {
        let list: &[&str] = &[
            "169.254/16",
            "10.1/16",
            "192.168.1/24",
            "10.1/99",
            "010.1/16",
        ];
        let dict = dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "ExceptionsList" => list,
        };
        let record = read(&dict);
        let bypass = &manual(&record).bypass;
        for (host, bypassed) in [
            ("169.254.1.1", true),
            ("169.0.0.254", false),
            ("10.1.2.3", true),
            ("10.0.0.1", false),
            ("192.168.1.1", true),
            ("192.168.0.1", false),
        ] {
            assert_eq!(bypass.matches_authority(host), bypassed, "{host}");
        }
        let inputs: Vec<_> = bypass
            .rejected
            .iter()
            .map(RejectedValue::redacted_input)
            .collect();
        assert_eq!(inputs, ["10.1/99", "010.1/16"], "{:?}", bypass.rejected);
    }

    #[test]
    fn merge_setup_and_state_combinations() {
        use crate::config::ProxyConfigSource;

        type Build = fn(ProxyConfigSource) -> SourceRecord;
        type Case = (
            Option<Build>,
            Option<Build>,
            Effective<'static>,
            Vec<(ProxyConfigSource, Build)>,
        );

        let wpad: Build = SourceRecord::auto_detect;
        let setup_pac: Build = |source| {
            SourceRecord::pac(
                source,
                Url::parse("http://setup.example/proxy.pac").unwrap(),
            )
        };
        let direct: Build = SourceRecord::direct;
        const SETUP: ProxyConfigSource = ProxyConfigSource::SystemConfigurationSetup;
        const STATE: ProxyConfigSource = ProxyConfigSource::SystemConfigurationState;

        let cases: &[Case] = &[
            (Some(wpad), None, Effective::AutoDetect, vec![(SETUP, wpad)]),
            (None, Some(wpad), Effective::AutoDetect, vec![(STATE, wpad)]),
            (None, None, Effective::Direct, vec![]),
            (
                Some(setup_pac),
                Some(wpad),
                Effective::AutoDetect,
                vec![(STATE, wpad), (SETUP, setup_pac)],
            ),
            (
                Some(direct),
                Some(direct),
                Effective::Direct,
                vec![(STATE, direct), (SETUP, direct)],
            ),
        ];
        for (setup, state, effective, sources) in cases {
            let config = merge_setup_and_state(
                Ok(setup.map(|build| build(SETUP))),
                state.map(|build| build(STATE)),
            )
            .expect("a readable Setup: scope cannot fail the merge");
            assert_eq!(config.effective(), *effective);
            let expected: Vec<SourceRecord> = sources
                .iter()
                .map(|(source, build)| build(*source))
                .collect();
            assert_eq!(config.sources, expected);
            assert!(config.unreadable.is_empty());
        }
    }

    fn unreadable_setup_scopes() -> [Error; 1] {
        [Error::io(
            "reading the Setup: proxies scope",
            std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        )]
    }

    #[test]
    fn an_unreadable_setup_scope_does_not_take_a_usable_state_scope_down() {
        for error in unreadable_setup_scopes() {
            let case = format!("{error:?}");
            let config = merge_setup_and_state(
                Err(error),
                Some(SourceRecord::auto_detect(
                    ProxyConfigSource::SystemConfigurationState,
                )),
            )
            .expect("the State: scope is readable, so the read has an answer");
            assert_eq!(config.effective(), Effective::AutoDetect, "{case}");
            assert_eq!(
                config
                    .sources
                    .iter()
                    .map(|record| (record.source, record.effective()))
                    .collect::<Vec<_>>(),
                vec![(
                    ProxyConfigSource::SystemConfigurationState,
                    Effective::AutoDetect
                )],
                "the scope that could not be read must not be reported as if it had been: \
                 {case}"
            );
            assert_eq!(
                config.unreadable,
                vec![ProxyConfigSource::SystemConfigurationSetup],
                "{case}"
            );
        }
    }

    #[test]
    fn an_unreadable_setup_scope_is_the_whole_read_when_there_is_no_state_scope() {
        for error in unreadable_setup_scopes() {
            let expected = format!("{error:?}");
            let propagated = merge_setup_and_state(Err(error), None)
                .expect_err("nothing is left to answer with");
            assert_eq!(
                format!("{propagated:?}"),
                expected,
                "the scope's own error is what propagates, whatever kind it is"
            );
        }
    }

    fn http_proxy() -> ProxyDict {
        dict! {
            "HTTPEnable" => 1i64,
            "HTTPProxy" => "proxy.corp",
            "HTTPPort" => 8080i64,
        }
    }

    fn http_authority(record: &SourceRecord) -> Option<String> {
        endpoint(record, Scheme::Http).map(ProxyEndpoint::authority)
    }

    fn rejected_keys(record: &SourceRecord) -> Vec<String> {
        record
            .rejected()
            .iter()
            .map(|value| match value.source() {
                RejectionSource::SystemConfiguration(key) => key.clone(),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn a_pac_or_discovery_switch_that_is_not_a_number_is_off() {
        for key in [AUTO_CONFIG_ENABLE, AUTO_DISCOVERY_ENABLE] {
            for value in [
                DictValue::Boolean(true),
                DictValue::Text("1".to_owned()),
                DictValue::Unreadable,
            ] {
                let mut dict = http_proxy();
                dict.insert(
                    AUTO_CONFIG_URL,
                    "http://pac.corp/proxy.pac".into_dict_value(),
                );
                dict.insert(key, value.clone());
                let record = read(&dict);
                assert_eq!(
                    http_authority(&record).as_deref(),
                    Some("proxy.corp:8080"),
                    "{key} = {value:?}: {record:?}"
                );
                assert_eq!(rejected_keys(&record), [key], "{key} = {value:?}");
                assert_eq!(record.rejected()[0].affected_scheme(), None);
            }
        }
    }

    #[test]
    fn a_pac_url_key_decides_pac_and_removes_the_script() {
        let script = "function FindProxyForURL(u, h) { return \"DIRECT\"; }";
        let mut both = http_proxy();
        both.insert(AUTO_CONFIG_ENABLE, 1i64.into_dict_value());
        both.insert(
            AUTO_CONFIG_URL,
            "http://pac.corp/proxy.pac".into_dict_value(),
        );
        both.insert(AUTO_CONFIG_JAVASCRIPT, script.into_dict_value());
        assert_eq!(
            read(&both).effective(),
            Effective::Pac(&PacSource::Url(
                Url::parse("http://pac.corp/proxy.pac").unwrap()
            ))
        );

        for url in [
            DictValue::Text(String::new()),
            DictValue::Number(7),
            DictValue::Boolean(true),
        ] {
            let mut dict = http_proxy();
            dict.insert(AUTO_CONFIG_ENABLE, 1i64.into_dict_value());
            dict.insert(AUTO_CONFIG_URL, url.clone());
            dict.insert(AUTO_CONFIG_JAVASCRIPT, script.into_dict_value());
            let record = read(&dict);
            assert!(record.settings.pac.is_none(), "{url:?}: {record:?}");
            assert_eq!(
                http_authority(&record).as_deref(),
                Some("proxy.corp:8080"),
                "{url:?}"
            );
        }

        let mut alone = http_proxy();
        alone.insert(AUTO_CONFIG_ENABLE, 1i64.into_dict_value());
        alone.insert(AUTO_CONFIG_JAVASCRIPT, script.into_dict_value());
        assert_eq!(
            read(&alone).effective(),
            Effective::Pac(&PacSource::Inline(script.to_owned()))
        );
    }

    #[test]
    fn a_pac_url_holding_only_whitespace_fails_every_request() {
        let script = "function FindProxyForURL(u, h) { return \"DIRECT\"; }";
        let mut dict = http_proxy();
        dict.insert(AUTO_CONFIG_ENABLE, 1i64.into_dict_value());
        dict.insert(AUTO_CONFIG_URL, " \t ".into_dict_value());
        dict.insert(AUTO_CONFIG_JAVASCRIPT, script.into_dict_value());
        let record = read(&dict);
        assert!(
            matches!(record.settings.pac, Some(PacSource::Unusable(_))),
            "{record:?}"
        );
        assert_eq!(record.rejected().len(), 1, "{:?}", record.rejected());
        assert_eq!(record.rejected()[0].affected_scheme(), None);
        #[cfg(feature = "resolve")]
        {
            let config = crate::ProxyConfig::from_records(vec![record]);
            let url = url::Url::parse("http://example.net/").unwrap();
            assert!(matches!(
                crate::resolve(&config, &url),
                Err(crate::Error::PacUnusable { .. })
            ));
        }
    }

    #[test]
    fn a_scheme_whose_switch_has_the_wrong_type_is_off() {
        for value in [
            DictValue::Text("1".to_owned()),
            DictValue::Boolean(true),
            DictValue::Unreadable,
            DictValue::Number(1 << 40),
        ] {
            let mut dict = http_proxy();
            dict.insert("HTTPEnable", value.clone());
            let record = read(&dict);
            assert_eq!(record.effective(), Effective::Direct, "{value:?}");
            assert_eq!(rejected_keys(&record), ["HTTPEnable"], "{value:?}");
            assert_eq!(record.rejected()[0].affected_scheme(), None);
        }
    }

    #[test]
    fn a_scheme_whose_port_or_host_has_the_wrong_type_fails_the_scheme() {
        for (key, value) in [
            ("HTTPPort", DictValue::Text("8080".to_owned())),
            ("HTTPPort", DictValue::Number(70000)),
            ("HTTPPort", DictValue::Boolean(true)),
            ("HTTPPort", DictValue::Unreadable),
            ("HTTPProxy", DictValue::Number(8080)),
            ("HTTPProxy", DictValue::Boolean(true)),
        ] {
            let mut dict = http_proxy();
            dict.insert(key, value.clone());
            let record = read(&dict);
            assert!(
                matches!(entry(&record, Scheme::Http), Some(ProxyEntry::Unusable(_))),
                "{key} = {value:?}: {record:?}"
            );
            assert_eq!(rejected_keys(&record), [key], "{key} = {value:?}");
            assert_eq!(record.rejected()[0].affected_scheme(), Some(Scheme::Http));
        }
    }

    #[test]
    fn exclude_simple_hostnames_of_any_type_is_on() {
        for value in [
            DictValue::Text("yes".to_owned()),
            DictValue::Boolean(false),
            DictValue::List {
                items: Vec::new(),
                unreadable: 0,
            },
            DictValue::Unreadable,
        ] {
            let mut dict = http_proxy();
            dict.insert(EXCLUDE_SIMPLE_HOSTNAMES, value.clone());
            let record = read(&dict);
            let bypass = &manual(&record).bypass;
            assert!(bypass.matches_authority("intranet"), "{value:?}");
            assert!(bypass.matches_authority("127.0.0.1"), "{value:?}");
            assert!(!bypass.matches_authority("example.test"), "{value:?}");
            assert!(record.rejected_all().next().is_none(), "{value:?}");
        }
    }

    #[test]
    fn an_ftp_proxy_is_removed_and_recorded() {
        let dict = dict! {
            "FTPEnable" => 1i64,
            "FTPProxy" => "ftp-proxy.corp",
            "FTPPort" => 2121i64,
        };
        let record = read(&dict);
        assert_eq!(record.effective(), Effective::Direct, "{record:?}");
        assert_eq!(rejected_keys(&record), ["FTPProxy"]);
        assert_eq!(record.rejected()[0].redacted_input(), "ftp-proxy.corp");

        let mut beside = http_proxy();
        beside.insert("FTPEnable", 1i64.into_dict_value());
        beside.insert("FTPProxy", "ftp-proxy.corp".into_dict_value());
        let beside = read(&beside);
        assert_ne!(
            endpoint(&beside, Scheme::Ftp).map(ProxyEndpoint::authority),
            Some("ftp-proxy.corp:80".to_owned()),
            "{beside:?}"
        );
    }

    #[test]
    fn a_blank_host_under_an_enabled_scheme_fails_the_scheme() {
        let mut dict = http_proxy();
        dict.insert("HTTPProxy", " ".into_dict_value());
        let record = read(&dict);
        assert!(
            matches!(entry(&record, Scheme::Http), Some(ProxyEntry::Unusable(_))),
            "{record:?}"
        );
        assert_eq!(rejected_keys(&record), ["HTTPProxy"]);
        assert_eq!(
            record.rejected()[0].kind(),
            RejectionKind::InvalidProxyEndpoint
        );
    }
}
