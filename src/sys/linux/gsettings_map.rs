#![cfg_attr(
    not(all(target_os = "linux", feature = "linux-gnome")),
    allow(dead_code)
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use url::Url;

use crate::auth::ProxyAuth;
use crate::bypass::{BypassDialect, BypassRules};
use crate::config::ProxyConfigSource;
use crate::diagnostic::{RejectedValue, RejectionKind, RejectionSource};
use crate::endpoint::{ProxyEndpoint, ProxyEntry, Scheme};
use crate::error::Error;
use crate::parse;
use crate::settings::{ManualProxy, SourceRecord};

pub(crate) const SCHEMA: &str = "org.gnome.system.proxy";

pub(crate) const KEY_MODE: &str = "mode";
pub(crate) const KEY_AUTOCONFIG_URL: &str = "autoconfig-url";
pub(crate) const KEY_IGNORE_HOSTS: &str = "ignore-hosts";
pub(crate) const KEY_USE_SAME_PROXY: &str = "use-same-proxy";

pub(crate) const KEY_HOST: &str = "host";
pub(crate) const KEY_PORT: &str = "port";
pub(crate) const KEY_USE_AUTHENTICATION: &str = "use-authentication";
pub(crate) const KEY_AUTHENTICATION_USER: &str = "authentication-user";
pub(crate) const KEY_AUTHENTICATION_PASSWORD: &str = "authentication-password";

const MODE_NONE: &str = "none";
const MODE_MANUAL: &str = "manual";
const MODE_AUTO: &str = "auto";

pub(crate) struct ChildKeys {
    pub(crate) scheme: Scheme,
    pub(crate) child: &'static str,
    default_port: u16,
}

pub(crate) const CHILDREN: [ChildKeys; 4] = [
    ChildKeys {
        scheme: Scheme::Http,
        child: "http",
        default_port: 80,
    },
    ChildKeys {
        scheme: Scheme::Https,
        child: "https",
        default_port: 80,
    },
    ChildKeys {
        scheme: Scheme::Ftp,
        child: "ftp",
        default_port: 80,
    },
    ChildKeys {
        scheme: Scheme::Socks,
        child: "socks",
        default_port: 1080,
    },
];

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum GValue {
    Text(String),
    Int(i32),
    Flag(bool),
    List(Vec<String>),
}

impl fmt::Debug for GValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => f
                .debug_tuple("Text")
                .field(&crate::util::redact_offending_token(text))
                .finish(),
            Self::Int(value) => f.debug_tuple("Int").field(value).finish(),
            Self::Flag(value) => f.debug_tuple("Flag").field(value).finish(),
            Self::List(values) => f.debug_tuple("List").field(values).finish(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GnomeSettings {
    entries: BTreeMap<String, GValue>,
    written_values: BTreeSet<String>,
}

impl GnomeSettings {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn insert(&mut self, key: impl Into<String>, value: GValue) {
        self.entries.insert(key.into(), value);
    }

    pub(crate) fn mark_written(&mut self, key: impl Into<String>) {
        self.written_values.insert(key.into());
    }

    pub(crate) fn child_key(child: &str, key: &str) -> String {
        format!("{child}.{key}")
    }

    fn has_written_value(&self) -> bool {
        !self.written_values.is_empty()
    }

    fn text(&self, key: &str) -> Option<&str> {
        match self.entries.get(key)? {
            GValue::Text(text) => Some(text.trim()).filter(|text| !text.is_empty()),
            _ => None,
        }
    }

    fn untrimmed(&self, key: &str) -> Option<&str> {
        match self.entries.get(key)? {
            GValue::Text(text) => Some(text.as_str()).filter(|text| !text.is_empty()),
            _ => None,
        }
    }

    fn host(&self, keys: &ChildKeys) -> Option<&str> {
        self.untrimmed(&Self::child_key(keys.child, KEY_HOST))
    }

    fn flag(&self, key: &str) -> Option<bool> {
        match self.entries.get(key)? {
            GValue::Flag(flag) => Some(*flag),
            _ => None,
        }
    }

    fn port(&self, key: &str) -> Option<u16> {
        match self.entries.get(key)? {
            GValue::Int(value) => u16::try_from(*value).ok().filter(|port| *port != 0),
            _ => None,
        }
    }

    fn list(&self, key: &str) -> Option<&[String]> {
        match self.entries.get(key)? {
            GValue::List(items) => Some(items.as_slice()),
            _ => None,
        }
    }
}

impl FromIterator<(String, GValue)> for GnomeSettings {
    fn from_iter<I: IntoIterator<Item = (String, GValue)>>(iter: I) -> Self {
        Self {
            entries: iter.into_iter().collect(),
            written_values: BTreeSet::new(),
        }
    }
}

pub(crate) fn configured_record(settings: &GnomeSettings) -> Result<Option<SourceRecord>, Error> {
    let record = record_from_settings(settings)?;
    if settings.has_written_value() || !record.effective().is_direct() {
        Ok(Some(record))
    } else {
        Ok(None)
    }
}

pub(crate) fn record_from_settings(settings: &GnomeSettings) -> Result<SourceRecord, Error> {
    const SOURCE: ProxyConfigSource = ProxyConfigSource::GSettings;
    Ok(match settings.text(KEY_MODE).unwrap_or(MODE_NONE) {
        MODE_MANUAL => manual_record(settings)?,
        MODE_AUTO => match settings.text(KEY_AUTOCONFIG_URL) {
            Some(url) => match Url::parse(url) {
                Ok(parsed) => SourceRecord::pac(SOURCE, parsed),
                #[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
                Err(source) => {
                    crate::trace::warning!(
                        error = %source,
                        "GSettings autoconfig-url does not parse; every request fails to resolve"
                    );
                    SourceRecord::unusable_script(
                        SOURCE,
                        RejectedValue::new(
                            RejectionKind::InvalidProxyEndpoint,
                            RejectionSource::GSettings(KEY_AUTOCONFIG_URL.to_owned()),
                            url,
                        ),
                    )
                }
            },
            None => SourceRecord::auto_detect(SOURCE),
        },
        _ => SourceRecord::direct(SOURCE),
    })
}

fn manual_record(settings: &GnomeSettings) -> Result<SourceRecord, Error> {
    const SOURCE: ProxyConfigSource = ProxyConfigSource::GSettings;
    let mut per_scheme = HashMap::new();
    let mut rejected = Vec::new();

    let resolved: Vec<(Scheme, Option<ProxyEndpoint>)> = CHILDREN
        .iter()
        .map(|keys| (keys.scheme, endpoint_for(settings, keys, &mut rejected)))
        .collect();
    let http = resolved
        .iter()
        .find(|(scheme, _)| *scheme == Scheme::Http)
        .and_then(|(_, endpoint)| endpoint.clone());

    if settings.flag(KEY_USE_SAME_PROXY) == Some(true) {
        if let Some(endpoint) = http.clone() {
            per_scheme.insert(Scheme::All, ProxyEntry::Use(endpoint));
        }
        for (scheme, endpoint) in resolved
            .iter()
            .filter(|(scheme, _)| *scheme != Scheme::Http)
        {
            if let Some(endpoint) = endpoint {
                per_scheme.insert(*scheme, ProxyEntry::Use(endpoint.clone()));
            }
        }
    } else {
        let inherited_https = match CHILDREN
            .iter()
            .find(|keys| keys.scheme == Scheme::Https)
            .and_then(|keys| settings.host(keys))
        {
            Some(_) => None,
            None => {
                let lost = rejected
                    .iter()
                    .find(|value| value.affected_scheme() == Some(Scheme::Http))
                    .cloned();
                if let Some(value) = lost {
                    rejected.push(value.for_scheme(Some(Scheme::Https)));
                }
                http.clone()
            }
        };

        for (scheme, endpoint) in &resolved {
            let endpoint = if endpoint.is_none() && *scheme == Scheme::Https {
                &inherited_https
            } else {
                endpoint
            };
            if let Some(endpoint) = endpoint {
                per_scheme.insert(*scheme, ProxyEntry::Use(endpoint.clone()));
            }
        }
    }

    crate::parse::apply_socks_catch_all(&mut per_scheme);

    if per_scheme.is_empty() && rejected.is_empty() {
        return Ok(SourceRecord::direct(SOURCE));
    }
    let bypass = bypass_from_settings(settings)?;
    Ok(SourceRecord::manual(SOURCE, ManualProxy::new(per_scheme, bypass)).with_rejected(rejected))
}

fn endpoint_for(
    settings: &GnomeSettings,
    keys: &ChildKeys,
    rejected: &mut Vec<RejectedValue>,
) -> Option<ProxyEndpoint> {
    let host = settings.host(keys)?;
    let reject = |rejected: &mut Vec<RejectedValue>| {
        let attributed_scheme =
            if keys.scheme == Scheme::Http && settings.flag(KEY_USE_SAME_PROXY) == Some(true) {
                Scheme::All
            } else {
                crate::parse::scope_of_a_drop(keys.scheme)
            };
        rejected.push(
            RejectedValue::new(
                RejectionKind::InvalidProxyEndpoint,
                RejectionSource::GSettings(format!("{}.{}", keys.child, KEY_HOST)),
                host,
            )
            .for_scheme(Some(attributed_scheme)),
        );
    };

    if host.chars().any(char::is_whitespace) {
        crate::trace::warning!("GNOME <child>.host holds whitespace");
        reject(rejected);
        return None;
    }

    let mut endpoint = match crate::parse::parse_stored_slot(host, keys.scheme, keys.default_port) {
        Ok(endpoint) => endpoint,
        #[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
        Err(err) => {
            crate::trace::warning!(
                error = %crate::trace::SafeError(&err),
                "GNOME <child>.host does not parse"
            );
            reject(rejected);
            return None;
        }
    };
    if let Some(port) = settings.port(&GnomeSettings::child_key(keys.child, KEY_PORT)) {
        endpoint.port = port;
    }
    if keys.scheme == Scheme::Http
        && settings.flag(&GnomeSettings::child_key(
            keys.child,
            KEY_USE_AUTHENTICATION,
        )) == Some(true)
        && let Some(user) = settings.untrimmed(&GnomeSettings::child_key(
            keys.child,
            KEY_AUTHENTICATION_USER,
        ))
    {
        let password_key = GnomeSettings::child_key(keys.child, KEY_AUTHENTICATION_PASSWORD);
        let auth = ProxyAuth::new(user, settings.untrimmed(&password_key));
        endpoint = endpoint.with_auth(if settings.entries.contains_key(&password_key) {
            auth
        } else {
            auth.password_not_read()
        });
    }
    Some(endpoint)
}

fn bypass_from_settings(settings: &GnomeSettings) -> Result<BypassRules, Error> {
    Ok(match settings.list(KEY_IGNORE_HOSTS) {
        Some(items) => {
            parse::bypass_entries_in(items.iter().map(String::as_str), BypassDialect::Gnome)
        }
        None => BypassRules::for_dialect(BypassDialect::Gnome),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::PasswordState;
    use crate::endpoint::ProxyScheme;
    use crate::settings::{Effective, PacSource};

    fn read(settings: &GnomeSettings) -> SourceRecord {
        record_from_settings(settings).unwrap()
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
    fn debug_masks_a_credential_in_text() {
        const SECRET: &str = "s3cr3t-hunter2-do-not-print";
        let mut settings = GnomeSettings::new();
        settings.insert(
            KEY_AUTOCONFIG_URL,
            GValue::Text(format!("https://alice:{SECRET}@wpad.corp:8080/proxy.pac")),
        );
        let rendered = format!("{settings:?}");
        assert!(!rendered.contains(SECRET), "{rendered}");
        for kept in ["wpad.corp", "***"] {
            assert!(rendered.contains(kept), "{kept:?} is gone: {rendered}");
        }
    }

    macro_rules! settings {
        ($($key:literal => $value:expr),* $(,)?) => {{
            #[allow(unused_mut)]
            let mut settings = GnomeSettings::new();
            $(settings.insert($key, $value.into_gvalue());)*
            settings
        }};
    }

    trait IntoGValue {
        fn into_gvalue(self) -> GValue;
    }
    impl IntoGValue for &str {
        fn into_gvalue(self) -> GValue {
            GValue::Text(self.to_owned())
        }
    }
    impl IntoGValue for i32 {
        fn into_gvalue(self) -> GValue {
            GValue::Int(self)
        }
    }
    impl IntoGValue for bool {
        fn into_gvalue(self) -> GValue {
            GValue::Flag(self)
        }
    }
    impl IntoGValue for &[&str] {
        fn into_gvalue(self) -> GValue {
            GValue::List(self.iter().map(|s| (*s).to_owned()).collect())
        }
    }

    #[test]
    fn an_empty_map_is_direct() {
        assert_eq!(read(&GnomeSettings::new()).effective(), Effective::Direct);
    }

    #[test]
    fn mode_none_ignores_every_other_key() {
        let settings = settings! {
            "mode" => "none",
            "autoconfig-url" => "http://wpad.corp/proxy.pac",
            "http.host" => "proxy.corp",
            "http.port" => 8080i32,
        };
        assert_eq!(read(&settings).effective(), Effective::Direct);
    }

    #[test]
    fn an_unknown_mode_value_is_direct() {
        let settings = settings! { "mode" => "something-new" };
        assert_eq!(read(&settings).effective(), Effective::Direct);
    }

    #[test]
    fn mode_auto_with_a_url_is_pac() {
        let settings = settings! {
            "mode" => "auto",
            "autoconfig-url" => "http://wpad.corp/proxy.pac",
        };
        match read(&settings).effective() {
            Effective::Pac(PacSource::Url(url)) => {
                assert_eq!(url.as_str(), "http://wpad.corp/proxy.pac")
            }
            other => panic!("expected Pac, got {other:?}"),
        }
    }

    #[test]
    fn mode_auto_does_not_read_ignore_hosts() {
        let list: &[&str] = &["localhost", "127.0.0.0/8", "::1", "*.corp"];
        for url in ["http://wpad.corp/proxy.pac", ""] {
            let settings = settings! {
                "mode" => "auto",
                "autoconfig-url" => url,
                "ignore-hosts" => list,
            };
            let record = read(&settings);
            assert!(record.settings.manual.is_none(), "{url:?}: {record:?}");
            assert!(
                record.rejected_all().next().is_none(),
                "{url:?}: {record:?}"
            );
        }
    }

    #[test]
    fn mode_auto_without_a_url_is_wpad() {
        let settings = settings! { "mode" => "auto", "autoconfig-url" => "" };
        assert_eq!(read(&settings).effective(), Effective::AutoDetect);
    }

    #[test]
    fn a_malformed_autoconfig_url_reads_as_a_record_naming_no_slot() {
        let settings = settings! { "mode" => "auto", "autoconfig-url" => "not a url" };
        let record = record_from_settings(&settings).unwrap();
        assert_eq!(record.source, ProxyConfigSource::GSettings);
        assert!(
            matches!(
                record.settings.pac,
                Some(crate::settings::PacSource::Unusable(_))
            ),
            "{record:?}"
        );
        let rejected = record.rejected();
        assert_eq!(rejected[0].kind(), RejectionKind::InvalidProxyEndpoint);
        assert_eq!(rejected[0].affected_scheme(), None);
        assert_eq!(
            rejected[0].source(),
            &RejectionSource::GSettings(KEY_AUTOCONFIG_URL.to_owned())
        );
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn a_malformed_autoconfig_url_fails_every_resolve() {
        let settings = settings! { "mode" => "auto", "autoconfig-url" => "not a url" };
        let config = crate::ProxyConfig::from_records(vec![read(&settings)]);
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
    fn manual_without_any_host_is_direct() {
        let settings = settings! {
            "mode" => "manual",
            "http.host" => "",
            "http.port" => 8080i32,
            "https.host" => "",
        };
        assert_eq!(read(&settings).effective(), Effective::Direct);
    }

    #[test]
    fn manual_maps_each_child_onto_its_scheme() {
        let settings = settings! {
            "mode" => "manual",
            "use-same-proxy" => false,
            "http.host" => "http.corp",
            "http.port" => 3128i32,
            "https.host" => "https.corp",
            "https.port" => 3129i32,
            "ftp.host" => "ftp.corp",
            "ftp.port" => 3130i32,
            "socks.host" => "socks.corp",
            "socks.port" => 1081i32,
        };
        let record = read(&settings);
        assert_eq!(
            endpoint(&record, Scheme::Http).unwrap().authority(),
            "http.corp:3128"
        );
        assert_eq!(
            endpoint(&record, Scheme::Https).unwrap().authority(),
            "https.corp:3129"
        );
        assert_eq!(
            endpoint(&record, Scheme::Ftp).unwrap().authority(),
            "ftp.corp:3130"
        );
        let socks = endpoint(&record, Scheme::Socks).unwrap();
        assert_eq!(socks.authority(), "socks.corp:1081");
        assert_eq!(socks.scheme, ProxyScheme::Socks5h);
    }

    #[test]
    fn malformed_child_hosts_are_dropped_and_recorded() {
        for label in ["mixed", "use_same_proxy", "lone_socks"] {
            let settings = match label {
                "mixed" => settings! {
                    "mode" => "manual",
                    "use-same-proxy" => false,
                    "http.host" => "http.corp",
                    "https.host" => "not a host with spaces",
                    "ftp.host" => "ftp.corp",
                },
                "use_same_proxy" => settings! {
                    "mode" => "manual",
                    "use-same-proxy" => true,
                    "http.host" => "not a host with spaces",
                },
                "lone_socks" => settings! {
                    "mode" => "manual",
                    "use-same-proxy" => false,
                    "socks.host" => "not a host with spaces",
                },
                _ => unreachable!(),
            };
            let record = read(&settings);
            match label {
                "mixed" => {
                    assert_eq!(
                        endpoint(&record, Scheme::Http).unwrap().authority(),
                        "http.corp:80"
                    );
                    assert_eq!(
                        endpoint(&record, Scheme::Ftp).unwrap().authority(),
                        "ftp.corp:80"
                    );
                    assert!(endpoint(&record, Scheme::Https).is_none());
                    assert_eq!(
                        record.rejected()[0].redacted_input(),
                        "not a host with spaces"
                    );
                }
                "use_same_proxy" => {
                    assert!(!record.effective().is_direct());
                    assert!(endpoint(&record, Scheme::Http).is_none());
                    assert_eq!(
                        record.rejected()[0].redacted_input(),
                        "not a host with spaces"
                    );
                }
                "lone_socks" => {
                    assert!(endpoint(&record, Scheme::Socks).is_none());
                    assert!(endpoint(&record, Scheme::Http).is_none());
                    assert_eq!(
                        record.rejected()[0].redacted_input(),
                        "not a host with spaces"
                    );
                }
                _ => unreachable!(),
            }
        }
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn an_unusable_socks_child_is_reported_for_a_scheme_it_would_have_covered() {
        let settings = settings! {
            "mode" => "manual",
            "use-same-proxy" => false,
            "socks.host" => "not a host with spaces",
        };
        let config = crate::ProxyConfig::from_records(vec![read(&settings)]);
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
    fn an_unusable_http_child_is_reported_for_the_schemes_use_same_proxy_gave_it() {
        let settings = settings! {
            "mode" => "manual",
            "use-same-proxy" => true,
            "http.host" => "not a host with spaces",
        };
        let config = crate::ProxyConfig::from_records(vec![read(&settings)]);
        for url in ["https://intranet.corp/x", "ftp://intranet.corp/x"] {
            let err = crate::resolve(&config, &url::Url::parse(url).unwrap()).unwrap_err();
            assert!(
                matches!(&err, crate::Error::ProxyEntryUnusable { scheme, .. }
                    if *scheme == Scheme::All),
                "{url}: {err:?}"
            );
        }
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn a_schema_that_never_declared_use_same_proxy_is_not_a_catch_all() {
        let settings = settings! {
            "mode" => "manual",
            "http.host" => "not a host with spaces",
        };
        let config = crate::ProxyConfig::from_records(vec![read(&settings)]);
        for (url, expected) in [
            ("http://intranet.corp/x", Scheme::Http),
            ("https://intranet.corp/x", Scheme::Https),
        ] {
            let err = crate::resolve(&config, &url::Url::parse(url).unwrap()).unwrap_err();
            assert!(
                matches!(&err, crate::Error::ProxyEntryUnusable { scheme, .. }
                    if *scheme == expected),
                "{url}: {err:?}"
            );
        }
        assert_eq!(
            crate::resolve(&config, &url::Url::parse("ftp://intranet.corp/x").unwrap()).unwrap(),
            vec![crate::ProxyStep::Direct]
        );
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn a_child_whose_own_host_was_rejected_is_not_recorded_as_disabled() {
        let settings = settings! {
            "mode" => "manual",
            "use-same-proxy" => false,
            "http.host" => "http.corp",
            "https.host" => "not a host with spaces",
        };
        let config = crate::ProxyConfig::from_records(vec![read(&settings)]);
        let url = url::Url::parse("https://intranet.corp/x").unwrap();
        let err = crate::resolve(&config, &url).unwrap_err();
        assert!(
            matches!(&err, crate::Error::ProxyEntryUnusable { scheme, .. }
                if *scheme == Scheme::Https),
            "{err:?}"
        );
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn an_unusable_http_child_is_reported_for_the_https_that_would_have_inherited_it() {
        let settings = settings! {
            "mode" => "manual",
            "use-same-proxy" => false,
            "http.host" => "not a host with spaces",
        };
        let config = crate::ProxyConfig::from_records(vec![read(&settings)]);
        for (url, expected) in [
            ("http://intranet.corp/x", Scheme::Http),
            ("https://intranet.corp/x", Scheme::Https),
        ] {
            let err = crate::resolve(&config, &url::Url::parse(url).unwrap()).unwrap_err();
            assert!(
                matches!(&err, crate::Error::ProxyEntryUnusable { scheme, .. }
                    if *scheme == expected),
                "{url}: {err:?}"
            );
        }

        let url = url::Url::parse("ftp://intranet.corp/x").unwrap();
        let steps = crate::resolve(&config, &url).unwrap();
        assert!(
            matches!(steps.as_slice(), [crate::ProxyStep::Direct]),
            "{steps:?}"
        );
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn the_ftp_child_is_reported_as_an_http_hop() {
        let settings = settings! {
            "mode" => "manual",
            "use-same-proxy" => false,
            "ftp.host" => "ftp-proxy.corp",
            "ftp.port" => 2121i32,
        };
        let config = crate::ProxyConfig::from_records(vec![read(&settings)]);
        let url = url::Url::parse("ftp://files.example/x").unwrap();
        let steps = crate::resolve(&config, &url).unwrap();
        assert!(
            matches!(steps.as_slice(), [crate::ProxyStep::Proxy(endpoint)]
                if endpoint.authority() == "ftp-proxy.corp:2121"
                    && endpoint.scheme == ProxyScheme::Http),
            "{steps:?}"
        );
    }

    #[test]
    fn only_the_http_drop_is_copied_onto_an_inheriting_https() {
        let settings = settings! {
            "mode" => "manual",
            "use-same-proxy" => false,
            "http.host" => "http.corp",
            "ftp.host" => "not a host with spaces",
        };
        let record = read(&settings);
        let rejected = record.rejected();
        assert_eq!(rejected.len(), 1, "{rejected:?}");
        assert_eq!(rejected[0].affected_scheme(), Some(Scheme::Ftp));
        assert_eq!(
            rejected[0].source(),
            &RejectionSource::GSettings("ftp.host".to_owned())
        );
    }

    #[test]
    fn a_zero_port_takes_the_port_gio_connects_to() {
        let settings = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "http.port" => 0i32,
            "https.host" => "secure.corp",
            "https.port" => 0i32,
            "ftp.host" => "files.corp",
            "ftp.port" => 0i32,
            "socks.host" => "socks.corp",
            "socks.port" => 0i32,
        };
        let record = read(&settings);
        assert_eq!(endpoint(&record, Scheme::Http).unwrap().port, 80);
        assert_eq!(endpoint(&record, Scheme::Https).unwrap().port, 80);
        assert_eq!(endpoint(&record, Scheme::Ftp).unwrap().port, 80);
        assert_eq!(endpoint(&record, Scheme::Socks).unwrap().port, 1080);
    }

    #[test]
    fn a_host_holding_whitespace_fails_its_scheme_and_does_not_inherit() {
        for host in [" ", "  p2.invalid  ", "p2 .invalid"] {
            let settings = settings! {
                "mode" => "manual",
                "use-same-proxy" => false,
                "http.host" => "proxy.invalid",
                "http.port" => 3128i32,
                "https.host" => host,
                "https.port" => 8443i32,
            };
            let record = read(&settings);
            assert_eq!(
                endpoint(&record, Scheme::Http).unwrap().authority(),
                "proxy.invalid:3128",
                "{host:?}"
            );
            assert!(
                matches!(entry(&record, Scheme::Https), Some(ProxyEntry::Unusable(_))),
                "{host:?}: {record:?}"
            );
            let rejected = record.rejected();
            assert_eq!(rejected.len(), 1, "{host:?}");
            assert_eq!(rejected[0].kind(), RejectionKind::InvalidProxyEndpoint);
            assert_eq!(rejected[0].affected_scheme(), Some(Scheme::Https));
        }
    }

    #[test]
    fn an_empty_https_host_inherits_the_http_proxy() {
        let settings = settings! {
            "mode" => "manual",
            "use-same-proxy" => false,
            "http.host" => "proxy.invalid",
            "http.port" => 3128i32,
            "https.host" => "",
        };
        let record = read(&settings);
        assert_eq!(
            endpoint(&record, Scheme::Https).unwrap().authority(),
            "proxy.invalid:3128"
        );
        assert!(record.rejected().is_empty());
    }

    #[test]
    fn a_host_holding_whitespace_beside_use_same_proxy_is_recorded() {
        let settings = settings! {
            "mode" => "manual",
            "use-same-proxy" => true,
            "http.host" => "proxy.invalid",
            "http.port" => 3128i32,
            "https.host" => " ",
        };
        let record = read(&settings);
        assert_eq!(
            endpoint(&record, Scheme::Https).unwrap().authority(),
            "proxy.invalid:3128"
        );
        let rejected = record.rejected();
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0].affected_scheme(), Some(Scheme::Https));
    }

    #[test]
    fn a_socks_child_catches_every_scheme_that_named_nothing() {
        for same_proxy in [true, false] {
            let settings = settings! {
                "mode" => "manual",
                "use-same-proxy" => same_proxy,
                "socks.host" => "socks.corp",
                "socks.port" => 1081i32,
            };
            let record = read(&settings);
            for scheme in [Scheme::Http, Scheme::Https, Scheme::Ftp, Scheme::Socks] {
                let endpoint = endpoint(&record, scheme).unwrap_or_else(|| {
                    panic!("{scheme} should fall back to the SOCKS proxy (same_proxy={same_proxy})")
                });
                assert_eq!(endpoint.authority(), "socks.corp:1081");
                assert_eq!(
                    endpoint.scheme,
                    ProxyScheme::Socks5h,
                    "{scheme} must keep the SOCKS5 scheme after falling back"
                );
            }
        }
    }

    #[test]
    fn socks_alongside_http_still_catches_the_rest() {
        let settings = settings! {
            "mode" => "manual",
            "use-same-proxy" => false,
            "http.host" => "http.corp",
            "http.port" => 3128i32,
            "socks.host" => "socks.corp",
            "socks.port" => 1081i32,
        };
        let record = read(&settings);
        assert_eq!(
            endpoint(&record, Scheme::Http).unwrap().authority(),
            "http.corp:3128",
            "a child with its own host is never overridden by the catch-all"
        );
        assert_eq!(
            endpoint(&record, Scheme::Socks).unwrap().authority(),
            "socks.corp:1081"
        );
        assert_eq!(
            endpoint(&record, Scheme::Ftp).unwrap().authority(),
            "socks.corp:1081",
            "ftp named no proxy, so the SOCKS child carries it"
        );
        assert_eq!(
            endpoint(&record, Scheme::Https).unwrap().authority(),
            "http.corp:3128"
        );
    }

    #[test]
    fn an_absent_https_child_inherits_the_http_proxy_and_ftp_does_not() {
        let settings = settings! {
            "mode" => "manual",
            "use-same-proxy" => false,
            "http.host" => "http.corp",
            "http.port" => 3128i32,
        };
        let record = read(&settings);
        assert_eq!(
            endpoint(&record, Scheme::Https).unwrap().authority(),
            "http.corp:3128"
        );
        assert!(entry(&record, Scheme::Ftp).is_none());
    }

    #[test]
    fn use_same_proxy_puts_the_http_child_under_all() {
        let settings = settings! {
            "mode" => "manual",
            "use-same-proxy" => true,
            "http.host" => "proxy.corp",
            "http.port" => 8080i32,
        };
        let record = read(&settings);
        for scheme in [Scheme::Http, Scheme::Https, Scheme::Ftp, Scheme::Socks] {
            assert_eq!(
                endpoint(&record, scheme).unwrap().authority(),
                "proxy.corp:8080",
                "{scheme} should fall back to the shared proxy"
            );
        }
        assert_eq!(
            manual(&record).per_scheme.keys().collect::<Vec<_>>(),
            [&Scheme::All]
        );
    }

    #[test]
    fn a_child_with_its_own_host_overrides_use_same_proxy() {
        let settings = settings! {
            "mode" => "manual",
            "use-same-proxy" => true,
            "http.host" => "proxy.corp",
            "socks.host" => "socks.corp",
            "socks.port" => 1081i32,
        };
        let record = read(&settings);
        assert_eq!(
            endpoint(&record, Scheme::Https).unwrap().authority(),
            "proxy.corp:80"
        );
        assert_eq!(
            endpoint(&record, Scheme::Socks).unwrap().authority(),
            "socks.corp:1081",
            "a concrete scheme always wins over All"
        );
    }

    #[test]
    fn ipv6_hosts_are_bracketed_back() {
        let settings = settings! {
            "mode" => "manual",
            "socks.host" => "::1",
            "socks.port" => 1081i32,
        };
        let record = read(&settings);
        assert_eq!(
            endpoint(&record, Scheme::Socks).unwrap().authority(),
            "[::1]:1081"
        );
    }

    #[test]
    fn a_host_stored_as_a_url_keeps_its_scheme() {
        let settings = settings! {
            "mode" => "manual",
            "socks.host" => "socks4://socks.corp",
        };
        let record = read(&settings);
        let socks = endpoint(&record, Scheme::Socks).unwrap();
        assert_eq!(
            socks.scheme,
            ProxyScheme::Socks4,
            "an explicit scheme must not be overwritten by the SOCKS5 default"
        );
    }

    #[test]
    fn a_socks5_scheme_in_the_host_key_has_the_proxy_look_the_name_up() {
        let settings = settings! {
            "mode" => "manual",
            "socks.host" => "socks5://socks.corp",
        };
        let record = read(&settings);
        assert_eq!(
            endpoint(&record, Scheme::Socks).unwrap().scheme,
            ProxyScheme::Socks5h
        );
    }

    #[test]
    fn ignore_hosts_becomes_bypass_rules() {
        let list: &[&str] = &["localhost", "10.0.0.0/8", "::1", "*.corp.example"];
        let settings = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "ignore-hosts" => list,
        };
        let record = read(&settings);
        let bypass = &manual(&record).bypass;
        assert!(bypass.matches_authority("10.1.2.3"));
        assert!(!bypass.matches_authority("11.1.2.3"));
        assert!(bypass.matches_authority("api.corp.example"));
        assert!(bypass.matches_authority("corp.example"));
        assert!(!bypass.matches_authority("example.net"));
        assert!(!bypass.matches_authority("xcorp.example"));
    }

    #[test]
    fn gnome_reads_a_star_literally_and_trims_only_the_tail() {
        let list: &[&str] = &[
            "*",
            "foo*.corp.example",
            "*.bar*.corp.example",
            " lead.example",
            "trail.example ",
            ".dot.example",
        ];
        let settings = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "ignore-hosts" => list,
        };
        let record = read(&settings);
        let bypass = &manual(&record).bypass;

        for host in [
            "foo1.corp.example",
            "foo.corp.example",
            "bar1.corp.example",
            "unrelated.example",
        ] {
            assert!(
                !bypass.matches_authority(host),
                "{host} is not a GNOME rule"
            );
        }
        assert!(!bypass.matches_authority("lead.example"));

        assert!(bypass.matches_authority("trail.example"));
        assert!(bypass.matches_authority("api.trail.example"));
        assert!(bypass.matches_authority("dot.example"));
        assert!(bypass.matches_authority("api.dot.example"));

        let refused: Vec<_> = bypass
            .rejected
            .iter()
            .map(RejectedValue::redacted_input)
            .collect();
        assert_eq!(
            refused,
            [
                "*",
                "foo*.corp.example",
                "*.bar*.corp.example",
                " lead.example"
            ]
        );
    }

    #[test]
    #[cfg(feature = "resolve")]
    fn ignore_hosts_entries_glib_never_matches_are_refused() {
        let rows: &[(&[&str], &str)] = &[
            (&["192.168.1.5/24"], "http://192.168.1.77/"),
            (&["010.0.0.0/8"], "http://10.1.2.3/"),
            (&["[2001:db8::1]"], "http://[2001:db8::1]/"),
            (&["example.com."], "http://example.com/"),
            (&["example.com\u{a0}"], "http://example.com/"),
            (&["192.168.1"], "http://192.168.0.1/"),
            (&["010.0.0.1"], "http://10.0.0.1/"),
            (&["example.com\u{0b}"], "http://example.com/"),
            (&["<local>"], "http://intranet/"),
            (&["<-loopback>", "<LOCAL>"], "http://intranet/"),
            (&["<-LOOPBACK>"], "http://localhost/"),
        ];
        for (list, url) in rows {
            let settings = settings! {
                "mode" => "manual",
                "http.host" => "proxy.corp",
                "http.port" => 3128,
                "ignore-hosts" => *list,
            };
            let record = read(&settings);
            assert!(
                !manual(&record).bypass.rejected.is_empty(),
                "{list:?}: a refused entry is listed, not dropped"
            );
            let config = crate::ProxyConfig::from_records(vec![record.clone()]);
            let steps = crate::resolve(&config, &url::Url::parse(url).unwrap()).unwrap();
            assert_ne!(steps, vec![crate::ProxyStep::Direct], "{list:?} {url}");
        }
        let settings = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "http.port" => 3128,
            "ignore-hosts" => &["::ffff:10.0.0.0/104"][..],
        };
        let config = crate::ProxyConfig::from_records(vec![read(&settings)]);
        let url = url::Url::parse("http://10.1.2.3/").unwrap();
        assert_ne!(
            crate::resolve(&config, &url).unwrap(),
            vec![crate::ProxyStep::Direct]
        );
        let mapped = url::Url::parse("http://[::ffff:10.1.2.3]/").unwrap();
        assert_eq!(
            crate::resolve(&config, &mapped).unwrap(),
            vec![crate::ProxyStep::Direct]
        );

        for (list, url) in [
            (&["example.com"][..], "http://example.com/"),
            (&["2001:db8::1"][..], "http://[2001:db8::1]/"),
            (&["10.0.0.0/8"][..], "http://10.1.2.3/"),
            (&["[2001:db8::1]:8080"][..], "http://[2001:db8::1]:8080/"),
            (&["", "10.0.0.0/8"][..], "http://10.1.2.3/"),
            (&["", "example.com"][..], "http://example.com/"),
            (&["example.com\t\r\n"][..], "http://example.com/"),
        ] {
            let settings = settings! {
                "mode" => "manual",
                "http.host" => "proxy.corp",
                "http.port" => 3128,
                "ignore-hosts" => list,
            };
            let record = read(&settings);
            let config = crate::ProxyConfig::from_records(vec![record]);
            let steps = crate::resolve(&config, &url::Url::parse(url).unwrap()).unwrap();
            assert_eq!(steps, vec![crate::ProxyStep::Direct], "{list:?} {url}");
        }
    }

    #[test]
    fn an_ignore_hosts_entry_that_leaves_no_name_is_refused_and_the_rest_still_bypass() {
        let list: &[&str] = &[
            "*.",
            "example.com",
            ".",
            "api.example",
            ":8080",
            "*.corp.example",
        ];
        let settings = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "ignore-hosts" => list,
        };
        let record = read(&settings);
        let bypass = &manual(&record).bypass;
        let rejected: Vec<&str> = bypass.rejected.iter().map(|r| r.redacted_input()).collect();
        assert_eq!(rejected, ["*.", ".", ":8080"], "{bypass:?}");
        for destination in [
            "example.com",
            "api.example",
            "www.corp.example",
            "corp.example",
        ] {
            assert!(bypass.matches_authority(destination), "{destination}");
        }
        assert!(!bypass.matches_authority("other.example:8080"));
    }

    #[test]
    fn ignore_hosts_carries_no_implicit_bypass() {
        for list in [None, Some(&[][..]), Some(&["example.com"][..])] {
            let mut settings = settings! {
                "mode" => "manual",
                "http.host" => "proxy.corp",
                "http.port" => 3128,
            };
            if let Some(list) = list {
                settings.insert(KEY_IGNORE_HOSTS, list.into_gvalue());
            }
            let record = read(&settings);
            let rules = &manual(&record).bypass;
            assert_eq!(rules.implicit, crate::ImplicitBypass::Empty, "{list:?}");
            for destination in ["localhost", "127.0.0.1", "[::1]", "169.254.169.254"] {
                assert!(
                    !rules.matches_authority(destination),
                    "{list:?} {destination}"
                );
            }
        }

        let settings = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "http.port" => 3128,
            "ignore-hosts" => &["localhost", "127.0.0.0/8", "::1"][..],
        };
        let record = read(&settings);
        let rules = &manual(&record).bypass;
        for destination in ["localhost", "127.0.0.1", "127.0.0.2", "[::1]"] {
            assert!(rules.matches_authority(destination), "{destination}");
        }
        assert!(!rules.matches_authority("[::ffff:127.0.0.1]"));
        assert!(!rules.matches_authority("169.254.169.254"));
        assert!(!rules.strip_trailing_dot);
        assert!(!rules.matches_authority("localhost."));
    }

    #[test]
    fn ignore_hosts_asks_resolve_not_to_infer_a_port() {
        let list: &[&str] = &["intranet.corp:80"];
        let settings = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "ignore-hosts" => list,
        };
        let record = read(&settings);
        assert!(manual(&record).bypass.require_explicit_port);

        assert!(!parse::proxy_override("intranet.corp:80").require_explicit_port);
        assert!(!parse::no_proxy("intranet.corp:80").require_explicit_port);
    }

    #[test]
    fn an_ignore_hosts_port_of_zero_is_recorded_rather_than_stored() {
        let list: &[&str] = &[
            "intranet.corp:0",
            "[2001:db8::1]:0",
            "10.0.0.1:0",
            "api.corp:8080",
        ];
        let settings = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "ignore-hosts" => list,
        };
        let record = read(&settings);
        let bypass = &manual(&record).bypass;
        assert_eq!(bypass.rejected.len(), 3);
        for destination in [
            "intranet.corp",
            "intranet.corp:8080",
            "[2001:db8::1]:443",
            "10.0.0.1:22",
        ] {
            assert!(!bypass.matches_authority(destination), "{destination}");
        }
        assert!(bypass.matches_authority("api.corp:8080"));
    }

    #[test]
    fn an_ignore_hosts_idn_entry_matches_both_spellings_of_the_destination() {
        let list: &[&str] = &["bücher.example", "*.münchen.example"];
        let settings = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "ignore-hosts" => list,
        };
        let record = read(&settings);
        let bypass = &manual(&record).bypass;
        assert!(bypass.rejected.is_empty(), "{bypass:?}");
        for destination in [
            "bücher.example",
            "xn--bcher-kva.example",
            "www.münchen.example",
            "www.xn--mnchen-3ya.example",
        ] {
            assert!(bypass.matches_authority(destination), "{destination}");
        }
    }

    #[test]
    fn an_ignore_hosts_entry_with_an_empty_port_bypasses_every_port() {
        let list: &[&str] = &["intranet.corp:"];
        let settings = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "ignore-hosts" => list,
        };
        let record = read(&settings);
        let bypass = &manual(&record).bypass;
        assert!(bypass.rejected.is_empty(), "{bypass:?}");
        for destination in ["intranet.corp", "intranet.corp:8080"] {
            assert!(bypass.matches_authority(destination), "{destination}");
        }
    }

    #[test]
    fn a_separator_inside_one_ignore_hosts_element_is_not_an_entry_boundary() {
        let list: &[&str] = &["a.example,b.example", "c.example;d.example"];
        let settings = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "ignore-hosts" => list,
        };
        let record = read(&settings);
        let bypass = &manual(&record).bypass;
        for host in ["a.example", "b.example", "c.example", "d.example"] {
            assert!(
                !bypass.matches_authority(host),
                "{host} is half of an element, not an entry of its own"
            );
        }
        assert!(bypass.matches_authority("a.example,b.example"));
        assert!(bypass.matches_authority("c.example;d.example"));
    }

    #[test]
    fn authentication_needs_the_flag_and_the_user() {
        let without_flag = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "http.authentication-user" => "alice",
        };
        assert!(
            endpoint(&read(&without_flag), Scheme::Http)
                .unwrap()
                .auth
                .is_none(),
            "use-authentication = false must not produce credentials"
        );

        let with_flag = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "http.use-authentication" => true,
            "http.authentication-user" => "alice",
        };
        let auth = endpoint(&read(&with_flag), Scheme::Http)
            .unwrap()
            .auth
            .clone()
            .expect("authentication-user");
        assert_eq!(auth.username(), "alice");
        assert!(
            !auth.has_password(),
            "nothing supplied a password here and this mapper does not invent one. That \
             the live reader never supplies one is `gnome::READ_AUTHENTICATION_PASSWORD`, \
             which no test on this side can reach; the next test shows this mapper \
             maps a password perfectly well once something hands it one"
        );
    }

    #[test]
    fn an_opted_in_password_is_masked_in_debug() {
        let settings = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "http.use-authentication" => true,
            "http.authentication-user" => "alice",
            "http.authentication-password" => "hunter2",
        };
        let record = read(&settings);
        let auth = endpoint(&record, Scheme::Http).unwrap().auth.clone();
        assert_eq!(auth.as_ref().unwrap().password(), Some("hunter2"));
        assert_eq!(
            auth.as_ref().unwrap().password_state(),
            PasswordState::Present
        );
        assert!(
            !format!("{record:?}").contains("hunter2"),
            "a password must never reach a Debug rendering"
        );
    }

    #[test]
    fn credentials_keep_their_whitespace() {
        let settings = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "http.use-authentication" => true,
            "http.authentication-user" => " alice ",
            "http.authentication-password" => " hunter2 ",
        };
        let record = read(&settings);
        let auth = endpoint(&record, Scheme::Http)
            .unwrap()
            .auth
            .clone()
            .unwrap();
        assert_eq!(auth.username(), " alice ");
        assert_eq!(auth.password(), Some(" hunter2 "));
    }

    #[test]
    fn a_missing_password_says_whether_it_was_read() {
        let state = |settings: &GnomeSettings| {
            endpoint(&read(settings), Scheme::Http)
                .unwrap()
                .auth
                .as_ref()
                .unwrap()
                .password_state()
        };
        let unread = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "http.use-authentication" => true,
            "http.authentication-user" => "alice",
        };
        assert_eq!(state(&unread), PasswordState::NotRead);
        let empty = settings! {
            "mode" => "manual",
            "http.host" => "proxy.corp",
            "http.use-authentication" => true,
            "http.authentication-user" => "alice",
            "http.authentication-password" => "",
        };
        assert_eq!(state(&empty), PasswordState::Absent);
    }

    #[test]
    fn a_store_nobody_wrote_to_and_no_proxy_is_unset() {
        let settings = settings! { "mode" => "none", "http.host" => "", "http.port" => 0i32 };
        assert_eq!(configured_record(&settings).unwrap(), None);
        assert_eq!(configured_record(&GnomeSettings::new()).unwrap(), None);
    }

    #[test]
    fn an_explicit_mode_none_is_configured_direct() {
        let mut settings = settings! { "mode" => "none" };
        settings.mark_written("mode");
        assert_eq!(
            configured_record(&settings)
                .unwrap()
                .map(|record| record.effective().is_direct()),
            Some(true),
            "somebody wrote mode='none'; that is a decision, not an absent store"
        );
    }

    #[test]
    fn a_written_value_on_any_key_configures_the_store() {
        let mut settings = settings! { "mode" => "none", "http.host" => "proxy.corp" };
        settings.mark_written("http.host");
        assert_eq!(
            configured_record(&settings)
                .unwrap()
                .map(|record| record.effective().is_direct()),
            Some(true)
        );
    }

    #[test]
    fn a_proxy_nobody_marked_as_written_is_still_configured() {
        let settings = settings! { "mode" => "manual", "http.host" => "proxy.corp" };
        let record = configured_record(&settings)
            .unwrap()
            .expect("a real proxy is always configured");
        assert_eq!(
            endpoint(&record, Scheme::Http).unwrap().authority(),
            "proxy.corp:80"
        );
    }

    #[test]
    fn authentication_only_applies_to_the_http_child() {
        let settings = settings! {
            "mode" => "manual",
            "use-same-proxy" => false,
            "http.host" => "proxy.corp",
            "https.host" => "secure.corp",
            "http.use-authentication" => true,
            "http.authentication-user" => "alice",
        };
        let record = read(&settings);
        assert!(endpoint(&record, Scheme::Http).unwrap().auth.is_some());
        assert!(endpoint(&record, Scheme::Https).unwrap().auth.is_none());

        let spelled_for_another_child = settings! {
            "mode" => "manual",
            "use-same-proxy" => false,
            "https.host" => "secure.corp",
            "https.use-authentication" => true,
            "https.authentication-user" => "alice",
        };
        assert!(
            endpoint(&read(&spelled_for_another_child), Scheme::Https)
                .unwrap()
                .auth
                .is_none()
        );
    }
}
