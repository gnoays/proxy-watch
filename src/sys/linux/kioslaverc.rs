#![cfg_attr(not(all(target_os = "linux", feature = "linux-kde")), allow(dead_code))]

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::net::Ipv6Addr;

use url::Url;

use crate::bypass::{BypassDialect, BypassRules};
use crate::config::ProxyConfigSource;
use crate::diagnostic::{RejectedValue, RejectionKind, RejectionSource};
use crate::endpoint::{ProxyEntry, Scheme};
use crate::env::ProxyEnv;
use crate::error::Error;
use crate::parse;
use crate::settings::{ManualProxy, SourceRecord};

pub(crate) const FILE_NAME: &str = "kioslaverc";

pub(crate) const SECTION: &str = "Proxy Settings";

const KEY_PROXY_TYPE: &str = "ProxyType";
const KEY_NO_PROXY_FOR: &str = "NoProxyFor";
const KEY_REVERSED_EXCEPTION: &str = "ReversedException";
const KEY_CONFIG_SCRIPT: &str = "Proxy Config Script";

#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProxyType {
    NoProxy,
    ManualProxy,
    PacProxy,
    WpadProxy,
    EnvVarProxy,
}

impl ProxyType {
    pub(crate) fn from_i64(value: i64) -> Option<Self> {
        match value {
            0 => Some(ProxyType::NoProxy),
            1 => Some(ProxyType::ManualProxy),
            2 => Some(ProxyType::PacProxy),
            3 => Some(ProxyType::WpadProxy),
            4 => Some(ProxyType::EnvVarProxy),
            _ => None,
        }
    }
}

struct SlotKeys {
    scheme: Scheme,
    key: &'static str,
    env_var: Option<&'static str>,
    default_port: u16,
}

const SLOTS: [SlotKeys; 4] = [
    SlotKeys {
        scheme: Scheme::Http,
        key: "httpProxy",
        env_var: Some("http_proxy"),
        default_port: 80,
    },
    SlotKeys {
        scheme: Scheme::Https,
        key: "httpsProxy",
        env_var: Some("https_proxy"),
        default_port: 80,
    },
    SlotKeys {
        scheme: Scheme::Ftp,
        key: "ftpProxy",
        env_var: Some("ftp_proxy"),
        default_port: 80,
    },
    SlotKeys {
        scheme: Scheme::Socks,
        key: "socksProxy",
        env_var: None,
        default_port: 1080,
    },
];

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct KioslavercSettings {
    entries: HashMap<String, KconfigEntry>,
    group_immutable: bool,
}

impl fmt::Debug for KioslavercSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let entries: std::collections::BTreeMap<String, &KconfigEntry> = self
            .entries
            .iter()
            .map(|(key, entry)| (crate::util::redact_offending_token(key), entry))
            .collect();
        f.debug_struct("KioslavercSettings")
            .field("entries", &entries)
            .field("group_immutable", &self.group_immutable)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
struct KconfigEntry {
    value: Option<String>,
    immutable: bool,
    expand: bool,
}

impl fmt::Debug for KconfigEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = self
            .value
            .as_deref()
            .map(crate::util::redact_offending_token);
        f.debug_struct("KconfigEntry")
            .field("value", &value)
            .field("immutable", &self.immutable)
            .field("expand", &self.expand)
            .finish()
    }
}

impl KioslavercSettings {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn insert(&mut self, key: &str, value: impl Into<String>) {
        self.entries.insert(
            normalize_key(key).to_owned(),
            KconfigEntry {
                value: Some(value.into()),
                immutable: false,
                expand: has_kconfig_flag(key, 'e'),
            },
        );
    }

    pub(crate) fn apply(
        &mut self,
        raw_key: &str,
        value: Option<String>,
        group_immutable: bool,
    ) -> bool {
        let key = normalize_key(raw_key).to_owned();
        let existing = self.entries.get(&key);
        if existing.is_some_and(|entry| entry.immutable) {
            return false;
        }
        let had_entry = existing.is_some();

        let flags = kconfig_flags(raw_key);
        let deleted_at = flags.find('d');
        let immutable_flag = flags
            .find('i')
            .is_some_and(|i| deleted_at.is_none_or(|d| i < d));
        let immutable = group_immutable || immutable_flag;
        let deleted = deleted_at.is_some();
        self.entries.insert(
            key,
            KconfigEntry {
                value: if deleted { None } else { value },
                immutable,
                expand: has_kconfig_flag(raw_key, 'e'),
            },
        );
        deleted && !had_entry
    }

    pub(crate) fn end_of_file(&mut self, fresh_tombstones: &[String]) {
        for key in fresh_tombstones {
            if self
                .entries
                .get(key)
                .is_some_and(|entry| entry.value.is_none())
            {
                self.entries.remove(key);
            }
        }
    }

    pub(crate) fn group_is_immutable(&self) -> bool {
        self.group_immutable
    }

    pub(crate) fn mark_group_immutable(&mut self) {
        self.group_immutable = true;
    }

    fn text(&self, key: &str) -> Option<&str> {
        self.entries
            .get(key)
            .and_then(|entry| entry.value.as_deref())
            .filter(|value| !value.is_empty())
    }

    fn needs_expansion(&self, key: &str) -> bool {
        self.entries.get(key).is_some_and(|entry| {
            entry.expand && entry.value.as_deref().is_some_and(|v| v.contains('$'))
        })
    }

    fn has(&self, key: &str) -> bool {
        self.entries
            .get(key)
            .is_some_and(|entry| entry.value.is_some())
    }

    fn reversed_exception(&self) -> bool {
        self.text(KEY_REVERSED_EXCEPTION).is_some_and(|value| {
            !KCONFIG_FALSE
                .iter()
                .any(|no| value.eq_ignore_ascii_case(no))
        })
    }

    fn reversed_exception_is_disputed(&self) -> bool {
        self.reversed_exception()
            && self
                .text(KEY_REVERSED_EXCEPTION)
                .is_some_and(|value| !atoi_is_nonzero(value))
    }
}

const KCONFIG_FALSE: [&str; 4] = ["false", "no", "off", "0"];

fn atoi_is_nonzero(value: &str) -> bool {
    let value = value.trim_ascii_start();
    let rest = value.strip_prefix(['+', '-']).unwrap_or(value);
    let digits = rest
        .find(|c: char| !c.is_ascii_digit())
        .map_or(rest, |end| &rest[..end]);
    digits.bytes().any(|byte| byte != b'0')
}

impl FromIterator<(String, String)> for KioslavercSettings {
    fn from_iter<I: IntoIterator<Item = (String, String)>>(iter: I) -> Self {
        let mut settings = Self::new();
        for (key, value) in iter {
            settings.insert(&key, value);
        }
        settings
    }
}

pub(crate) fn normalize_key(key: &str) -> &str {
    let key = key.trim_ascii();
    match key.find("[$") {
        Some(index) if key.ends_with(']') => &key[..index],
        _ => key,
    }
}

pub(crate) fn has_kconfig_flag(name: &str, flag: char) -> bool {
    kconfig_flags(name).contains(flag)
}

fn kconfig_flags(name: &str) -> &str {
    let Some(start) = name.find("[$") else {
        return "";
    };
    let tail = &name[start + 2..];
    tail.find(']').map_or("", |end| &tail[..end])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KdeConfig {
    pub(crate) record: SourceRecord,
    pub(crate) dropped: Vec<RejectedValue>,
}

pub(crate) fn config_from_kioslaverc<F>(
    settings: &KioslavercSettings,
    env: F,
) -> Result<KdeConfig, Error>
where
    F: Fn(&str) -> Option<std::ffi::OsString>,
{
    let raw_kind = settings.text(KEY_PROXY_TYPE);
    let known = raw_kind
        .and_then(|value| value.trim_ascii().parse::<i64>().ok())
        .and_then(ProxyType::from_i64);
    let dropped = match (raw_kind, known) {
        (Some(raw), None) => vec![RejectedValue::new(
            RejectionKind::UnsupportedMapping,
            RejectionSource::Kioslaverc(KEY_PROXY_TYPE.to_owned()),
            raw,
        )],
        _ => Vec::new(),
    };
    let kind = known.unwrap_or(ProxyType::NoProxy);

    const SOURCE: ProxyConfigSource = ProxyConfigSource::Kioslaverc;
    let record = match kind {
        ProxyType::NoProxy => SourceRecord::direct(SOURCE),
        ProxyType::WpadProxy => SourceRecord::auto_detect(SOURCE),
        ProxyType::PacProxy => pac_record(settings),
        ProxyType::ManualProxy => manual_record(settings)?,
        ProxyType::EnvVarProxy => env_record(settings, env)?,
    };
    Ok(KdeConfig { record, dropped })
}

pub(crate) fn configured_from_kioslaverc<F>(
    settings: &KioslavercSettings,
    env: F,
) -> Result<Option<KdeConfig>, Error>
where
    F: Fn(&str) -> Option<std::ffi::OsString>,
{
    if !settings.has(KEY_PROXY_TYPE) {
        return Ok(None);
    }
    config_from_kioslaverc(settings, env).map(Some)
}

fn pac_record(settings: &KioslavercSettings) -> SourceRecord {
    const SOURCE: ProxyConfigSource = ProxyConfigSource::Kioslaverc;
    let Some(script) = settings.text(KEY_CONFIG_SCRIPT) else {
        return SourceRecord::direct(SOURCE);
    };
    let unusable = |kind| {
        SourceRecord::unusable_script(
            SOURCE,
            RejectedValue::new(
                kind,
                RejectionSource::Kioslaverc(KEY_CONFIG_SCRIPT.to_owned()),
                script,
            ),
        )
    };
    if settings.needs_expansion(KEY_CONFIG_SCRIPT) {
        return unusable(RejectionKind::UnsupportedMapping);
    }
    match parse_script_location(script) {
        Ok(url) => SourceRecord::pac(SOURCE, url),
        #[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
        Err(err) => {
            crate::trace::warning!(
                error = %err,
                "kioslaverc Proxy Config Script is not a URL or an absolute path; \
                 every request fails to resolve"
            );
            unusable(RejectionKind::InvalidProxyEndpoint)
        }
    }
}

fn parse_script_location(script: &str) -> Result<Url, url::ParseError> {
    if let Ok(url) = Url::parse(script) {
        return Ok(url);
    }
    if !script.starts_with('/') {
        return Err(url::ParseError::RelativeUrlWithoutBase);
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut path = String::with_capacity(script.len());
    for byte in script.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=/".contains(&byte) {
            path.push(char::from(byte));
        } else {
            path.push('%');
            path.push(char::from(HEX[usize::from(byte >> 4)]));
            path.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    Url::parse(&format!("file://{path}"))
}

fn manual_record(settings: &KioslavercSettings) -> Result<SourceRecord, Error> {
    const SOURCE: ProxyConfigSource = ProxyConfigSource::Kioslaverc;
    let mut per_scheme = HashMap::new();
    let mut rejected = Vec::new();
    for slot in &SLOTS {
        let Some(raw) = settings.text(slot.key) else {
            continue;
        };
        let attributed_scheme = crate::parse::scope_of_a_drop(slot.scheme);
        if settings.needs_expansion(slot.key) {
            rejected.push(
                RejectedValue::new(
                    RejectionKind::UnsupportedMapping,
                    RejectionSource::Kioslaverc(slot.key.to_owned()),
                    raw,
                )
                .for_scheme(Some(attributed_scheme)),
            );
            continue;
        }
        let endpoint = match crate::parse::parse_stored_slot(
            &normalize_address(raw),
            slot.scheme,
            slot.default_port,
        ) {
            Ok(endpoint) => endpoint,
            #[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
            Err(err) => {
                crate::trace::warning!(
                    error = %crate::trace::SafeError(&err),
                    "kioslaverc <scheme>Proxy value does not parse"
                );
                rejected.push(
                    RejectedValue::new(
                        RejectionKind::InvalidProxyEndpoint,
                        RejectionSource::Kioslaverc(slot.key.to_owned()),
                        raw,
                    )
                    .for_scheme(Some(attributed_scheme)),
                );
                continue;
            }
        };
        per_scheme.insert(slot.scheme, ProxyEntry::Use(endpoint));
    }

    crate::parse::apply_socks_catch_all(&mut per_scheme);

    if per_scheme.is_empty() && rejected.is_empty() {
        return Ok(SourceRecord::direct(SOURCE));
    }
    let bypass = bypass_from(settings)?;
    Ok(SourceRecord::manual(SOURCE, ManualProxy::new(per_scheme, bypass)).with_rejected(rejected))
}

fn env_record<F>(settings: &KioslavercSettings, env: F) -> Result<SourceRecord, Error>
where
    F: Fn(&str) -> Option<std::ffi::OsString>,
{
    let env = |name: &str| env(name).map(|value| value.to_string_lossy().into_owned());
    let in_cgi = env(crate::env::CGI_MARKER_VAR).is_some_and(|method| !method.is_empty());
    let mut vars: Vec<(String, String)> = Vec::new();
    let mut names: Vec<(&str, &str)> = Vec::new();
    let mut skipped = Vec::new();
    for slot in &SLOTS {
        let Some(name) = settings.text(slot.key) else {
            continue;
        };
        let Some(canonical) = slot.env_var else {
            warn_skipped_env_var_scheme(slot.key, name);
            skipped.push(
                RejectedValue::new(
                    RejectionKind::UnsupportedMapping,
                    RejectionSource::Kioslaverc(slot.key.to_owned()),
                    format!("{}={name}", slot.key),
                )
                .for_scheme(Some(crate::parse::scope_of_a_drop(slot.scheme))),
            );
            continue;
        };
        if settings.needs_expansion(slot.key) {
            skipped.push(
                RejectedValue::new(
                    RejectionKind::UnsupportedMapping,
                    RejectionSource::Kioslaverc(slot.key.to_owned()),
                    name,
                )
                .for_scheme(Some(slot.scheme)),
            );
            continue;
        }
        let Some(value) = env(name) else {
            continue;
        };
        if in_cgi && forgeable_by_a_request_header(name) {
            return Err(Error::CgiHttpProxy {
                variable: name.to_owned(),
            });
        }
        vars.push((canonical.to_owned(), value));
        names.push((canonical, name));
    }
    let mut no_proxy_for = None;
    let mut unexpanded_no_proxy_for = None;
    if let Some(name) = settings.text(KEY_NO_PROXY_FOR) {
        if settings.needs_expansion(KEY_NO_PROXY_FOR) {
            unexpanded_no_proxy_for = Some(RejectedValue::new(
                RejectionKind::UnsupportedMapping,
                RejectionSource::Kioslaverc(KEY_NO_PROXY_FOR.to_owned()),
                name,
            ));
        } else if let Some(value) = env(name) {
            if in_cgi && forgeable_by_a_request_header(name) {
                return Err(Error::CgiHttpProxy {
                    variable: name.to_owned(),
                });
            }
            no_proxy_for = Some(value.clone());
            vars.push(("no_proxy".to_owned(), value));
        }
    }

    let resolved = ProxyEnv::from_vars(vars)?;
    let collapses = resolved.is_empty() && skipped.is_empty();
    let mut rejected: Vec<_> = resolved
        .rejected()
        .iter()
        .map(|value| match value.source() {
            RejectionSource::EnvironmentVariable(var) => names
                .iter()
                .find(|(canonical, _)| canonical == var)
                .map_or_else(
                    || value.clone(),
                    |(_, name)| {
                        value
                            .clone()
                            .with_source(RejectionSource::EnvironmentVariable((*name).to_owned()))
                    },
                ),
            _ => value.clone(),
        })
        .collect();
    rejected.extend(skipped);

    const SOURCE: ProxyConfigSource = ProxyConfigSource::KioslavercEnv;
    let record = if collapses {
        SourceRecord::direct(SOURCE)
    } else {
        let mut bypass = no_proxy_for.as_deref().map_or_else(
            || BypassRules::for_dialect(BypassDialect::Kde),
            parse::kde_no_proxy_for,
        );
        bypass.rejected.extend(unexpanded_no_proxy_for);
        let mut per_scheme = resolved.per_scheme().clone();
        per_scheme.retain(|_, entry| !matches!(entry, ProxyEntry::Unusable(_)));
        SourceRecord::manual(SOURCE, ManualProxy::new(per_scheme, bypass)).with_rejected(rejected)
    };
    Ok(record)
}

fn forgeable_by_a_request_header(name: &str) -> bool {
    name.get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("HTTP_"))
}

#[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
fn warn_skipped_env_var_scheme(key: &str, name: &str) {
    crate::trace::warning!(
        key = %key,
        variable = %crate::util::redact_offending_token(name),
        "kioslaverc: ProxyType=4 names an unsupported scheme environment variable; \
         recording it in rejected"
    );
}

fn bypass_from(settings: &KioslavercSettings) -> Result<BypassRules, Error> {
    let mut rules = match settings.text(KEY_NO_PROXY_FOR) {
        Some(list) if settings.needs_expansion(KEY_NO_PROXY_FOR) => {
            let mut rules = BypassRules::for_dialect(BypassDialect::Kde);
            rules.rejected.push(RejectedValue::new(
                RejectionKind::UnsupportedMapping,
                RejectionSource::Kioslaverc(KEY_NO_PROXY_FOR.to_owned()),
                list,
            ));
            rules
        }
        Some(list) => parse::kde_no_proxy_for(list),
        None => BypassRules::for_dialect(BypassDialect::Kde),
    };
    if settings.reversed_exception() {
        rules.reversed_exceptions = true;
        if rules.patterns.is_empty() && rules.rejected.is_empty() {
            warn_empty_reversed_exception();
        }
        if settings.reversed_exception_is_disputed() {
            warn_reversed_exception_disputed();
        }
    }
    Ok(rules)
}

fn warn_reversed_exception_disputed() {
    crate::trace::warning!(
        key = KEY_REVERSED_EXCEPTION,
        "kioslaverc: ReversedException is treated as true here, \
         but other clients may read it as false"
    );
}

fn warn_empty_reversed_exception() {
    crate::trace::warning!(
        key = KEY_REVERSED_EXCEPTION,
        list = KEY_NO_PROXY_FOR,
        "kioslaverc: ReversedException is set with an empty NoProxyFor; \
         every destination resolves Direct"
    );
}

fn normalize_address(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim();
    if let Some((host, port)) = trimmed.rsplit_once(char::is_whitespace) {
        let host = host.trim();
        if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            let (prefix, rest) = match host.split_once("://") {
                Some((scheme, rest)) => (&host[..scheme.len() + 3], rest),
                None => ("", host),
            };
            let (authority, tail) = match rest.find(['/', '?', '#']) {
                Some(cut) if !rest[cut..].contains('@') => rest.split_at(cut),
                _ => (rest, ""),
            };
            let (userinfo, bare) = match authority.rfind('@') {
                Some(at) => authority.split_at(at + 1),
                None => ("", authority),
            };
            if bare.parse::<Ipv6Addr>().is_ok() {
                return Cow::Owned(format!("{prefix}{userinfo}[{bare}]:{port}{tail}"));
            }
            return Cow::Owned(format!("{prefix}{authority}:{port}{tail}"));
        }
    }
    Cow::Borrowed(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::{ProxyEndpoint, ProxyScheme};
    use crate::settings::{Effective, PacSource};

    #[test]
    fn debug_masks_a_credential_in_a_key_or_a_value() {
        const SECRET: &str = "s3cr3t-hunter2-do-not-print";
        let mut settings = KioslavercSettings::new();
        settings.insert(
            "httpProxy",
            format!("https://alice:{SECRET}@wpad.corp:8080/proxy.pac"),
        );
        settings.insert(
            &format!("https://alice:{SECRET}@wpad.corp/proxy.pac?a"),
            "1",
        );
        settings.insert("ftpProxy", "http://proxy.corp:8080");
        let rendered = format!("{settings:?}");
        assert!(!rendered.contains(SECRET), "{rendered}");
        for kept in ["wpad.corp", "***", "ftpProxy", "proxy.corp"] {
            assert!(rendered.contains(kept), "{kept:?} is gone: {rendered}");
        }
    }

    macro_rules! kioslaverc {
        ($($key:literal => $value:literal),* $(,)?) => {{
            #[allow(unused_mut)]
            let mut settings = KioslavercSettings::new();
            $(settings.insert($key, $value);)*
            settings
        }};
    }

    fn no_env(_: &str) -> Option<std::ffi::OsString> {
        None
    }

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<std::ffi::OsString> + use<> {
        let map: HashMap<String, std::ffi::OsString> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).into()))
            .collect();
        move |name: &str| map.get(name).cloned()
    }

    #[cfg(unix)]
    fn not_unicode() -> std::ffi::OsString {
        std::os::unix::ffi::OsStringExt::from_vec(vec![0xff])
    }
    #[cfg(windows)]
    fn not_unicode() -> std::ffi::OsString {
        std::os::windows::ffi::OsStringExt::from_wide(&[0xD800])
    }

    fn record_of(settings: &KioslavercSettings) -> SourceRecord {
        config_from_kioslaverc(settings, no_env).unwrap().record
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
    fn kconfig_markers_are_normalised() {
        assert_eq!(
            normalize_key("Proxy Config Script[$e]"),
            "Proxy Config Script"
        );
        assert_eq!(normalize_key("httpProxy"), "httpProxy");
        assert_eq!(normalize_key("  ProxyType  "), "ProxyType");
        assert_eq!(
            normalize_key("Proxy Config Script [$e]"),
            "Proxy Config Script "
        );
        assert_eq!(
            normalize_key("Proxy Config Script[$ie]"),
            "Proxy Config Script"
        );
        assert_eq!(normalize_key("httpProxy[$i]"), "httpProxy");
        assert_eq!(normalize_key("weird[$e"), "weird[$e");

        assert!(has_kconfig_flag("Proxy Config Script[$ie]", 'i'));
        assert!(has_kconfig_flag("Proxy Config Script[$ie]", 'e'));
        assert!(!has_kconfig_flag("Proxy Config Script[$e]", 'i'));
    }

    #[test]
    fn an_empty_section_is_direct() {
        let settings = KioslavercSettings::new();
        assert_eq!(record_of(&settings).effective(), Effective::Direct);
    }

    #[test]
    fn a_proxy_type_that_is_present_but_blank_still_configures_the_store() {
        let blank = kioslaverc! { "ProxyType" => "" };
        let configured = configured_from_kioslaverc(&blank, no_env)
            .unwrap()
            .expect("a `ProxyType` line, even an empty one, is a configured store");
        assert_eq!(configured.record.effective(), Effective::Direct);
        assert_eq!(configured.record.source, ProxyConfigSource::Kioslaverc);

        let other_keys_only = kioslaverc! { "httpProxy" => "http://proxy.corp:8080" };
        assert!(
            configured_from_kioslaverc(&other_keys_only, no_env)
                .unwrap()
                .is_none(),
            "no `ProxyType` at all is the unconfigured store"
        );
    }

    #[test]
    fn proxy_type_zero_is_direct_and_ignores_other_keys() {
        let with_keys = kioslaverc! {
            "ProxyType" => "0",
            "httpProxy" => "http://proxy.corp:8080",
        };
        assert_eq!(record_of(&with_keys).effective(), Effective::Direct);

        let bare = kioslaverc! { "ProxyType" => "0" };
        let config = configured_from_kioslaverc(&bare, no_env)
            .unwrap()
            .expect("an explicit ProxyType=0 is a decision, not an absent store");
        assert_eq!(config.record.source, ProxyConfigSource::Kioslaverc);
        assert_eq!(config.record.effective(), Effective::Direct);
    }

    #[test]
    fn proxy_type_three_is_wpad() {
        let settings = kioslaverc! { "ProxyType" => "3" };
        assert_eq!(record_of(&settings).effective(), Effective::AutoDetect);
    }

    #[test]
    fn a_proxy_type_padded_by_an_escape_is_read_as_kde_reads_it() {
        for value in [" 3", "3\t", " 3 "] {
            let mut settings = KioslavercSettings::new();
            settings.insert("ProxyType", value);
            assert_eq!(
                record_of(&settings).effective(),
                Effective::AutoDetect,
                "{value:?}"
            );
        }
    }

    #[test]
    fn an_unknown_proxy_type_is_direct() {
        let settings = kioslaverc! { "ProxyType" => "9", "httpProxy" => "http://p:1" };
        assert_eq!(record_of(&settings).effective(), Effective::Direct);
        let dropped = config_from_kioslaverc(&settings, no_env).unwrap().dropped;
        assert_eq!(dropped.len(), 1, "{dropped:?}");
        assert_eq!(dropped[0].redacted_input(), "9");
        assert_eq!(dropped[0].affected_scheme(), None);
        assert_eq!(
            dropped[0].source(),
            &RejectionSource::Kioslaverc("ProxyType".to_owned())
        );
        for known in ["0", " 1 ", "3"] {
            let mut settings = kioslaverc! { "httpProxy" => "http://p:1" };
            settings.insert("ProxyType", known);
            assert_eq!(
                config_from_kioslaverc(&settings, no_env).unwrap().dropped,
                [],
                "{known:?}"
            );
        }

        let bare = kioslaverc! { "ProxyType" => "9" };
        assert_eq!(
            configured_from_kioslaverc(&bare, no_env)
                .unwrap()
                .map(|config| config.record.effective().is_direct()),
            Some(true)
        );
    }

    #[test]
    fn an_unexpanded_reference_is_rejected_not_reported_as_a_host() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy[$e]" => "$PROXY_WATCH_KDE_TEST:8080",
        };
        let record = record_of(&settings);
        assert!(
            endpoint(&record, Scheme::Http).is_none(),
            "`$PROXY_WATCH_KDE_TEST` is a variable name, not a host: {record:?}"
        );
        assert_eq!(
            record.rejected()[0].redacted_input(),
            "$PROXY_WATCH_KDE_TEST:8080"
        );
        assert_eq!(
            record.rejected()[0].kind(),
            RejectionKind::UnsupportedMapping
        );
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn an_unexpanded_http_proxy_is_reported_rather_than_resolved_direct() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy[$e]" => "$PROXY_WATCH_KDE_TEST:8080",
        };
        let record = record_of(&settings);
        assert_eq!(record.rejected()[0].affected_scheme(), Some(Scheme::Http));
        let config = crate::ProxyConfig::from_records(vec![record]);
        let url = url::Url::parse("http://intranet.corp/x").unwrap();
        let err = crate::resolve(&config, &url).unwrap_err();
        assert!(
            matches!(&err, crate::Error::ProxyEntryUnusable { scheme, .. }
                if *scheme == Scheme::Http),
            "{err:?}"
        );
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn an_unusable_socks_entry_is_reported_for_a_scheme_it_would_have_covered() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpsProxy" => "",
            "socksProxy" => "not a host with spaces",
        };
        let config = crate::ProxyConfig::from_records(vec![record_of(&settings)]);
        let url = url::Url::parse("https://intranet.corp/x").unwrap();
        let err = crate::resolve(&config, &url).unwrap_err();
        assert!(
            matches!(&err, crate::Error::ProxyEntryUnusable { scheme, .. }
                if *scheme == Scheme::All),
            "{err:?}"
        );
    }

    #[test]
    fn an_expansion_flag_over_a_plain_value_changes_nothing() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy[$e]" => "http://proxy.corp:8080",
        };
        assert_eq!(
            endpoint(&record_of(&settings), Scheme::Http)
                .unwrap()
                .authority(),
            "proxy.corp:8080"
        );
    }

    #[test]
    fn a_dollar_sign_without_the_expansion_flag_is_an_ordinary_value() {
        let settings = kioslaverc! {
            "ProxyType" => "2",
            "Proxy Config Script" => "http://wpad.corp/proxy.pac?for=$site",
        };
        match record_of(&settings).effective() {
            Effective::Pac(PacSource::Url(url)) => {
                assert_eq!(url.as_str(), "http://wpad.corp/proxy.pac?for=$site");
            }
            other => panic!("expected Pac, got {other:?}"),
        }
    }

    #[test]
    fn proxy_type_two_reads_the_config_script() {
        let settings = kioslaverc! {
            "ProxyType" => "2",
            "Proxy Config Script[$e]" => "http://wpad.corp/proxy.pac",
        };
        match record_of(&settings).effective() {
            Effective::Pac(PacSource::Url(url)) => {
                assert_eq!(url.as_str(), "http://wpad.corp/proxy.pac")
            }
            other => panic!("expected Pac, got {other:?}"),
        }
    }

    #[test]
    fn a_config_script_path_becomes_a_file_url() {
        let settings = kioslaverc! {
            "ProxyType" => "2",
            "Proxy Config Script" => "/home/alice/proxy.pac",
        };
        match record_of(&settings).effective() {
            Effective::Pac(PacSource::Url(url)) => {
                assert_eq!(url.scheme(), "file");
                assert!(url.path().ends_with("/home/alice/proxy.pac"));
            }
            other => panic!("expected Pac, got {other:?}"),
        }
    }

    #[test]
    fn a_relative_config_script_reads_as_a_record_naming_no_slot() {
        let settings = kioslaverc! { "ProxyType" => "2", "Proxy Config Script" => "proxy.pac" };
        let record = config_from_kioslaverc(&settings, no_env).unwrap().record;
        assert!(
            matches!(
                record.settings.pac,
                Some(crate::settings::PacSource::Unusable(_))
            ),
            "{record:?}"
        );
        let record = record_of(&settings);
        assert!(endpoint(&record, Scheme::Http).is_none(), "{record:?}");
        let rejected = record.rejected();
        assert_eq!(rejected[0].kind(), RejectionKind::InvalidProxyEndpoint);
        assert_eq!(rejected[0].affected_scheme(), None);
        assert_eq!(
            rejected[0].source(),
            &RejectionSource::Kioslaverc(KEY_CONFIG_SCRIPT.to_owned())
        );
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn a_relative_config_script_fails_every_resolve() {
        let settings = kioslaverc! { "ProxyType" => "2", "Proxy Config Script" => "proxy.pac" };
        let config = crate::ProxyConfig::from_records(vec![record_of(&settings)]);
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
    fn an_unexpanded_config_script_is_rejected_rather_than_reported_as_a_dead_url() {
        assert!(
            Url::parse("file:///home/$USER/proxy.pac").is_ok(),
            "the literal has to parse, or the fold would not be silent"
        );
        let settings = kioslaverc! {
            "ProxyType" => "2",
            "Proxy Config Script[$e]" => "/home/$USER/proxy.pac",
        };
        let record = record_of(&settings);
        assert!(
            !matches!(record.effective(), Effective::Pac(PacSource::Url(_))),
            "a script path this crate will not expand is not a script URL: {record:?}"
        );
        assert_eq!(
            record.rejected()[0].redacted_input(),
            "/home/$USER/proxy.pac"
        );
        assert_eq!(
            record.rejected()[0].kind(),
            RejectionKind::UnsupportedMapping
        );
    }

    #[cfg(feature = "resolve")]
    #[test]
    fn an_unexpanded_config_script_does_not_resolve_direct() {
        let settings = kioslaverc! {
            "ProxyType" => "2",
            "Proxy Config Script[$e]" => "/home/$USER/proxy.pac",
        };
        let config = crate::ProxyConfig::from_records(vec![record_of(&settings)]);
        for u in [
            "http://intranet.corp/x",
            "http://localhost/",
            "http://127.0.0.1/",
            "http://169.254.1.1/",
        ] {
            let url = url::Url::parse(u).unwrap();
            let err = crate::resolve(&config, &url).unwrap_err();
            assert!(
                matches!(&err, crate::Error::PacUnusable { .. }),
                "{u}: {err:?}"
            );
        }
    }

    #[test]
    fn an_unexpanded_env_var_name_is_recorded_rather_than_looked_up_literally() {
        let settings = kioslaverc! {
            "ProxyType" => "4",
            "httpProxy[$e]" => "$PROXY_WATCH_NAME_OF_A_VAR",
        };
        let record =
            config_from_kioslaverc(&settings, env_of(&[("PROXY_WATCH_NAME_OF_A_VAR", "x")]))
                .unwrap()
                .record;
        assert!(endpoint(&record, Scheme::Http).is_none(), "{record:?}");
        assert_eq!(
            record.rejected()[0].kind(),
            RejectionKind::UnsupportedMapping
        );
        assert_eq!(record.rejected()[0].affected_scheme(), Some(Scheme::Http));
    }

    #[test]
    fn an_unexpanded_env_no_proxy_for_is_rejected_rather_than_looked_up_literally() {
        let settings = kioslaverc! {
            "ProxyType" => "4",
            "httpProxy" => "CORP_PROXY",
            "NoProxyFor[$e]" => "$MY_NO_PROXY",
        };
        let record = config_from_kioslaverc(
            &settings,
            env_of(&[
                ("CORP_PROXY", "http://proxy.corp:8080"),
                ("$MY_NO_PROXY", "example.net"),
            ]),
        )
        .unwrap()
        .record;
        let bypass = &manual(&record).bypass;
        assert!(bypass.patterns.is_empty(), "{:?}", bypass.patterns);
        assert_eq!(bypass.rejected.len(), 1, "{:?}", bypass.rejected);
        assert_eq!(bypass.rejected[0].kind(), RejectionKind::UnsupportedMapping);
        assert_eq!(
            bypass.rejected[0].source(),
            &RejectionSource::Kioslaverc("NoProxyFor".to_owned())
        );
    }

    #[test]
    fn an_unparseable_env_value_names_the_variable_the_file_names() {
        let settings = kioslaverc! { "ProxyType" => "4", "httpProxy" => "CORP_PROXY" };
        let record = config_from_kioslaverc(&settings, env_of(&[("CORP_PROXY", "h:-1")]))
            .unwrap()
            .record;
        let named = RejectionSource::EnvironmentVariable("CORP_PROXY".to_owned());
        assert_eq!(record.rejected()[0].source(), &named);
        match manual(&record).entry_for(Scheme::Http) {
            Some(ProxyEntry::Unusable(value)) => assert_eq!(value.source(), &named),
            other => panic!("expected the renamed value in the slot, got {other:?}"),
        }
    }

    #[test]
    fn a_config_script_path_keeps_the_bytes_url_syntax_would_have_taken() {
        for path in [
            "/home/a#b/proxy.pac",
            "/home/a?b/proxy.pac",
            "/home/a\\b/proxy.pac",
            "/home/a\tb/proxy.pac",
            "/home/a\nb/proxy.pac",
            "/home/a%2Fb/proxy.pac",
            "/home/proxy.pac\u{1}",
            "/c|/proxy.pac",
        ] {
            let mut settings = KioslavercSettings::new();
            settings.insert("ProxyType", "2");
            settings.insert(KEY_CONFIG_SCRIPT, path);
            match record_of(&settings).effective() {
                Effective::Pac(PacSource::Url(url)) => assert_eq!(
                    crate::util::percent_decode(url.path()),
                    path,
                    "{path:?} did not survive the splice into a file: URL"
                ),
                other => panic!("expected Pac for {path:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn proxy_type_two_without_a_script_is_direct() {
        let settings = kioslaverc! { "ProxyType" => "2" };
        assert_eq!(record_of(&settings).effective(), Effective::Direct);
    }

    #[test]
    fn manual_entries_map_onto_their_schemes() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "http://http.corp:3128",
            "httpsProxy" => "http://https.corp:3129",
            "ftpProxy" => "http://ftp.corp:3130",
            "socksProxy" => "socks://socks.corp:1081",
        };
        let record = record_of(&settings);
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
        assert_eq!(
            endpoint(&record, Scheme::Socks).unwrap().authority(),
            "socks.corp:1081"
        );
    }

    #[test]
    fn the_legacy_space_separated_form_is_accepted() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "proxy.corp 3128",
        };
        assert_eq!(
            endpoint(&record_of(&settings), Scheme::Http)
                .unwrap()
                .authority(),
            "proxy.corp:3128"
        );
    }

    #[test]
    fn every_slot_reads_a_scheme_and_a_space_separated_port() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "ftpProxy" => "ftp://proxy.corp 8080",
            "httpProxy" => "http://proxy.corp 8080",
            "httpsProxy" => "http://proxy.corp 8080",
            "socksProxy" => "socks://proxy.corp 8080",
        };
        let record = config_from_kioslaverc(&settings, no_env).unwrap().record;
        for scheme in [Scheme::Http, Scheme::Https, Scheme::Socks] {
            let endpoint = endpoint(&record, scheme).unwrap();
            assert_eq!(endpoint.authority(), "proxy.corp:8080", "{scheme}");
        }
        assert_eq!(
            endpoint(&record, Scheme::Socks).unwrap().scheme,
            ProxyScheme::Socks5h
        );

        let rejected = record.rejected();
        assert_eq!(rejected.len(), 1, "{rejected:?}");
        assert_eq!(rejected[0].redacted_input(), "ftp://proxy.corp 8080");
        assert_eq!(rejected[0].kind(), RejectionKind::InvalidProxyEndpoint);
        assert_eq!(
            rejected[0].source(),
            &RejectionSource::Kioslaverc("ftpProxy".to_owned())
        );
        assert_eq!(
            endpoint(&record, Scheme::Ftp).unwrap().authority(),
            "proxy.corp:8080"
        );
    }

    #[test]
    fn a_version_written_into_the_value_beats_the_socks5_default() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "socksProxy" => "socks4://socks.corp 1080",
        };
        assert_eq!(
            endpoint(&record_of(&settings), Scheme::Socks)
                .unwrap()
                .scheme,
            ProxyScheme::Socks4
        );
    }

    #[test]
    fn a_socks5_scheme_in_the_file_has_the_proxy_look_the_name_up() {
        let with_socks5 = kioslaverc! {
            "ProxyType" => "1",
            "socksProxy" => "socks5://socks.corp 1080",
        };
        let with_socks5h = kioslaverc! {
            "ProxyType" => "1",
            "socksProxy" => "socks5h://socks.corp:1080",
        };
        for settings in [with_socks5, with_socks5h] {
            assert_eq!(
                endpoint(&record_of(&settings), Scheme::Socks)
                    .unwrap()
                    .scheme,
                ProxyScheme::Socks5h,
                "{settings:?}"
            );
        }
    }

    #[test]
    fn a_value_without_a_port_uses_the_source_default() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "proxy.corp",
            "socksProxy" => "socks.corp",
        };
        let record = record_of(&settings);
        assert_eq!(endpoint(&record, Scheme::Http).unwrap().port, 80);
        let socks = endpoint(&record, Scheme::Socks).unwrap();
        assert_eq!(socks.port, 1080);
        assert_eq!(socks.scheme, ProxyScheme::Socks5h);
    }

    #[test]
    fn an_empty_value_leaves_no_entry_like_an_absent_key() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "proxy.corp:3128",
            "ftpProxy" => "",
        };
        let record = record_of(&settings);
        assert!(entry(&record, Scheme::Ftp).is_none());
        assert!(entry(&record, Scheme::Https).is_none());
    }

    #[test]
    fn a_socks_entry_catches_every_scheme_that_named_nothing() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "http.corp 3128",
            "ftpProxy" => "",
            "socksProxy" => "socks.corp 1081",
        };
        let record = record_of(&settings);
        assert_eq!(
            endpoint(&record, Scheme::Http).unwrap().authority(),
            "http.corp:3128",
            "a scheme with its own proxy is never overridden by the catch-all"
        );
        for scheme in [Scheme::Https, Scheme::Ftp] {
            let endpoint = endpoint(&record, scheme).unwrap_or_else(|| {
                panic!("{scheme} named no proxy, so the SOCKS entry must carry it")
            });
            assert_eq!(endpoint.authority(), "socks.corp:1081");
            assert_eq!(endpoint.scheme, ProxyScheme::Socks5h);
        }
    }

    #[test]
    fn manual_with_only_empty_values_is_direct() {
        let settings = kioslaverc! { "ProxyType" => "1", "httpProxy" => "", "ftpProxy" => "" };
        assert_eq!(record_of(&settings).effective(), Effective::Direct);
    }

    #[test]
    fn malformed_scheme_hosts_are_dropped_and_recorded() {
        for label in ["mixed", "only_malformed", "masked"] {
            let settings = match label {
                "mixed" => kioslaverc! {
                    "ProxyType" => "1",
                    "httpProxy" => "http.corp:3128",
                    "httpsProxy" => "not a host with spaces",
                    "ftpProxy" => "ftp.corp:3130",
                },
                "only_malformed" => kioslaverc! {
                    "ProxyType" => "1",
                    "httpProxy" => "not a host with spaces",
                },
                "masked" => kioslaverc! {
                    "ProxyType" => "1",
                    "httpProxy" => "http://alice:hunter2@bad host:8080",
                },
                _ => unreachable!(),
            };
            let record = record_of(&settings);
            match label {
                "mixed" => {
                    assert_eq!(
                        endpoint(&record, Scheme::Http).unwrap().authority(),
                        "http.corp:3128"
                    );
                    assert_eq!(
                        endpoint(&record, Scheme::Ftp).unwrap().authority(),
                        "ftp.corp:3130"
                    );
                    assert!(endpoint(&record, Scheme::Https).is_none());
                    assert_eq!(
                        record.rejected()[0].redacted_input(),
                        "not a host with spaces"
                    );
                }
                "only_malformed" => {
                    assert!(!record.effective().is_direct());
                    assert!(endpoint(&record, Scheme::Http).is_none());
                    assert_eq!(
                        record.rejected()[0].redacted_input(),
                        "not a host with spaces"
                    );
                }
                "masked" => {
                    assert_eq!(
                        record.rejected()[0].redacted_input(),
                        "http://***@bad host:8080"
                    );
                }
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn no_proxy_for_becomes_bypass_rules() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "http://proxy.corp:8080",
            "NoProxyFor" => "localhost,.corp.example,10.0.0.0/8",
        };
        let record = record_of(&settings);
        let bypass = &manual(&record).bypass;
        assert!(bypass.matches_authority("api.corp.example"));
        assert!(bypass.matches_authority("10.1.2.3"));
        assert!(!bypass.matches_authority("example.net"));
        assert!(!bypass.reversed_exceptions);
    }

    #[test]
    fn a_no_proxy_for_entry_with_an_empty_port_is_recorded_rather_than_stored() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "http://proxy.corp:8080",
            "NoProxyFor" => "example.test:,10.0.0.1:,corp.example",
        };
        let record = record_of(&settings);
        let bypass = &manual(&record).bypass;
        assert!(!bypass.matches_authority("example.test"));
        assert!(!bypass.matches_authority("10.0.0.1:8080"));
        assert!(bypass.matches_authority("corp.example"));
        assert_eq!(bypass.rejected.len(), 2, "{:?}", bypass.rejected);
    }

    #[test]
    fn a_semicolon_does_not_separate_a_no_proxy_for_list() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "http://proxy.corp:8080",
            "NoProxyFor" => "a.example;b.example",
        };
        let record = record_of(&settings);
        let bypass = &manual(&record).bypass;
        assert_eq!(bypass.patterns.len(), 1);
        assert!(!bypass.matches_authority("a.example"));
        assert!(!bypass.matches_authority("b.example"));
    }

    #[test]
    fn a_reversed_exception_with_no_list_sends_everything_direct() {
        for settings in [
            kioslaverc! {
                "ProxyType" => "1",
                "httpProxy" => "http://proxy.corp:8080",
                "ReversedException" => "1",
            },
            kioslaverc! {
                "ProxyType" => "1",
                "httpProxy" => "http://proxy.corp:8080",
                "NoProxyFor" => "",
                "ReversedException" => "1",
            },
        ] {
            let record = record_of(&settings);
            let bypass = &manual(&record).bypass;
            assert!(bypass.reversed_exceptions);
            assert!(bypass.patterns.is_empty());
            assert!(bypass.rejected.is_empty());
            for host in ["example.net", "api.corp.example", "10.1.2.3"] {
                assert!(
                    bypass.matches_authority(host),
                    "{host} must be direct: an empty reversed list names no destination \
                     that uses the proxy"
                );
            }
        }
    }

    #[test]
    fn proxy_type_4_ignores_reversed_exception() {
        let settings = kioslaverc! {
            "ProxyType" => "4",
            "httpProxy" => "MY_HTTP_PROXY",
            "NoProxyFor" => "MY_NO_PROXY",
            "ReversedException" => "1",
        };
        let record = env_record(&settings, |name| match name {
            "MY_HTTP_PROXY" => Some("http://proxy.corp:8080".into()),
            "MY_NO_PROXY" => Some("localhost,127.0.0.1,api.corp.example,example.com.".into()),
            _ => None,
        })
        .expect("env record");
        let bypass = &manual(&record).bypass;
        assert!(!bypass.matches_authority("example.com"));
        assert_eq!(bypass.rejected.len(), 1, "{:?}", bypass.rejected);
        assert!(
            !bypass.reversed_exceptions,
            "ProxyType=4 must not reverse: KIO's useRevProxy requires ManualProxy"
        );
        assert!(!bypass.matches_authority("example.net"));
        assert!(bypass.matches_authority("api.corp.example"));
        assert_eq!(bypass.implicit, crate::ImplicitBypass::Empty);
        assert!(!bypass.matches_authority("api.corp.example."));
        assert!(bypass.matches_authority("127.0.0.1"));
        assert!(!bypass.matches_authority("127.0.0.2"));
        assert!(!bypass.matches_authority("[::1]"));
        assert!(!bypass.matches_authority("169.254.169.254"));
        assert!(!bypass.matches_authority("[::ffff:127.0.0.1]"));
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a_named_variable_whose_value_is_not_unicode_does_not_read_back_as_direct() {
        let settings = kioslaverc! {
            "ProxyType" => "4",
            "httpProxy" => "MY_HTTP_PROXY",
        };
        let record = env_record(&settings, |name| {
            (name == "MY_HTTP_PROXY").then(not_unicode)
        })
        .expect("env record");
        assert!(
            !record.effective().is_direct(),
            "a present-but-unreadable value must not become \"no proxy configured\": {record:?}"
        );
    }

    #[test]
    fn an_unexpanded_no_proxy_for_is_rejected_rather_than_parsed_as_a_dead_pattern() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "http://proxy.corp:8080",
            "NoProxyFor[$e]" => "$MY_NO_PROXY",
        };
        let bypass = manual(&record_of(&settings)).bypass.clone();
        assert!(
            bypass.patterns.is_empty(),
            "the literal variable name must not become a pattern: {:?}",
            bypass.patterns
        );
        assert_eq!(
            bypass.rejected.len(),
            1,
            "the list has to be reported as unusable: {:?}",
            bypass.rejected
        );
        assert_eq!(
            bypass.rejected[0].source(),
            &RejectionSource::Kioslaverc("NoProxyFor".to_owned())
        );
    }

    #[test]
    fn an_unexpanded_reversed_no_proxy_for_does_not_send_every_destination_direct() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "http://proxy.corp:8080",
            "NoProxyFor[$e]" => "$MY_NO_PROXY",
            "ReversedException" => "1",
        };
        let bypass = manual(&record_of(&settings)).bypass.clone();
        assert!(bypass.reversed_exceptions);
        assert!(
            !bypass.matches_authority("example.net"),
            "an unusable inclusion list must not disable the proxy for everything"
        );
    }

    #[test]
    fn reversed_exception_inverts_the_list() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "http://proxy.corp:8080",
            "NoProxyFor" => ".corp.example",
            "ReversedException" => "1",
        };
        let record = record_of(&settings);
        let bypass = &manual(&record).bypass;
        assert!(bypass.reversed_exceptions);
        assert!(!bypass.matches_authority("api.corp.example"));
        assert!(bypass.matches_authority("example.net"));
        assert!(bypass.matches_authority("localhost"));
    }

    #[test]
    fn a_typo_in_a_reversed_no_proxy_for_list_does_not_silently_bypass_the_proxy() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "http://proxy.corp:8080",
            "NoProxyFor" => ".corp.example,10.0.0/8",
            "ReversedException" => "1",
        };
        let record = record_of(&settings);
        let bypass = &manual(&record).bypass;
        assert!(bypass.reversed_exceptions);
        assert_eq!(bypass.rejected[0].redacted_input(), "10.0.0/8");

        assert!(!bypass.matches_authority("10.1.2.3"));
        assert!(!bypass.matches_authority("example.net"));
        assert!(!bypass.matches_authority("api.corp.example"));
        assert!(!bypass.matches_authority("localhost"));
    }

    #[test]
    fn no_proxy_for_carries_no_implicit_bypass() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "http://proxy.corp:8080",
            "NoProxyFor" => "10.0.0.0/8,<local>",
        };
        let record = record_of(&settings);
        let bypass = &manual(&record).bypass;
        assert_eq!(bypass.implicit, crate::ImplicitBypass::Empty);
        for destination in [
            "localhost.",
            "127.0.0.1",
            "[::1]",
            "169.254.169.254",
            "[fe80::1]",
        ] {
            assert!(!bypass.matches_authority(destination), "{destination}");
        }
        assert!(bypass.matches_authority("10.1.2.3"));
        assert!(!bypass.matches_authority("[::ffff:10.1.2.3]"));
        let mapped = record_of(&kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "http://proxy.corp:8080",
            "NoProxyFor" => "::ffff:10.0.0.0/104",
        });
        let mapped = &manual(&mapped).bypass;
        assert!(!mapped.matches_authority("10.1.2.3"));
        assert!(mapped.matches_authority("[::ffff:10.1.2.3]"));
        assert!(!bypass.strip_trailing_dot);
        let dotted = record_of(&kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "http://proxy.corp:8080",
            "NoProxyFor" => "example.com.,10.0.0.0/8",
        });
        let dotted = &manual(&dotted).bypass;
        assert!(!dotted.matches_authority("example.com"));
        assert!(!dotted.matches_authority("www.example.com"));
        assert_eq!(dotted.rejected.len(), 1, "{:?}", dotted.rejected);
        assert!(bypass.matches_authority("intranet"));
        assert!(bypass.matches_authority("localhost"));
        assert!(!bypass.matches_authority("intranet."));
    }

    #[test]
    fn a_non_decimal_ipv4_entry_is_refused_in_no_proxy_for() {
        for entry in [
            "012.1.2.3",
            "0xa.1.2.3",
            "10.66051",
            "192.168.1",
            "012.1.2.0/24",
            "010.1.2.0/24",
            "0xa.1.2.0/24",
        ] {
            let mut settings = kioslaverc! {
                "ProxyType" => "1",
                "httpProxy" => "http://proxy.corp:8080",
            };
            settings.insert("NoProxyFor", entry);
            let record = record_of(&settings);
            let bypass = &manual(&record).bypass;
            assert!(bypass.patterns.is_empty(), "{entry:?}: {bypass:?}");
            assert_eq!(bypass.rejected.len(), 1, "{entry:?}: {bypass:?}");
            assert!(!bypass.matches_authority("10.1.2.3"), "{entry:?}");
        }
        let decimal = record_of(&kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "http://proxy.corp:8080",
            "NoProxyFor" => "10.1.2.3",
        });
        let decimal = &manual(&decimal).bypass;
        assert!(decimal.rejected.is_empty(), "{decimal:?}");
        assert!(decimal.matches_authority("10.1.2.3"));
    }

    #[test]
    fn a_dialog_written_reversed_exception_is_applied() {
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "http://proxy.corp:8080",
            "NoProxyFor" => ".corp.example",
            "ReversedException" => "true",
        };
        let record = record_of(&settings);
        let bypass = &manual(&record).bypass;
        assert!(bypass.reversed_exceptions);
        assert!(!bypass.matches_authority("api.corp.example"));
        assert!(bypass.matches_authority("example.net"));
    }

    #[test]
    fn the_reversed_exception_flag_follows_kconfig() {
        let cases = [
            ("true", true, true),
            ("false", false, false),
            ("no", false, false),
            ("off", false, false),
            ("OFF", false, false),
            ("0", false, false),
            ("000", true, true),
            ("0x10", true, true),
            ("yes", true, true),
            ("on", true, true),
            ("maybe", true, true),
            ("1", true, false),
            ("2", true, false),
            ("007", true, false),
            ("1abc", true, false),
            ("-1", true, false),
            ("+1", true, false),
            (" 1", true, false),
            ("\"1\"", true, true),
            ("", false, false),
        ];
        for (value, applied, disputed) in cases {
            let mut settings = KioslavercSettings::new();
            settings.insert(KEY_REVERSED_EXCEPTION, value);
            assert_eq!(
                settings.reversed_exception(),
                applied,
                "ReversedException={value:?}"
            );
            assert_eq!(
                settings.reversed_exception_is_disputed(),
                disputed,
                "ReversedException={value:?}"
            );
        }

        let absent = kioslaverc! {};
        assert!(!absent.reversed_exception());
        assert!(!absent.reversed_exception_is_disputed());
    }

    #[test]
    fn env_var_proxy_dereferences_the_variable_names() {
        let settings = kioslaverc! {
            "ProxyType" => "4",
            "httpProxy" => "MY_HTTP_PROXY",
            "httpsProxy" => "MY_HTTPS_PROXY",
            "NoProxyFor" => "MY_NO_PROXY",
        };
        let env = env_of(&[
            ("MY_HTTP_PROXY", "http://env.corp:3128"),
            ("MY_HTTPS_PROXY", "http://env.corp:3129"),
            ("MY_NO_PROXY", ".corp.example"),
            ("http_proxy", "http://wrong.corp:1"),
        ]);
        let config = config_from_kioslaverc(&settings, env).unwrap();
        assert_eq!(config.record.source, ProxyConfigSource::KioslavercEnv);
        assert_eq!(
            endpoint(&config.record, Scheme::Http).unwrap().authority(),
            "env.corp:3128"
        );
        assert_eq!(
            endpoint(&config.record, Scheme::Https).unwrap().authority(),
            "env.corp:3129"
        );
        assert!(
            manual(&config.record)
                .bypass
                .matches_authority("api.corp.example")
        );
    }

    #[test]
    fn env_var_proxy_with_unset_variables_is_direct() {
        let settings = kioslaverc! { "ProxyType" => "4", "httpProxy" => "MY_HTTP_PROXY" };
        let config = config_from_kioslaverc(&settings, no_env).unwrap();
        assert_eq!(config.record.source, ProxyConfigSource::KioslavercEnv);
        assert_eq!(config.record.effective(), Effective::Direct);
    }

    #[test]
    fn proxy_type_4_records_or_directs_skipped_socks_slots() {
        for label in ["socks_only", "socks_and_http", "empty_socks"] {
            let (settings, env) = match label {
                "socks_only" => (
                    kioslaverc! { "ProxyType" => "4", "socksProxy" => "MY_SOCKS_PROXY" },
                    env_of(&[("MY_SOCKS_PROXY", "socks5://socks.corp:1080")]),
                ),
                "socks_and_http" => (
                    kioslaverc! {
                        "ProxyType" => "4",
                        "httpProxy" => "MY_HTTP_PROXY",
                        "socksProxy" => "MY_SOCKS_PROXY",
                    },
                    env_of(&[
                        ("MY_HTTP_PROXY", "http://env.corp:3128"),
                        ("MY_SOCKS_PROXY", "socks5://socks.corp:1080"),
                    ]),
                ),
                "empty_socks" => (
                    kioslaverc! { "ProxyType" => "4", "socksProxy" => "" },
                    env_of(&[]),
                ),
                _ => unreachable!(),
            };
            let config = config_from_kioslaverc(&settings, env).unwrap();
            match label {
                "socks_only" => {
                    assert_eq!(config.record.source, ProxyConfigSource::KioslavercEnv);
                    assert!(
                        !config.record.effective().is_direct(),
                        "the skipped socksProxy slot must not be silently lost: {:?}",
                        config.record
                    );
                    assert_eq!(
                        config.record.rejected()[0].redacted_input(),
                        "socksProxy=MY_SOCKS_PROXY"
                    );
                    assert_eq!(
                        config.record.rejected()[0].kind(),
                        RejectionKind::UnsupportedMapping
                    );
                    #[cfg(feature = "resolve")]
                    {
                        let url = crate::Url::parse("socks://socks.corp/").unwrap();
                        let resolved =
                            crate::ProxyConfig::from_records(vec![config.record.clone()]);
                        let err = crate::resolve(&resolved, &url).unwrap_err();
                        assert!(
                            matches!(&err, crate::Error::ProxyEntryUnusable { .. }),
                            "{err:?}"
                        );
                        for url in [
                            "http://example.net/",
                            "https://example.net/",
                            "ftp://example.net/",
                        ] {
                            let url = crate::Url::parse(url).unwrap();
                            let err = crate::resolve(&resolved, &url).unwrap_err();
                            assert!(
                                matches!(&err, crate::Error::ProxyEntryUnusable { .. }),
                                "{url}: {err:?}"
                            );
                        }
                    }
                }
                "socks_and_http" => {
                    assert_eq!(
                        endpoint(&config.record, Scheme::Http).unwrap().authority(),
                        "env.corp:3128",
                        "the resolvable slot must still resolve"
                    );
                    assert_eq!(
                        config.record.rejected()[0].redacted_input(),
                        "socksProxy=MY_SOCKS_PROXY",
                        "the unmodellable slot must still be recorded"
                    );
                    #[cfg(feature = "resolve")]
                    {
                        let resolved =
                            crate::ProxyConfig::from_records(vec![config.record.clone()]);
                        for url in ["https://example.net/", "ftp://example.net/"] {
                            let url = crate::Url::parse(url).unwrap();
                            let err = crate::resolve(&resolved, &url).unwrap_err();
                            assert!(
                                matches!(&err, crate::Error::ProxyEntryUnusable { .. }),
                                "{url}: {err:?}"
                            );
                        }
                    }
                }
                "empty_socks" => {
                    assert_eq!(config.record.effective(), Effective::Direct);
                }
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn a_skipped_socks_slot_is_redacted_in_the_rejected_list() {
        let settings = kioslaverc! {
            "ProxyType" => "4",
            "socksProxy" => "http://alice:hunter2@bad host:1080",
        };
        let config = config_from_kioslaverc(&settings, no_env).unwrap();
        assert_eq!(
            config.record.rejected()[0].redacted_input(),
            "socksProxy=http://***@bad host:1080"
        );
    }

    #[test]
    fn the_cgi_refusal_follows_the_named_variable_and_not_the_slot() {
        let cases: &[(&str, &str, bool, &str)] = &[
            (
                "httpProxy",
                "MY_HTTP_PROXY",
                false,
                "a field name mapping onto MY_HTTP_PROXY would have to be `My-Http-Proxy`, \
                 which RFC 3875 §4.1.18 turns into HTTP_MY_HTTP_PROXY instead",
            ),
            ("httpProxy", "http_proxy", true, "httpoxy itself"),
            (
                "httpProxy",
                "HTTP_PROXY",
                true,
                "httpoxy itself, upper case",
            ),
            (
                "httpsProxy",
                "HTTP_PROXY",
                true,
                "the forged variable does not stop being forged because the file filed it \
                 under another scheme",
            ),
            (
                "httpsProxy",
                "HTTPS_PROXY",
                false,
                "no field name has HTTPS_PROXY as its image",
            ),
            (
                "httpProxy",
                "HTTP_CORPORATE_PROXY",
                true,
                "the header `Corporate-Proxy:` produces it",
            ),
        ];
        for (key, variable, refused, why) in cases {
            let mut settings = KioslavercSettings::new();
            settings.insert("ProxyType", "4");
            settings.insert(key, *variable);
            let env = env_of(&[
                (*variable, "http://env.corp:3128"),
                ("REQUEST_METHOD", "GET"),
            ]);
            let result = config_from_kioslaverc(&settings, env);
            assert_eq!(
                matches!(&result, Err(Error::CgiHttpProxy { variable: named }) if named == variable),
                *refused,
                "{key}={variable}: {why} ({result:?})"
            );
            if !refused {
                let config =
                    result.unwrap_or_else(|error| panic!("{key}={variable}: {why} ({error:?})"));
                let scheme = if *key == "httpsProxy" {
                    Scheme::Https
                } else {
                    Scheme::Http
                };
                assert_eq!(
                    endpoint(&config.record, scheme)
                        .unwrap_or_else(|| panic!("{key}={variable}: no endpoint in the slot"))
                        .authority(),
                    "env.corp:3128",
                    "{key}={variable}"
                );
            }
        }
    }

    #[test]
    fn a_forgeable_variable_name_is_only_refused_under_cgi() {
        let settings = kioslaverc! { "ProxyType" => "4", "httpProxy" => "HTTP_PROXY" };
        let env = env_of(&[("HTTP_PROXY", "http://env.corp:3128")]);
        assert_eq!(
            endpoint(
                &config_from_kioslaverc(&settings, env).unwrap().record,
                Scheme::Http
            )
            .unwrap()
            .authority(),
            "env.corp:3128"
        );
    }

    #[test]
    fn the_bypass_slot_is_refused_under_cgi_like_the_proxy_slots() {
        let settings = kioslaverc! {
            "ProxyType" => "4",
            "httpProxy" => "MY_PROXY",
            "NoProxyFor" => "HTTP_PROXY",
        };
        let env = env_of(&[
            ("MY_PROXY", "http://env.corp:3128"),
            ("HTTP_PROXY", "*"),
            ("REQUEST_METHOD", "GET"),
        ]);
        assert!(matches!(
            config_from_kioslaverc(&settings, env),
            Err(Error::CgiHttpProxy { variable }) if variable == "HTTP_PROXY"
        ));
    }

    #[test]
    fn an_empty_request_method_is_not_a_cgi_environment() {
        let settings = kioslaverc! { "ProxyType" => "4", "httpProxy" => "HTTP_PROXY" };
        let env = env_of(&[
            ("HTTP_PROXY", "http://env.corp:3128"),
            ("REQUEST_METHOD", ""),
        ]);
        assert_eq!(
            endpoint(
                &config_from_kioslaverc(&settings, env).unwrap().record,
                Scheme::Http
            )
            .unwrap()
            .authority(),
            "env.corp:3128"
        );
    }

    #[test]
    fn a_manual_file_is_attributed_to_kioslaverc() {
        let settings = kioslaverc! { "ProxyType" => "1", "httpProxy" => "proxy.corp:8080" };
        assert_eq!(
            config_from_kioslaverc(&settings, no_env)
                .unwrap()
                .record
                .source,
            ProxyConfigSource::Kioslaverc
        );
    }

    #[test]
    fn a_section_without_a_proxy_type_is_unset() {
        let settings = kioslaverc! { "NoProxyFor" => "localhost" };
        assert!(
            configured_from_kioslaverc(&settings, no_env)
                .unwrap()
                .is_none()
        );
        assert!(
            configured_from_kioslaverc(&KioslavercSettings::new(), no_env)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn addresses_are_normalised_conservatively() {
        assert_eq!(normalize_address("http://h:8080"), "http://h:8080");
        assert_eq!(normalize_address("  h 8080 "), "h:8080");
        assert_eq!(normalize_address("h:8080"), "h:8080");
        assert_eq!(normalize_address("h notaport"), "h notaport");
        assert_eq!(normalize_address("  h notaport  "), "h notaport");
        assert_eq!(normalize_address("[::1]:8080"), "[::1]:8080");
        assert_eq!(normalize_address("h  8080"), "h:8080");
    }

    #[test]
    fn an_unbracketed_ipv6_host_keeps_its_port_when_the_two_are_folded_together() {
        assert_eq!(normalize_address("::1 3128"), "[::1]:3128");
        assert_eq!(normalize_address("socks://::1 1080"), "socks://[::1]:1080");
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "::1 3128",
            "socksProxy" => "socks://::1 1080",
        };
        let config = config_from_kioslaverc(&settings, no_env).unwrap();
        assert_eq!(
            endpoint(&config.record, Scheme::Http).unwrap().authority(),
            "[::1]:3128"
        );
        assert_eq!(
            endpoint(&config.record, Scheme::Socks).unwrap().authority(),
            "[::1]:1080"
        );
        assert_eq!(config.record.rejected(), []);
    }

    #[test]
    fn a_space_separated_port_lands_after_the_host_and_not_after_its_path_or_credentials() {
        assert_eq!(
            normalize_address("http://proxy.corp/ 8080"),
            "http://proxy.corp:8080/"
        );
        assert_eq!(
            normalize_address("http://u:p@::1 8080"),
            "http://u:p@[::1]:8080"
        );
        assert_eq!(normalize_address("u:p@h 8080"), "u:p@h:8080");
        assert_eq!(
            normalize_address("http://u:p@::1/ 8080"),
            "http://u:p@[::1]:8080/"
        );
        assert_eq!(
            normalize_address("http://u:p/a@proxy.corp 8080"),
            "http://u:p/a@proxy.corp:8080",
            "a '/' in the credentials is left for the endpoint parser to reject"
        );
        let settings = kioslaverc! {
            "ProxyType" => "1",
            "httpProxy" => "http://proxy.corp/ 8080",
            "socksProxy" => "socks://u:p@::1 1081",
        };
        let config = config_from_kioslaverc(&settings, no_env).unwrap();
        assert_eq!(
            endpoint(&config.record, Scheme::Http).unwrap().authority(),
            "proxy.corp:8080"
        );
        assert_eq!(
            endpoint(&config.record, Scheme::Socks).unwrap().authority(),
            "[::1]:1081"
        );
    }
}
