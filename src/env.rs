use std::collections::HashMap;
use std::fmt;
use std::time::SystemTime;

use crate::bypass::BypassRules;
use crate::config::{ProxyConfig, ProxyConfigSource};
use crate::diagnostic::{RejectedValue, RejectionKind, RejectionSource};
use crate::endpoint::{ProxyEndpoint, ProxyEntry, Scheme};
use crate::error::Error;
use crate::parse;
use crate::settings::{ManualProxy, SourceRecord};

/// The variable whose presence *with a method in it* marks a CGI environment (see
/// [`Error::CgiHttpProxy`]).
pub const CGI_MARKER_VAR: &str = "REQUEST_METHOD";

const SCHEME_VARS: [(Scheme, &str); 4] = [
    (Scheme::Http, "http_proxy"),
    (Scheme::Https, "https_proxy"),
    (Scheme::Ftp, "ftp_proxy"),
    (Scheme::All, "all_proxy"),
];

const NO_PROXY_VAR: &str = "no_proxy";

/// Snapshot of the `*_proxy` / `no_proxy` variables. [`ProxyWatcher`](crate::ProxyWatcher)
/// reads them only where an OS setting names them (KDE's `ProxyType=4`). To merge them
/// into a snapshot, call [`ProxyConfig::with_env`](crate::ProxyConfig::with_env).
///
/// A `*_proxy` value that is empty or only whitespace is unset, so `all_proxy` covers that
/// scheme. The lowercase name takes precedence over the uppercase one, even when it is
/// empty: `http_proxy=` beside `HTTP_PROXY=h` leaves http unset, and an empty `no_proxy`
/// hides `NO_PROXY`. On Windows, any other letter case (`Http_Proxy`) is also read, after
/// the two usual spellings. Ports follow [`ProxyEndpoint::parse`] with 80 as the default
/// (`all_proxy=socks5://h` is 1080, `http_proxy=h` is 80). [`parse::no_proxy`] reads
/// `no_proxy`. A malformed `*_proxy` value is recorded in [`rejected`](Self::rejected). A
/// non-empty `REQUEST_METHOD` with `http_proxy` is [`Error::CgiHttpProxy`].
#[derive(Clone)]
pub struct ProxyEnv {
    manual: ManualProxy,
    rejected: Vec<RejectedValue>,
    captured_at: SystemTime,
}

impl ProxyEnv {
    /// Read the snapshot from the current process environment.
    ///
    /// Uses [`std::env::vars_os`], so a non-Unicode variable does not panic. A non-Unicode
    /// name cannot match a name read here, so it is skipped. A non-Unicode value is recorded
    /// in [`rejected`](Self::rejected); it is not treated as unset.
    ///
    /// # Errors
    ///
    /// [`Error::CgiHttpProxy`] in a CGI environment carrying an `http_proxy` variable.
    /// Malformed values are recorded, not returned: a `*_proxy` endpoint in
    /// [`rejected`](Self::rejected), a `no_proxy` entry in
    /// [`bypass()`](Self::bypass)`.rejected`.
    pub fn from_env() -> Result<Self, Error> {
        Self::from_vars(std::env::vars_os().filter_map(readable_var))
    }

    /// Explicit map for tests (avoids mutating the process-global env). A name given twice
    /// keeps its first value, as `getenv` does.
    ///
    /// ```
    /// # use proxy_watch::{ProxyEnv, Scheme};
    /// let env = ProxyEnv::from_vars([
    ///     ("HTTP_PROXY", "http://upper:8080"),
    ///     ("http_proxy", "http://lower:8080"),
    ///     ("no_proxy", "*.internal"),
    /// ])
    /// .unwrap();
    /// // The lowercase name is used.
    /// let endpoint = env.entry_for(Scheme::Http).unwrap().endpoint().unwrap();
    /// assert_eq!(endpoint.host.to_string(), "lower");
    /// assert!(env.bypass().matches_authority("api.internal"));
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::CgiHttpProxy`] when a non-empty `REQUEST_METHOD` and an `http_proxy` are
    /// both present. Malformed values are recorded, not returned, as in
    /// [`from_env`](Self::from_env).
    pub fn from_vars<I, K, V>(vars: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut map: HashMap<String, String> = HashMap::new();
        for (k, v) in vars {
            map.entry(k.as_ref().to_owned())
                .or_insert_with(|| v.as_ref().to_owned());
        }

        let in_cgi = map
            .get(CGI_MARKER_VAR)
            .or_else(|| any_case_on_windows(&map, CGI_MARKER_VAR).map(|(_, value)| value))
            .is_some_and(|method| !method.is_empty());
        if in_cgi
            && let Some(variable) = map
                .keys()
                .filter(|k| k.eq_ignore_ascii_case(SCHEME_VARS[0].1))
                .min()
        {
            return Err(Error::CgiHttpProxy {
                variable: variable.clone(),
            });
        }

        let mut per_scheme = HashMap::new();
        let mut rejected = Vec::new();
        for (scheme, name) in SCHEME_VARS {
            let Some(value) = lookup(&map, name) else {
                continue;
            };
            let trimmed = value.trim();
            if trimmed.is_empty() {
                continue;
            }
            match ProxyEndpoint::parse(trimmed, 80) {
                Ok(endpoint) => {
                    per_scheme.insert(scheme, ProxyEntry::Use(endpoint));
                }
                #[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
                Err(err) => {
                    crate::trace::warning!(
                        variable = name,
                        error = %crate::trace::SafeError(&err),
                        "*_proxy value does not parse"
                    );
                    rejected.push(
                        RejectedValue::new(
                            RejectionKind::InvalidProxyEndpoint,
                            RejectionSource::EnvironmentVariable(name.to_owned()),
                            trimmed,
                        )
                        .for_scheme(Some(scheme)),
                    );
                }
            }
        }

        let bypass = match lookup(&map, NO_PROXY_VAR) {
            Some(value) => parse::no_proxy(value),
            None => BypassRules::new(),
        };

        Ok(Self {
            manual: ManualProxy::with_drops(per_scheme, bypass, &rejected),
            rejected,
            captured_at: SystemTime::now(),
        })
    }

    /// The per-scheme entries: [`ProxyEntry::Use`] for a value that parses, and
    /// [`ProxyEntry::Unusable`] holding a copy of the record in [`rejected`](Self::rejected)
    /// for one that does not.
    #[must_use]
    pub fn per_scheme(&self) -> &HashMap<Scheme, ProxyEntry> {
        &self.manual.per_scheme
    }

    #[must_use]
    pub fn bypass(&self) -> &BypassRules {
        &self.manual.bypass
    }

    /// The entry for `scheme`, as [`ManualProxy::entry_for`] finds it.
    #[must_use]
    pub fn entry_for(&self, scheme: Scheme) -> Option<&ProxyEntry> {
        self.manual.entry_for(scheme)
    }

    /// The entry for `ws`/`wss`, as [`ManualProxy::websocket_entry`] finds it.
    #[must_use]
    pub fn websocket_entry(&self) -> Option<&ProxyEntry> {
        self.manual.websocket_entry()
    }

    /// The `*_proxy` values that [`ProxyEndpoint::parse`] rejected.
    /// [`to_record`](Self::to_record) copies them into the record. Rejected `no_proxy`
    /// entries are in [`bypass()`](Self::bypass)`.rejected`;
    /// [`ProxyConfig::rejected`](crate::ProxyConfig::rejected) lists both.
    #[must_use]
    pub fn rejected(&self) -> &[RejectedValue] {
        &self.rejected
    }

    /// When the snapshot was taken. Excluded from equality comparisons.
    #[must_use]
    pub fn captured_at(&self) -> SystemTime {
        self.captured_at
    }

    /// No `*_proxy` set (malformed-but-present still counts as set via [`rejected`](Self::rejected)).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.manual.per_scheme.is_empty() && self.rejected.is_empty()
    }

    /// Whether any of these variables holds a value, readable or not.
    /// [`ProxyConfig::with_env`](crate::ProxyConfig::with_env) ranks the environment only
    /// when this is `true`.
    ///
    /// Unlike [`is_empty`](Self::is_empty), it counts `no_proxy`:
    ///
    /// | environment | `is_empty` | `is_configured` |
    /// | --- | --- | --- |
    /// | nothing set | `true` | `false` |
    /// | `http_proxy=http://p:8080` | `false` | `true` |
    /// | `http_proxy=` alone | `true` | `false` |
    /// | `http_proxy=http://p:808O` (malformed) | `false` | `true` |
    /// | `no_proxy=.corp.example` alone | `true` | `true` |
    /// | `no_proxy=a..b` alone (every entry malformed) | `true` | `true` |
    /// | `no_proxy=` alone | `true` | `false` |
    #[must_use]
    pub fn is_configured(&self) -> bool {
        let bypass = &self.manual.bypass;
        !self.is_empty() || !bypass.is_empty() || !bypass.rejected.is_empty()
    }

    /// Convert the snapshot into a [`ProxyConfig`] attributed to
    /// [`ProxyConfigSource::Env`], carrying this snapshot's
    /// [`captured_at`](Self::captured_at) rather than the time of the conversion.
    ///
    #[must_use]
    pub fn to_config(&self) -> ProxyConfig {
        let mut config = ProxyConfig::from_records(vec![self.to_record()]);
        config.captured_at = self.captured_at;
        config
    }

    /// The record of these variables, attributed to [`ProxyConfigSource::Env`]. A `no_proxy`
    /// alone fills the static proxy slot with its rules and no proxy, which is
    /// [`Effective::Direct`](crate::Effective::Direct).
    #[must_use]
    pub fn to_record(&self) -> SourceRecord {
        const SOURCE: ProxyConfigSource = ProxyConfigSource::Env;
        if !self.is_configured() {
            return SourceRecord::direct(SOURCE);
        }
        SourceRecord::manual(SOURCE, self.manual.clone()).with_rejected(self.rejected.clone())
    }
}

impl fmt::Debug for ProxyEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyEnv")
            .field("manual", &self.manual)
            .field("rejected", &self.rejected)
            .field("captured_at", &self.captured_at)
            .finish()
    }
}

impl PartialEq for ProxyEnv {
    fn eq(&self, other: &Self) -> bool {
        self.manual == other.manual && self.rejected == other.rejected
    }
}

impl Eq for ProxyEnv {}

fn readable_var(
    (name, value): (std::ffi::OsString, std::ffi::OsString),
) -> Option<(String, String)> {
    Some((
        name.into_string().ok()?,
        value.to_string_lossy().into_owned(),
    ))
}

fn lookup<'a>(map: &'a HashMap<String, String>, lower: &str) -> Option<&'a str> {
    map.get(lower)
        .or_else(|| map.get(&lower.to_ascii_uppercase()))
        .or_else(|| any_case_on_windows(map, lower).map(|(_, value)| value))
        .map(String::as_str)
}

fn any_case_on_windows<'a>(
    map: &'a HashMap<String, String>,
    name: &str,
) -> Option<(&'a String, &'a String)> {
    if !cfg!(windows) {
        return None;
    }
    map.iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .min_by_key(|(key, _)| *key)
}

#[cfg(all(test, any(windows, unix)))]
mod tests {
    use super::*;

    #[test]
    fn an_http_proxy_that_is_not_unicode_is_refused_rather_than_dropped() {
        #[cfg(windows)]
        let raw = {
            use std::os::windows::ffi::OsStringExt;
            std::ffi::OsString::from_wide(&[0xD800])
        };
        #[cfg(unix)]
        let raw = {
            use std::os::unix::ffi::OsStringExt;
            std::ffi::OsString::from_vec(vec![0xFF])
        };

        let (name, value) = readable_var((std::ffi::OsString::from("http_proxy"), raw))
            .expect("a variable whose name is ASCII stays in the snapshot");
        let env = ProxyEnv::from_vars([(name, value)]).expect("no REQUEST_METHOD is set here");
        assert!(
            env.entry_for(Scheme::Http)
                .and_then(ProxyEntry::endpoint)
                .is_none(),
            "replacement characters are not an address to send traffic to"
        );
        assert_eq!(
            env.rejected().len(),
            1,
            "the variable is set, so its drop has to be visible: {:?}",
            env.rejected()
        );
    }

    #[test]
    fn a_password_that_is_not_unicode_is_refused_like_a_host_that_is_not() {
        #[cfg(windows)]
        let raw = {
            use std::os::windows::ffi::OsStringExt;
            let mut units: Vec<u16> = "http://alice:".encode_utf16().collect();
            units.push(0xD800);
            units.extend("@proxy.corp:8080".encode_utf16());
            std::ffi::OsString::from_wide(&units)
        };
        #[cfg(unix)]
        let raw = {
            use std::os::unix::ffi::OsStringExt;
            let mut bytes = b"http://alice:".to_vec();
            bytes.push(0xFF);
            bytes.extend_from_slice(b"@proxy.corp:8080");
            std::ffi::OsString::from_vec(bytes)
        };

        let (name, value) = readable_var((std::ffi::OsString::from("http_proxy"), raw))
            .expect("a variable whose name is ASCII stays in the snapshot");
        assert!(value.contains("@proxy.corp:8080"), "{value}");

        let env = ProxyEnv::from_vars([(name, value)]).expect("no REQUEST_METHOD is set here");
        assert!(
            env.entry_for(Scheme::Http)
                .and_then(ProxyEntry::endpoint)
                .is_none(),
            "a credential the reader had to invent is not one to offer a proxy"
        );
        assert_eq!(
            env.rejected().len(),
            1,
            "the variable is set, so its drop has to be visible: {:?}",
            env.rejected()
        );
    }

    #[test]
    fn a_variable_whose_name_is_not_unicode_is_dropped_without_a_trace() {
        #[cfg(windows)]
        let raw = {
            use std::os::windows::ffi::OsStringExt;
            std::ffi::OsString::from_wide(&[0xD800])
        };
        #[cfg(unix)]
        let raw = {
            use std::os::unix::ffi::OsStringExt;
            std::ffi::OsString::from_vec(vec![0xFF])
        };

        assert_eq!(
            readable_var((raw, std::ffi::OsString::from("http://p:8080"))),
            None
        );
    }
}
