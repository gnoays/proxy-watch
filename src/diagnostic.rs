use crate::Scheme;
use crate::util::redact_offending_token;

/// Why one configuration value was ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RejectionKind {
    InvalidProxyEndpoint,
    InvalidBypassPattern,
    UnknownProxyScheme,
    /// The source expressed a setting this crate cannot model.
    UnsupportedMapping,
}

/// Where a rejected value was read from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RejectionSource {
    /// A Windows `ProxyServer`-style token.
    ProxyServer,
    /// A bypass / `no_proxy` / `ProxyOverride` token.
    BypassList,
    EnvironmentVariable(String),
    Kioslaverc(String),
    GSettings(String),
    /// A SystemConfiguration proxies key, as macOS's dynamic store and iOS's
    /// `CFNetworkCopySystemProxySettings()` both spell it.
    SystemConfiguration(String),
    ProxyInfo(String),
    /// A Windows `Internet Settings` value other than the proxy server and the bypass list,
    /// named as WinINet stores it (`AutoConfigURL`).
    InternetSettings(String),
}

/// One fail-soft drop with a typed reason and origin.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RejectedValue {
    kind: RejectionKind,
    source: RejectionSource,
    redacted_input: String,
    scheme: Option<Scheme>,
}

impl RejectedValue {
    #[must_use]
    pub(crate) fn new(
        kind: RejectionKind,
        source: RejectionSource,
        input: impl AsRef<str>,
    ) -> Self {
        Self {
            kind,
            source,
            redacted_input: redact_offending_token(input.as_ref()),
            scheme: None,
        }
    }

    /// The SOCKS proxy, which covers every slot left without one, gives [`Scheme::All`]. A
    /// value that fills no slot gives `None`: an unrecognised token, which `resolve` treats
    /// as a value that was never configured, or a PAC setting, which `resolve` reports as
    /// [`Error::PacUnusable`](crate::Error::PacUnusable).
    #[must_use]
    pub(crate) const fn for_scheme(mut self, scheme: Option<Scheme>) -> Self {
        self.scheme = scheme;
        self
    }

    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    pub(crate) fn with_source(mut self, source: RejectionSource) -> Self {
        self.source = source;
        self
    }

    /// The [`per_scheme`](crate::ManualProxy::per_scheme) slot the dropped value was
    /// configured for. `None` for a value that fills no slot: an unrecognised token, or a
    /// PAC setting ([`PacSource::Unusable`](crate::PacSource::Unusable)). Another value for
    /// the same slot can still apply, as in `http=bad;http=good`.
    ///
    /// When no value for that scheme applies, under the `resolve` feature `resolve` reports
    /// [`Error::ProxyEntryUnusable`](crate::Error::ProxyEntryUnusable) rather than
    /// `ProxyStep::Direct` for such a scheme, so a caller is not told "no proxy" about a
    /// request the platform would have proxied.
    #[must_use]
    pub const fn affected_scheme(&self) -> Option<Scheme> {
        self.scheme
    }

    #[must_use]
    pub const fn kind(&self) -> RejectionKind {
        self.kind
    }

    #[must_use]
    pub const fn source(&self) -> &RejectionSource {
        &self.source
    }

    #[must_use]
    pub fn redacted_input(&self) -> &str {
        &self.redacted_input
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn construction_redacts_before_debug_or_accessors_can_observe_the_value() {
        let rejected = RejectedValue::new(
            RejectionKind::InvalidProxyEndpoint,
            RejectionSource::EnvironmentVariable("http_proxy".to_owned()),
            "http://alice:hunter2@bad host:8080",
        );
        assert_eq!(rejected.redacted_input(), "http://***@bad host:8080");
        assert!(!format!("{rejected:?}").contains("hunter2"));
    }

    #[test]
    fn construction_hides_a_password_that_contains_whitespace_or_double_slash() {
        for (input, secret) in [
            ("http://alice:aa//bb@proxy.corp:8080", "aa//bb"),
            ("http://alice:my pass@proxy.corp:8080", "my pass"),
        ] {
            let rejected = RejectedValue::new(
                RejectionKind::InvalidProxyEndpoint,
                RejectionSource::ProxyServer,
                input,
            );
            assert!(!rejected.redacted_input().contains(secret), "{rejected:?}");
            assert!(!format!("{rejected:?}").contains(secret), "{rejected:?}");
        }
    }
}
