use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use url::{Host, Url};

use crate::auth::ProxyAuth;
use crate::error::Error;
use crate::util::{percent_decode, quote_if_not_credential_shaped, split_host_port};

/// The slot a static proxy setting fills: a [`ManualProxy`](crate::ManualProxy)
/// `per_scheme` key. Not [`ProxyScheme`] (how to talk to the proxy).
///
/// [`Scheme::All`] is the catch-all slot (a bare `host:port`, `all=`, `all_proxy`): a
/// request whose own slot is empty uses it, and so does a request for a URL scheme with no
/// slot of its own, such as `gopher`. A concrete scheme's entry is used before it. Some readers copy the SOCKS
/// entry into every scheme left without one before a `ManualProxy` exists: Windows
/// (`socks=`), GNOME, KDE (`socksProxy`) and macOS (`SOCKSEnable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Scheme {
    Http,
    Https,
    Ftp,
    Socks,
    All,
}

impl Scheme {
    pub const ALL: [Scheme; 5] = [
        Scheme::Http,
        Scheme::Https,
        Scheme::Ftp,
        Scheme::Socks,
        Scheme::All,
    ];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
            Scheme::Ftp => "ftp",
            Scheme::Socks => "socks",
            Scheme::All => "all",
        }
    }

    /// Parse a scheme key such as `http` in `http=proxy:8080`, ignoring case and surrounding
    /// whitespace.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Scheme> {
        match name.trim().to_ascii_lowercase().as_str() {
            "http" => Some(Scheme::Http),
            "https" => Some(Scheme::Https),
            "ftp" => Some(Scheme::Ftp),
            "socks" => Some(Scheme::Socks),
            "all" => Some(Scheme::All),
            _ => None,
        }
    }
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The wire protocol used to reach the proxy itself.
///
/// A value with no `scheme://` (most of the Windows registry's) is [`Http`](ProxyScheme::Http),
/// except in a SOCKS slot. SOCKS with no version (GNOME's `socks` child, KDE's
/// `socksProxy`, macOS's `SOCKSProxy`, a `socks://` URI) is [`Socks5h`](ProxyScheme::Socks5h), so a SOCKS4-only proxy is reached
/// only when the value names its version (`socks4://host`).
///
/// [`Socks5`](ProxyScheme::Socks5) comes only from `socks5://` in a value read by curl's
/// convention: a proxy environment variable or [`ProxyEndpoint::parse`]. An operating
/// system's store that holds `socks5://` gives [`Socks5h`](ProxyScheme::Socks5h); the
/// [`parse`](crate::parse) module lists the stores.
///
/// The Windows registry's `socks=host:port` is SOCKS4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ProxyScheme {
    /// Plain HTTP proxy (`CONNECT` for TLS).
    Http,
    /// TLS-wrapped HTTP proxy.
    Https,
    /// Names resolved locally.
    Socks4,
    /// Names resolved by the proxy.
    Socks4a,
    /// Names resolved locally.
    Socks5,
    /// Names resolved by the proxy.
    Socks5h,
}

impl ProxyScheme {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ProxyScheme::Http => "http",
            ProxyScheme::Https => "https",
            ProxyScheme::Socks4 => "socks4",
            ProxyScheme::Socks4a => "socks4a",
            ProxyScheme::Socks5 => "socks5",
            ProxyScheme::Socks5h => "socks5h",
        }
    }

    /// The port assumed when the source omitted one.
    #[must_use]
    pub fn default_port(self) -> u16 {
        match self {
            ProxyScheme::Http => 80,
            ProxyScheme::Https => 443,
            ProxyScheme::Socks4
            | ProxyScheme::Socks4a
            | ProxyScheme::Socks5
            | ProxyScheme::Socks5h => 1080,
        }
    }
}

impl fmt::Display for ProxyScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProxyScheme {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "http" => Ok(ProxyScheme::Http),
            "https" => Ok(ProxyScheme::Https),
            "socks4" => Ok(ProxyScheme::Socks4),
            "socks" | "socks5h" => Ok(ProxyScheme::Socks5h),
            "socks5" => Ok(ProxyScheme::Socks5),
            "socks4a" => Ok(ProxyScheme::Socks4a),
            other => Err(Error::UnsupportedProxyScheme(
                crate::util::redact_offending_token(other),
            )),
        }
    }
}

/// Concrete proxy address. IPv6 brackets resolved at parse; use [`authority`](Self::authority).
/// `#[non_exhaustive]`: construct via [`new`](Self::new) / [`parse`](Self::parse).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ProxyEndpoint {
    /// The protocol spoken to the proxy.
    pub scheme: ProxyScheme,
    pub host: Host,
    pub port: u16,
    pub auth: Option<ProxyAuth>,
}

impl ProxyEndpoint {
    /// An [`Http`](ProxyScheme::Http) proxy at `host` and `port`, also when it fills a
    /// [`Scheme::Socks`] slot; set [`with_scheme`](Self::with_scheme) for SOCKS.
    #[must_use]
    pub fn new(host: Host, port: u16) -> Self {
        Self {
            scheme: ProxyScheme::Http,
            host,
            port,
            auth: None,
        }
    }

    #[must_use]
    pub fn with_scheme(mut self, scheme: ProxyScheme) -> Self {
        self.scheme = scheme;
        self
    }

    #[must_use]
    pub fn with_auth(mut self, auth: ProxyAuth) -> Self {
        self.auth = Some(auth);
        self
    }

    /// Parse a proxy address in any of the shapes operating systems store.
    ///
    /// A `scheme://` is read by curl's convention, so `socks5://` is
    /// [`Socks5`](ProxyScheme::Socks5), a local name lookup, and `socks5h://` or `socks://`
    /// is [`Socks5h`](ProxyScheme::Socks5h). Without one the endpoint is
    /// [`Http`](ProxyScheme::Http).
    ///
    /// `host`, `host:port`, `[::1]:8080`, `user:pass@host[:port]`, or any of those behind a
    /// `scheme://`; credentials do not need the scheme. The last `@` is the delimiter, as in
    /// WHATWG's authority state, so `user@corp.example:pw@proxy:8080` keeps an email address
    /// as the user name. Port: explicit, else scheme default, else `default_port`. A path,
    /// query or fragment is dropped, so `http://proxy:8080/` and `http://proxy:8080` are the
    /// same endpoint. A dropped part that contains an `@` is refused: the host before it is
    /// then the start of a password that contains a `/`, `?` or `#`.
    ///
    /// ```
    /// # use proxy_watch::{ProxyEndpoint, ProxyScheme};
    /// let ep = ProxyEndpoint::parse("socks5://[::1]", 80).unwrap();
    /// assert_eq!(ep.scheme, ProxyScheme::Socks5);
    /// assert_eq!(ep.port, 1080);
    /// assert_eq!(ep.authority(), "[::1]:1080");
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::InvalidProxyServer`] if the input is not a usable address, including U+FFFD
    /// anywhere in the authority. A lossy byte-to-text conversion leaves U+FFFD, so a value
    /// the platform reader could not decode is refused instead of read as unset.
    /// [`Error::UnsupportedProxyScheme`] for a `scheme://` prefix this crate does not model.
    pub fn parse(input: &str, default_port: u16) -> Result<Self, Error> {
        Self::parse_with_default(input, ProxyScheme::Http, default_port)
    }

    pub(crate) fn parse_with_default(
        input: &str,
        default_scheme: ProxyScheme,
        default_port: u16,
    ) -> Result<Self, Error> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(Error::proxy_server(input, EndpointRefusal::EmptyAddress));
        }

        let (named_scheme, rest) = match trimmed.split_once("://") {
            Some((scheme, rest)) => (Some(scheme.parse::<ProxyScheme>()?), rest),
            None => (None, trimmed),
        };
        let (rest, dropped) = match rest.find(['/', '?', '#']) {
            Some(cut) => rest.split_at(cut),
            None => (rest, ""),
        };
        if dropped.contains('@') {
            return Err(Error::proxy_server(input, EndpointRefusal::AtAfterPath));
        }

        if rest.contains(char::REPLACEMENT_CHARACTER) {
            return Err(Error::proxy_server(input, EndpointRefusal::NotText));
        }

        let (auth, host_port) = match rest.rsplit_once('@') {
            Some((userinfo, host_port)) => (Some(parse_userinfo(userinfo)), host_port),
            None => (None, rest),
        };

        if host_port.is_empty() {
            return Err(Error::proxy_server(input, EndpointRefusal::MissingHost));
        }
        let (host_text, port) =
            split_host_port(host_port).map_err(|reason| Error::proxy_server(input, reason))?;
        let host = parse_host(host_text).map_err(|reason| Error::proxy_server(input, reason))?;

        if port.is_none() && host_port.len() > host_text.len() {
            return Err(Error::proxy_server(input, EndpointRefusal::EmptyPort));
        }

        let port = port
            .or_else(|| named_scheme.map(ProxyScheme::default_port))
            .unwrap_or(default_port);

        Ok(Self {
            scheme: named_scheme.unwrap_or(default_scheme),
            host,
            port,
            auth,
        })
    }

    pub(crate) fn parse_stored(
        input: &str,
        default_scheme: ProxyScheme,
        default_port: u16,
    ) -> Result<Self, Error> {
        let mut endpoint = Self::parse_with_default(input, default_scheme, default_port)?;
        if endpoint.scheme == ProxyScheme::Socks5 {
            endpoint.scheme = ProxyScheme::Socks5h;
        }
        Ok(endpoint)
    }

    /// The `host:port` form, with IPv6 hosts re-bracketed.
    #[must_use]
    pub fn authority(&self) -> String {
        match &self.host {
            Host::Ipv6(ip) => format!("[{ip}]:{}", self.port),
            other => format!("{other}:{}", self.port),
        }
    }
}

impl fmt::Display for ProxyEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.scheme, self.authority())
    }
}

/// Whether a given [`Scheme`] uses a proxy at all.
///
/// `Disabled` sends the scheme direct and suppresses the [`Scheme::All`] fallback; an
/// absent scheme falls to `All`. [`Unusable`](Self::Unusable) records a configured scheme
/// whose proxy could not be read. A store's blank slot or switched-off scheme is absent,
/// so a catch-all the store holds covers it. A backend reports `Disabled` only where the
/// platform answers "direct" for that one scheme (the desktop portal's per-scheme
/// probes); a caller may build one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyEntry {
    Use(ProxyEndpoint),
    /// The scheme goes direct, whatever [`Scheme::All`] holds.
    Disabled,
    /// The platform named this scheme and gave it a proxy that could not be read.
    ///
    /// Not [`Disabled`](Self::Disabled): an unreadable setting is not a request to go
    /// direct. Under the `resolve` feature it becomes
    /// [`Error::ProxyEntryUnusable`](crate::Error::ProxyEntryUnusable). A lookup uses it only
    /// when no other entry covers the scheme, so a usable [`Scheme::All`] is used instead; see
    /// [`ManualProxy::entry_for`](crate::ManualProxy::entry_for).
    Unusable(crate::diagnostic::RejectedValue),
}

impl ProxyEntry {
    /// The endpoint, or `None` for both [`Disabled`](Self::Disabled) and
    /// [`Unusable`](Self::Unusable), which have no endpoint. To tell "go direct" from "the
    /// setting was lost", call [`rejected`](Self::rejected).
    #[must_use]
    pub fn endpoint(&self) -> Option<&ProxyEndpoint> {
        match self {
            ProxyEntry::Use(endpoint) => Some(endpoint),
            ProxyEntry::Disabled | ProxyEntry::Unusable(_) => None,
        }
    }

    /// Whether the entry is [`ProxyEntry::Disabled`]. `false` for
    /// [`Unusable`](Self::Unusable): a lost setting is not an off switch.
    #[must_use]
    pub fn is_disabled(&self) -> bool {
        matches!(self, ProxyEntry::Disabled)
    }

    /// The drop record, for [`ProxyEntry::Unusable`] only.
    #[must_use]
    pub fn rejected(&self) -> Option<&crate::diagnostic::RejectedValue> {
        match self {
            ProxyEntry::Unusable(rejected) => Some(rejected),
            ProxyEntry::Use(_) | ProxyEntry::Disabled => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EndpointRefusal {
    EmptyAddress,
    AtAfterPath,
    NotText,
    MissingHost,
    EmptyPort,
}

impl std::fmt::Display for EndpointRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::EmptyAddress => "empty address",
            Self::AtAfterPath => {
                "an '@' follows a '/', '?' or '#', so the host before it is the start of a user \
                 name or password rather than the proxy (percent-encode the character in the \
                 credentials: %2F, %3F, %23)"
            }
            Self::NotText => "value is not valid text",
            Self::MissingHost => "missing host",
            Self::EmptyPort => "empty port after ':'",
        })
    }
}

pub(crate) fn parse_host(text: &str) -> Result<Host, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err(EndpointRefusal::MissingHost.to_string());
    }
    if let Some(inner) = text.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().map(Host::Ipv6).map_err(|_| {
            format!(
                "invalid IPv6 literal {}",
                quote_if_not_credential_shaped(inner)
            )
        });
    }
    if let Ok(ip) = text.parse::<Ipv6Addr>() {
        return Ok(Host::Ipv6(ip));
    }
    Host::parse(text)
        .map_err(|e| format!("invalid host {}: {e}", quote_if_not_credential_shaped(text)))
}

fn request_host_ref(url: &Url) -> Option<Host<&str>> {
    match url.host()? {
        Host::Domain("") => None,
        other => Some(other),
    }
}

#[cfg(feature = "resolve")]
pub(crate) fn has_request_host(url: &Url) -> bool {
    request_host_ref(url).is_some()
}

pub(crate) fn request_host(url: &Url) -> Option<Host> {
    match request_host_ref(url)? {
        Host::Domain(domain) => Some(
            domain
                .parse::<Ipv4Addr>()
                .map_or_else(|_| Host::Domain(domain.to_owned()), Host::Ipv4),
        ),
        Host::Ipv4(ip) => Some(Host::Ipv4(ip)),
        Host::Ipv6(ip) => Some(Host::Ipv6(ip)),
    }
}

fn parse_userinfo(userinfo: &str) -> ProxyAuth {
    match userinfo.split_once(':') {
        Some((user, password)) => {
            ProxyAuth::new(percent_decode(user), Some(percent_decode(password)))
        }
        None => ProxyAuth::from_username(percent_decode(userinfo)),
    }
}

#[cfg(test)]
mod tests {
    use super::{EndpointRefusal, ProxyEndpoint};
    use crate::Error;

    fn reason(input: &str) -> String {
        match ProxyEndpoint::parse(input, 80) {
            Err(Error::InvalidProxyServer { reason, .. }) => reason,
            other => panic!("{input:?}: {other:?}"),
        }
    }

    #[test]
    fn a_colon_with_nothing_after_it_is_an_empty_port() {
        for input in ["proxy.corp:", "[2001:db8::]:"] {
            assert_eq!(
                reason(input),
                EndpointRefusal::EmptyPort.to_string(),
                "{input}"
            );
        }
    }

    #[test]
    fn only_whitespace_is_an_empty_address() {
        assert_eq!(reason("   "), EndpointRefusal::EmptyAddress.to_string());
    }
}
