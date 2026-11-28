use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use url::{Host, Url};

use crate::diagnostic::{RejectedValue, RejectionKind, RejectionSource};
use crate::error::Error;
use crate::util::{glob_match, redact_offending_token, split_host_port, strip_brackets};

use ipv4::{Ipv4Reading, ipv4_prefix_len, pad_short_ipv4, read_ipv4};

mod ipv4;

/// A single entry of a bypass list.
///
/// | Source | Variant |
/// |---|---|
/// | `*` | [`HostPattern::All`] (not from a macOS or GNOME list, where it names nothing) |
/// | CIDR | [`HostPattern::Cidr`] |
/// | an IP, with or without a port | [`HostPattern::Exact`]; a GNOME IP without a port is a one-address [`HostPattern::Cidr`] |
/// | `example.com` / `.example.com` / `*.example.com`, with or without a port | [`HostPattern::Domain`] |
/// | `192.168.*` | [`HostPattern::Wildcard`] |
/// | `<local>` | [`HostPattern::Local`] |
/// | `<-loopback>` | [`HostPattern::SubtractImplicit`] |
///
/// A Windows, macOS or Android list reads a bare `example.com` as [`HostPattern::Exact`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HostPattern {
    /// Matches every host: a bare `*` in the list disables proxying entirely.
    All,
    Cidr(IpNet),
    /// Literal host, optionally port-restricted. A Windows, macOS or Android list stores
    /// every bare name here; other lists store only address literals (GNOME only those
    /// written with a port).
    ///
    /// Keep the value rather than its [`Display`](std::fmt::Display): re-parsing that text
    /// with [`parse::no_proxy`](crate::parse::no_proxy) gives a [`Domain`](Self::Domain),
    /// which also covers subdomains.
    Exact {
        host: ExactHost,
        port: Option<u16>,
    },
    /// The subdomains of `suffix`, and `suffix` itself when `match_self` is set.
    Domain {
        suffix: DomainName,
        match_self: bool,
        port: Option<u16>,
    },
    /// Windows-style glob with `*`, matched against the destination's canonical text.
    ///
    /// `*.example.com` alone parses to [`Domain`](Self::Domain). A glob only an IPv4
    /// address can match, with an octet no canonical address writes (`*192.168.001.001`),
    /// is refused. In a macOS or iOS list it matches only where CFNetwork also does.
    Wildcard {
        pattern: Glob,
        port: Option<u16>,
    },
    /// Windows `<local>`: any host name without a dot, and no IP literal. The macOS
    /// switch is [`BypassRules::exclude_simple_hostnames`], which also takes a dot-less
    /// IPv6 literal.
    Local,
    /// Windows `<-loopback>`: removes the implicit set ([`BypassRules::implicit`]) from the
    /// entries written before it, not after. [`BypassRules::matches`] has the evaluation
    /// order.
    SubtractImplicit,
}

/// The host of a [`HostPattern::Exact`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ExactHost {
    Name(DomainName),
    Ip(IpAddr),
}

impl ExactHost {
    fn from_host(host: Host) -> Self {
        match host {
            Host::Domain(name) => ExactHost::Name(DomainName::normalized(name)),
            Host::Ipv4(v4) => ExactHost::Ip(IpAddr::V4(v4)),
            Host::Ipv6(v6) => ExactHost::Ip(IpAddr::V6(v6)),
        }
    }
}

impl fmt::Display for ExactHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExactHost::Name(name) => f.write_str(name.as_str()),
            ExactHost::Ip(IpAddr::V4(v4)) => write!(f, "{v4}"),
            ExactHost::Ip(IpAddr::V6(v6)) => write!(f, "[{v6}]"),
        }
    }
}

/// A host name as a bypass rule holds it: IDNA-mapped to ASCII, lower case, with no
/// leading or trailing '.'.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainName(String);

impl DomainName {
    fn normalized(ascii: impl Into<String>) -> Self {
        let ascii = ascii.into();
        debug_assert!(
            !ascii.is_empty()
                && !ascii.split('.').any(str::is_empty)
                && !ascii.contains('*')
                && ascii.is_ascii()
                && !ascii.bytes().any(|b| b.is_ascii_uppercase()),
            "{ascii:?}"
        );
        Self(ascii)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A `*` glob as a bypass rule holds it: ASCII and lower case.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Glob(String);

impl Glob {
    fn normalized(ascii: String) -> Self {
        debug_assert!(
            !ascii.is_empty() && ascii.is_ascii() && !ascii.bytes().any(|b| b.is_ascii_uppercase()),
            "{ascii:?}"
        );
        Self(ascii)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Glob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BypassDialect {
    Suffix,
    Windows,
    #[cfg_attr(
        not(any(target_os = "macos", target_os = "ios", test)),
        allow(dead_code)
    )]
    MacOs,
    #[cfg_attr(
        not(all(target_os = "linux", feature = "linux-gnome")),
        allow(dead_code)
    )]
    Gnome,
    #[cfg_attr(not(all(target_os = "linux", feature = "linux-kde")), allow(dead_code))]
    Kde,
    #[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
    Android,
}

impl BypassDialect {
    pub(crate) const fn rules(self) -> &'static EntryRules {
        match self {
            BypassDialect::Suffix => &SUFFIX,
            BypassDialect::Windows => &WINDOWS,
            BypassDialect::MacOs => &MACOS,
            BypassDialect::Gnome => &GNOME,
            BypassDialect::Kde => &KDE,
            BypassDialect::Android => &ANDROID,
        }
    }
}

/// How one bypass entry is read. Each field decides one [`Form`] or one part of the
/// entry, and no field changes what another means.
#[derive(Debug)]
pub(crate) struct EntryRules {
    trim: Trim,
    /// `<local>` and `<-loopback>`.
    tokens: Read<()>,
    /// The entry `*`.
    all: Read<()>,
    /// An entry with a `/`.
    cidr: Read<CidrAs>,
    address: AddressAs,
    /// An entry that leaves no host once its `*.`, `.` and port are taken off.
    empty_host: Read<()>,
    under_star: Read<Covers>,
    under_dot: Read<Covers>,
    starred_under_star: Read<()>,
    starred_under_dot: Read<()>,
    starred: Read<StarredAs>,
    name: NameAs,
    /// An IPv4 address written other than as four decimal octets.
    loose_ipv4: Read<()>,
    /// `Read::As` reads `example.com.` as `example.com`.
    trailing_dot: Read<()>,
    /// A full stop other than '.' at either end, which IDNA maps to '.'.
    other_full_stop: Read<()>,
    /// A ':' in the host outside brackets.
    colon_outside_brackets: Read<()>,
    port: PortRules,
}

#[derive(Debug, Clone, Copy)]
enum Read<T> {
    As(T),
    Refuse(Refusal),
}

impl<T> Read<T> {
    fn or_refuse(self, entry: &str) -> Result<T, Error> {
        match self {
            Read::As(how) => Ok(how),
            Read::Refuse(reason) => Err(Error::bypass(entry, reason)),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Trim {
    Nothing,
    /// Unicode whitespace at both ends.
    Whitespace,
    /// C `isspace` at both ends: ASCII whitespace and `\x0B`.
    CSpace,
    TrailingAsciiWhitespace,
}

#[derive(Debug, Clone, Copy)]
enum CidrAs {
    /// The IPv4 address as a URL host reads it.
    UrlHost,
    /// Four decimal octets only.
    Decimal,
    /// Four decimal octets, or fewer padded with zero octets on the right.
    DecimalPadded,
    /// An `inet_pton` address with no bits set past a decimal prefix; anything else is
    /// refused with the reason.
    Mask(Refusal),
}

#[derive(Debug, Clone, Copy)]
enum AddressAs {
    Exact,
    /// An address `inet_pton` reads; with no ':' after it, a full-length CIDR block.
    /// Another spelling is refused with the reason.
    InetPton(Refusal),
}

#[derive(Debug, Clone, Copy)]
enum Covers {
    Subdomains,
    HostAndSubdomains,
}

#[derive(Debug, Clone, Copy)]
enum NameAs {
    Host,
    HostAndSubdomains,
}

#[derive(Debug, Clone, Copy)]
enum StarredAs {
    Any,
    /// Only `name.*` with no other `*`; another glob is refused with the reason.
    NameDotStar(Refusal),
    /// One `*`, at the start or the end; another glob is refused with the reason.
    EdgeStar(Refusal),
}

#[derive(Debug)]
struct PortRules {
    given: Read<()>,
    /// A ':' with nothing after it.
    empty: Read<()>,
    zero: Read<()>,
    /// A bracketed address with no ':' after it.
    bare_brackets: Read<()>,
}

const ANY_PORT: PortRules = PortRules {
    given: Read::As(()),
    empty: Read::As(()),
    zero: Read::As(()),
    bare_brackets: Read::As(()),
};

const SUFFIX: EntryRules = EntryRules {
    trim: Trim::Whitespace,
    tokens: Read::As(()),
    all: Read::As(()),
    cidr: Read::As(CidrAs::UrlHost),
    address: AddressAs::Exact,
    empty_host: Read::As(()),
    under_star: Read::As(Covers::Subdomains),
    under_dot: Read::As(Covers::Subdomains),
    starred_under_star: Read::As(()),
    starred_under_dot: Read::As(()),
    starred: Read::As(StarredAs::Any),
    name: NameAs::HostAndSubdomains,
    loose_ipv4: Read::As(()),
    trailing_dot: Read::As(()),
    other_full_stop: Read::As(()),
    colon_outside_brackets: Read::As(()),
    port: ANY_PORT,
};

const WINDOWS: EntryRules = EntryRules {
    trim: Trim::CSpace,
    tokens: Read::As(()),
    all: Read::As(()),
    cidr: Read::Refuse(Refusal::Slash),
    address: AddressAs::Exact,
    empty_host: Read::As(()),
    under_star: Read::As(Covers::Subdomains),
    under_dot: Read::Refuse(Refusal::LeadingDot),
    starred_under_star: Read::As(()),
    starred_under_dot: Read::Refuse(Refusal::LeadingDot),
    starred: Read::As(StarredAs::Any),
    name: NameAs::Host,
    loose_ipv4: Read::Refuse(Refusal::AddressSpelling),
    trailing_dot: Read::Refuse(Refusal::TrailingDot),
    other_full_stop: Read::Refuse(Refusal::OtherFullStop),
    colon_outside_brackets: Read::As(()),
    port: PortRules {
        empty: Read::Refuse(Refusal::EmptyPort),
        ..ANY_PORT
    },
};

const MACOS: EntryRules = EntryRules {
    trim: Trim::Nothing,
    tokens: Read::As(()),
    all: Read::Refuse(Refusal::LiteralStar),
    cidr: Read::As(CidrAs::DecimalPadded),
    address: AddressAs::Exact,
    empty_host: Read::As(()),
    under_star: Read::As(Covers::Subdomains),
    under_dot: Read::As(Covers::Subdomains),
    starred_under_star: Read::Refuse(Refusal::LiteralStar),
    starred_under_dot: Read::Refuse(Refusal::LiteralStar),
    starred: Read::As(StarredAs::NameDotStar(Refusal::LiteralStar)),
    name: NameAs::Host,
    loose_ipv4: Read::Refuse(Refusal::AddressSpelling),
    trailing_dot: Read::As(()),
    other_full_stop: Read::As(()),
    colon_outside_brackets: Read::As(()),
    port: PortRules {
        given: Read::Refuse(Refusal::Colon),
        empty: Read::Refuse(Refusal::Colon),
        ..ANY_PORT
    },
};

const GNOME: EntryRules = EntryRules {
    trim: Trim::TrailingAsciiWhitespace,
    tokens: Read::Refuse(Refusal::Token),
    all: Read::Refuse(Refusal::LiteralStar),
    cidr: Read::As(CidrAs::Mask(Refusal::NotAMask)),
    address: AddressAs::InetPton(Refusal::AddressSpelling),
    empty_host: Read::Refuse(Refusal::NoName),
    under_star: Read::As(Covers::HostAndSubdomains),
    under_dot: Read::As(Covers::HostAndSubdomains),
    starred_under_star: Read::Refuse(Refusal::LiteralStar),
    starred_under_dot: Read::Refuse(Refusal::LiteralStar),
    starred: Read::Refuse(Refusal::LiteralStar),
    name: NameAs::HostAndSubdomains,
    loose_ipv4: Read::Refuse(Refusal::AddressSpelling),
    trailing_dot: Read::Refuse(Refusal::TrailingDot),
    other_full_stop: Read::As(()),
    colon_outside_brackets: Read::As(()),
    port: PortRules {
        zero: Read::Refuse(Refusal::PortZero),
        bare_brackets: Read::Refuse(Refusal::BareBrackets),
        ..ANY_PORT
    },
};

const KDE: EntryRules = EntryRules {
    trim: Trim::Whitespace,
    tokens: Read::As(()),
    all: Read::As(()),
    cidr: Read::As(CidrAs::Decimal),
    address: AddressAs::Exact,
    empty_host: Read::As(()),
    under_star: Read::As(Covers::Subdomains),
    under_dot: Read::As(Covers::Subdomains),
    starred_under_star: Read::As(()),
    starred_under_dot: Read::As(()),
    starred: Read::As(StarredAs::Any),
    name: NameAs::HostAndSubdomains,
    loose_ipv4: Read::Refuse(Refusal::AddressSpelling),
    trailing_dot: Read::Refuse(Refusal::TrailingDot),
    other_full_stop: Read::Refuse(Refusal::OtherFullStop),
    colon_outside_brackets: Read::As(()),
    port: PortRules {
        empty: Read::Refuse(Refusal::EmptyPort),
        ..ANY_PORT
    },
};

const ANDROID: EntryRules = EntryRules {
    trim: Trim::Nothing,
    tokens: Read::Refuse(Refusal::Token),
    all: Read::As(()),
    cidr: Read::Refuse(Refusal::Slash),
    address: AddressAs::Exact,
    empty_host: Read::As(()),
    under_star: Read::As(Covers::Subdomains),
    under_dot: Read::Refuse(Refusal::LeadingDot),
    starred_under_star: Read::Refuse(Refusal::LiteralStar),
    starred_under_dot: Read::Refuse(Refusal::LeadingDot),
    starred: Read::As(StarredAs::EdgeStar(Refusal::LiteralStar)),
    name: NameAs::Host,
    loose_ipv4: Read::Refuse(Refusal::AddressSpelling),
    trailing_dot: Read::Refuse(Refusal::TrailingDot),
    other_full_stop: Read::Refuse(Refusal::OtherFullStop),
    colon_outside_brackets: Read::Refuse(Refusal::Colon),
    port: PortRules {
        given: Read::Refuse(Refusal::Colon),
        empty: Read::Refuse(Refusal::Colon),
        ..ANY_PORT
    },
};

impl EntryRules {
    pub(crate) fn trim<'a>(&self, entry: &'a str) -> &'a str {
        match self.trim {
            Trim::Nothing => entry,
            Trim::Whitespace => entry.trim(),
            Trim::CSpace => {
                entry.trim_matches(|c| matches!(c, '\t' | '\n' | '\x0B' | '\x0C' | '\r' | ' '))
            }
            Trim::TrailingAsciiWhitespace => {
                entry.trim_end_matches(|c: char| c.is_ascii_whitespace())
            }
        }
    }

    /// Whether an entry with a trailing '.' names the same host as the entry without it.
    /// The lists read with these rules also strip a destination's trailing dot.
    const fn reads_trailing_dot(&self) -> bool {
        matches!(self.trailing_dot, Read::As(()))
    }

    /// Parse one entry. `Ok(None)` for an entry that names no host.
    pub(crate) fn parse(&self, entry: &str) -> Result<Option<HostPattern>, Error> {
        let entry = self.trim(entry);
        if entry.is_empty() {
            return Ok(None);
        }
        let lowered = entry.to_ascii_lowercase();
        let token = match lowered.as_str() {
            LOCAL_TOKEN => Some(HostPattern::Local),
            NO_LOOPBACK_TOKEN => Some(HostPattern::SubtractImplicit),
            _ => None,
        };
        if let Some(token) = token {
            self.tokens.or_refuse(entry)?;
            return Ok(Some(token));
        }
        refuse_non_host(entry, &lowered)?;
        if lowered == "*" {
            self.all.or_refuse(entry)?;
            return Ok(Some(HostPattern::All));
        }
        if lowered.contains('/') {
            return cidr(self.cidr.or_refuse(entry)?, entry, &lowered).map(Some);
        }
        let host = HostEntry::parse(entry, &lowered)?;
        self.refuse_unread_parts(&host)?;
        self.cover(&host)
    }

    /// The refusals that apply to an entry whatever its [`Form`]: the edges and the port.
    fn refuse_unread_parts(&self, host: &HostEntry<'_>) -> Result<(), Error> {
        let entry = host.entry;
        if host.written.ends_with('.') && !host.names_nothing() {
            self.trailing_dot.or_refuse(entry)?;
        }
        if host.ascii.starts_with('.') && !host.written.starts_with('.')
            || host.ascii.ends_with('.') && !host.written.ends_with('.')
        {
            self.other_full_stop.or_refuse(entry)?;
        }
        if !host.bracketed && host.written.contains(':') {
            self.colon_outside_brackets.or_refuse(entry)?;
        }
        if host.port.is_some() {
            self.port.given.or_refuse(entry)?;
        }
        if host.empty_port {
            self.port.empty.or_refuse(entry)?;
        }
        if host.port == Some(0) {
            self.port.zero.or_refuse(entry)?;
        }
        if host.bracketed && host.port.is_none() && !host.empty_port {
            self.port.bare_brackets.or_refuse(entry)?;
        }
        Ok(())
    }

    fn cover(&self, host: &HostEntry<'_>) -> Result<Option<HostPattern>, Error> {
        let (entry, port) = (host.entry, host.port);
        let domain = |suffix: &str, covers: Covers| HostPattern::Domain {
            suffix: DomainName::normalized(suffix),
            match_self: matches!(covers, Covers::HostAndSubdomains),
            port,
        };
        let wildcard = |pattern: String| HostPattern::Wildcard {
            pattern: Glob::normalized(pattern),
            port,
        };
        let refuse = |reason: Refusal| Err(Error::bypass(entry, reason));
        let pattern = match host.form()? {
            Form::Nothing => {
                self.empty_host.or_refuse(entry)?;
                return Ok(None);
            }
            Form::Address(ip) => match self.address {
                AddressAs::InetPton(reason) if host.written.parse::<IpAddr>().is_err() => {
                    return refuse(reason);
                }
                AddressAs::InetPton(_) if port.is_none() && !host.empty_port => {
                    HostPattern::Cidr(IpNet::from(ip))
                }
                AddressAs::InetPton(reason) if host.written != ip.to_string() => {
                    return refuse(reason);
                }
                AddressAs::Exact | AddressAs::InetPton(_) => HostPattern::Exact {
                    host: ExactHost::Ip(ip),
                    port,
                },
            },
            Form::UnderStar(rest) => domain(rest, self.under_star.or_refuse(entry)?),
            Form::UnderDot(suffix) => domain(&suffix[1..], self.under_dot.or_refuse(entry)?),
            Form::StarredUnderStar(rest) => {
                self.starred_under_star.or_refuse(entry)?;
                wildcard(format!("*.{rest}"))
            }
            Form::StarredUnderDot(text) => {
                self.starred_under_dot.or_refuse(entry)?;
                wildcard(format!("*{text}"))
            }
            Form::Starred("*") if port.is_none() => {
                self.all.or_refuse(entry)?;
                HostPattern::All
            }
            Form::Starred(text) => match self.starred.or_refuse(entry)? {
                StarredAs::Any => wildcard(text.to_owned()),
                StarredAs::NameDotStar(reason) => match text.strip_suffix(".*") {
                    Some(head) if !head.is_empty() && !head.contains('*') => {
                        wildcard(text.to_owned())
                    }
                    _ => return refuse(reason),
                },
                StarredAs::EdgeStar(reason) => {
                    let inner = match text.strip_prefix('*') {
                        Some(rest) => rest,
                        None => text.strip_suffix('*').unwrap_or(text),
                    };
                    if inner.contains('*') {
                        return refuse(reason);
                    }
                    wildcard(text.to_owned())
                }
            },
            Form::Name {
                host: Host::Ipv4(v4),
                ..
            } => {
                self.loose_ipv4.or_refuse(entry)?;
                HostPattern::Exact {
                    host: ExactHost::Ip(IpAddr::V4(v4)),
                    port,
                }
            }
            Form::Name { host, text } => match self.name {
                NameAs::Host => HostPattern::Exact {
                    host: ExactHost::from_host(host),
                    port,
                },
                NameAs::HostAndSubdomains => domain(text, Covers::HostAndSubdomains),
            },
        };
        if let HostPattern::Wildcard { pattern, .. } = &pattern
            && fixes_a_non_canonical_octet(pattern.as_str())
        {
            return refuse(Refusal::NonCanonicalOctet);
        }
        Ok(Some(pattern))
    }
}

struct HostEntry<'a> {
    entry: &'a str,
    written: &'a str,
    ascii: Cow<'a, str>,
    port: Option<u16>,
    empty_port: bool,
    bracketed: bool,
}

impl<'a> HostEntry<'a> {
    fn parse(entry: &'a str, lowered: &'a str) -> Result<Self, Error> {
        let (bracketed, port) =
            split_host_port(lowered).map_err(|reason| Error::bypass(entry, reason))?;
        let written = strip_brackets(bracketed);
        let is_bracketed = written.len() != bracketed.len();
        if is_bracketed
            && !matches!(
                crate::endpoint::parse_host(written),
                Ok(Host::Ipv4(_) | Host::Ipv6(_))
            )
        {
            return Err(Error::bypass(entry, Refusal::BracketedNonAddress));
        }
        if let Some(bad) = written.chars().find(|c| is_forbidden_host_char(*c)) {
            return Err(Error::bypass(entry, Refusal::ForbiddenChar(bad)));
        }
        let ascii = if written.is_ascii() {
            Cow::Borrowed(written)
        } else {
            Cow::Owned(idna_ascii(written).map_err(|reason| Error::bypass(entry, reason))?)
        };
        let host = Self {
            entry,
            written,
            ascii,
            port,
            empty_port: port.is_none() && bracketed.len() != lowered.len(),
            bracketed: is_bracketed,
        };
        host.check_labels()?;
        Ok(host)
    }

    fn subdomain_body(&self) -> Option<&str> {
        self.ascii
            .strip_prefix("*.")
            .or_else(|| self.ascii.strip_prefix('.'))
    }

    fn check_labels(&self) -> Result<(), Error> {
        let labelled = self.subdomain_body().unwrap_or(&self.ascii);
        let labelled = labelled.strip_suffix('.').unwrap_or(labelled);
        if !labelled.is_empty() && labelled.split('.').any(str::is_empty) {
            return Err(Error::bypass(self.entry, Refusal::EmptyLabel));
        }
        let Some(body) = self
            .subdomain_body()
            .map(|rest| rest.strip_suffix('.').unwrap_or(rest))
            .filter(|body| !body.is_empty())
        else {
            return Ok(());
        };
        let fits_a_dotted_quad = body.contains('*')
            && body.matches('.').count() < 3
            && body
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.' || b == b'*');
        match crate::endpoint::parse_host(body) {
            Ok(Host::Domain(_)) => Ok(()),
            Ok(_) => Err(Error::bypass(self.entry, Refusal::SubdomainOfAddress)),
            Err(_) if fits_a_dotted_quad => Ok(()),
            Err(_) => Err(Error::bypass(self.entry, Refusal::UnreachableName)),
        }
    }

    fn names_nothing(&self) -> bool {
        match self.ascii.strip_prefix("*.") {
            Some(rest) => matches!(rest, "" | "."),
            None => matches!(self.ascii.as_ref(), "" | "." | ".."),
        }
    }

    fn form(&self) -> Result<Form<'_>, Error> {
        if self.names_nothing() {
            return Ok(Form::Nothing);
        }
        if let Some(rest) = self.ascii.strip_prefix("*.") {
            let rest = rest.strip_suffix('.').unwrap_or(rest);
            return Ok(if rest.contains('*') {
                Form::StarredUnderStar(rest)
            } else {
                Form::UnderStar(rest)
            });
        }
        let text = self.ascii.strip_suffix('.').unwrap_or(&self.ascii);
        if let Ok(ip) = text.parse::<IpAddr>() {
            return Ok(Form::Address(ip));
        }
        Ok(match (text.starts_with('.'), text.contains('*')) {
            (true, true) => Form::StarredUnderDot(text),
            (true, false) => Form::UnderDot(text),
            (false, true) => Form::Starred(text),
            (false, false) => match crate::endpoint::parse_host(text) {
                Ok(host) => Form::Name { host, text },
                Err(_) => return Err(Error::bypass(self.entry, Refusal::UnreachableName)),
            },
        })
    }
}

/// The host part of an entry as spelled, before [`EntryRules`] decide what it covers. The
/// trailing '.' is already off.
enum Form<'a> {
    Nothing,
    /// `*.example.com`: the text after `*.`.
    UnderStar(&'a str),
    /// `*.a*b.com`: the text after `*.`.
    StarredUnderStar(&'a str),
    Address(IpAddr),
    /// Any other text with a `*` and no leading '.'.
    Starred(&'a str),
    /// `.example.com`, with its leading '.'.
    UnderDot(&'a str),
    /// `.a*b.com`, with its leading '.'.
    StarredUnderDot(&'a str),
    /// A name, or an IPv4 address spelled other than as four decimal octets.
    Name {
        host: Host,
        text: &'a str,
    },
}

impl HostPattern {
    /// Parse one bypass entry. `Ok(None)` for empty and for anything with no host left to
    /// match on: `:8080`, `.`, `..`, `*.`.
    ///
    /// ```
    /// # use proxy_watch::HostPattern;
    /// let p = HostPattern::parse("*.example.com").unwrap().unwrap();
    /// assert!(matches!(p, HostPattern::Domain { match_self: false, .. }));
    /// ```
    ///
    /// An address entry is stored as the destination's [`Host`] reads it: `010.0.0.1` is
    /// `8.0.0.1` and `192.168.1` is `192.168.0.1`. A four-part CIDR address folds the same
    /// way (`0x0a.0.0.0/8` is `10.0.0.0/8`); a short-form one (`192.168.1/24`) is an error.
    /// A mapped-spelling block (`::ffff:10.0.0.0/104`) matches as `10.0.0.0/8`, as it does
    /// in a [`parse::no_proxy`](crate::parse::no_proxy) list; a store's list compares a
    /// mapped destination as IPv6.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidBypassPattern`] for `@`, internal whitespace, a `scheme://` prefix,
    /// a character that cannot appear in a host name (WHATWG forbidden domain code points
    /// not already rejected above), an empty label (`a..b`), a subdomain of an address
    /// (`.10.0.0.1`), a name no destination could carry (`example.123`), bad CIDR `/`, bad
    /// port, bad IPv6 brackets, or non-ASCII text with no punycode spelling.
    pub fn parse(entry: &str) -> Result<Option<Self>, Error> {
        SUFFIX.parse(entry)
    }

    fn matches(
        &self,
        host_text: &str,
        ip: Option<IpAddr>,
        written: Option<IpAddr>,
        port: Option<u16>,
        reduce: bool,
        globs_by_label: bool,
    ) -> bool {
        match self {
            HostPattern::All => true,
            HostPattern::Cidr(net) => {
                let net = if reduce {
                    reduce_mapped_net(*net)
                } else {
                    *net
                };
                ip.is_some_and(|ip| net.contains(&ip))
                    || written.is_some_and(|written| net.contains(&written))
            }
            HostPattern::Exact {
                host,
                port: rule_port,
            } => {
                let hit = match (host, ip) {
                    (ExactHost::Ip(rule_ip), Some(destination_ip)) => {
                        let rule_ip = if reduce {
                            reduce_mapped(*rule_ip)
                        } else {
                            *rule_ip
                        };
                        rule_ip == destination_ip
                    }
                    (ExactHost::Ip(rule_ip), None) => host_text == rule_ip.to_string(),
                    (ExactHost::Name(name), _) => host_text == name.as_str(),
                };
                hit && port_matches(*rule_port, port)
            }
            HostPattern::Domain {
                suffix,
                match_self,
                port: rule_port,
            } => {
                let hit = host_text
                    .strip_suffix(suffix.as_str())
                    .is_some_and(|rest| rest.ends_with('.') || (*match_self && rest.is_empty()));
                hit && port_matches(*rule_port, port)
            }
            HostPattern::Wildcard {
                pattern,
                port: rule_port,
            } => {
                let pattern = pattern.as_str();
                let hit = glob_match(pattern, host_text)
                    && (!globs_by_label || name_dot_star_matches_by_label(pattern, host_text));
                hit && port_matches(*rule_port, port)
            }
            HostPattern::Local => is_simple_host_name(host_text, ip),
            HostPattern::SubtractImplicit => false,
        }
    }
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostPattern::All => f.write_str("*"),
            HostPattern::Cidr(net) => write!(f, "{net}"),
            HostPattern::Exact { host, port } => write_with_port(f, &host.to_string(), *port),
            HostPattern::Domain {
                suffix,
                match_self: true,
                port,
            } => write_with_port(f, suffix.as_str(), *port),
            HostPattern::Domain { suffix, port, .. } => {
                write_with_port(f, &format!(".{suffix}"), *port)
            }
            HostPattern::Wildcard { pattern, port } => write_with_port(f, pattern.as_str(), *port),
            HostPattern::Local => f.write_str(LOCAL_TOKEN),
            HostPattern::SubtractImplicit => f.write_str(NO_LOOPBACK_TOKEN),
        }
    }
}

/// The Windows `ProxyOverride` token that bypasses dot-less (intranet) host names.
pub const LOCAL_TOKEN: &str = "<local>";

/// Subtracts the whole implicit bypass set ([`BypassRules::implicit`]) from the entries
/// written before it.
pub const NO_LOOPBACK_TOKEN: &str = "<-loopback>";

/// The destinations a resolver sends direct with no list entry naming them: the implicit
/// bypass set, held in [`BypassRules::implicit`].
///
/// A rule set read from a store carries that store's resolver's set.
///
/// | Destination | `Broad` | `WinInet` | `CfNetwork` | `Empty` |
/// |---|---|---|---|---|
/// | `localhost` (any case) | ✓ | ✓ | ✓ | |
/// | `loopback` | ✓ | ✓ | | |
/// | `127.0.0.1`, `[::1]` | ✓ | ✓ | ✓ | |
/// | the rest of `127.0.0.0/8` | ✓ | | | |
/// | `*.localhost`, a trailing dot | ✓ | | | |
/// | `169.254.0.0/16`, `[fe80::]/10` | | ✓ | | |
/// | an IPv4-mapped spelling of a loopback address | ✓ | | | |
///
/// [`HostPattern::SubtractImplicit`] (`<-loopback>`) subtracts whichever set is in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum ImplicitBypass {
    /// The default, and what [`parse::no_proxy`] carries.
    ///
    /// [`parse::no_proxy`]: crate::parse::no_proxy
    #[default]
    Broad,
    /// WinINet's, which [`parse::proxy_override`](crate::parse::proxy_override) and the
    /// Windows store carry: the names `localhost` and `loopback`, the addresses
    /// `127.0.0.1` and `::1`, and the link-local ranges.
    WinInet,
    /// CFNetwork's: the name `localhost` and the addresses `127.0.0.1` and `::1`. In force
    /// only while the settings carry a non-empty `ExceptionsList` whose every element is a
    /// non-empty string, or `ExcludeSimpleHostnames` at all; otherwise the store carries
    /// [`Empty`](Self::Empty).
    CfNetwork,
    /// No implicit bypass: every destination is decided by the entries. GNOME's
    /// `GSimpleProxyResolver`, KDE's KIO and Android's `ProxyInfo` have none.
    Empty,
}

impl ImplicitBypass {
    fn covers(self, host_text: &str, ip: Option<IpAddr>) -> bool {
        match self {
            Self::Broad => is_loopback(host_text, ip.map(reduce_mapped)),
            Self::WinInet => match ip {
                Some(ip) => is_loopback_address(ip) || is_link_local(Some(ip)),
                None => host_text == "localhost" || host_text == "loopback",
            },
            Self::CfNetwork => match ip {
                Some(ip) => is_loopback_address(ip),
                None => host_text == "localhost",
            },
            Self::Empty => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    NoName,
    EmptyLabel,
    UnreachableName,
    AddressSpelling,
    Whitespace,
    NonCanonicalOctet,
    TrailingDot,
    OtherFullStop,
    EmptyPort,
    Colon,
    PortZero,
    BareBrackets,
    Token,
    NotAMask,
    Slash,
    LeadingDot,
    LiteralStar,
    BracketedNonAddress,
    ForbiddenChar(char),
    SubdomainOfAddress,
    StarBesideNonAscii,
    IdnaMapsToStar,
    InvalidIdna,
    InvalidCidr,
    CidrNotFourOctets,
    Credentials,
    NamesScheme,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::NoName => "entry leaves no host name",
            Self::EmptyLabel => "entry has an empty label",
            Self::UnreachableName => "entry is not a host name a URL can carry",
            Self::AddressSpelling => "entry is an address spelling this source does not read",
            Self::Whitespace => "entry contains whitespace",
            Self::NonCanonicalOctet => {
                "entry is an IPv4 glob with an octet no canonical address writes"
            }
            Self::TrailingDot => "entry has a trailing '.' this source compares as written",
            Self::OtherFullStop => "entry starts or ends in a full stop other than '.'",
            Self::EmptyPort => "entry has a ':' with no port after it",
            Self::Colon => "entry has a ':' outside brackets this source does not read",
            Self::PortZero => "entry has port 0, which this source does not read as every port",
            Self::BareBrackets => {
                "entry is a bracketed address without a port, which this source refuses"
            }
            Self::Token => "entry is a WinINet token this source does not read",
            Self::NotAMask => {
                "entry is a CIDR block with bits past the prefix or a leading zero, which this \
                 source does not read"
            }
            Self::Slash => {
                "entry has a '/' this source does not read; on Windows it invalidates the whole \
                 bypass list"
            }
            Self::LeadingDot => {
                "entry has a leading '.' this source does not read; on Windows it invalidates \
                 the whole bypass list"
            }
            Self::LiteralStar => "entry has a '*' this source does not read as a wildcard",
            Self::BracketedNonAddress => "entry is bracketed but is not an address",
            Self::ForbiddenChar(bad) => {
                return write!(
                    f,
                    "entry contains {bad:?}, which cannot appear in a host name"
                );
            }
            Self::SubdomainOfAddress => "entry names a subdomain of an address",
            Self::StarBesideNonAscii => "entry has a label with both a '*' and non-ASCII text",
            Self::IdnaMapsToStar => "entry has non-ASCII text that IDNA maps to '*'",
            Self::InvalidIdna => {
                "entry has non-ASCII text that is not a valid internationalised domain name"
            }
            Self::InvalidCidr => "entry has a '/' but is not a valid CIDR block",
            Self::CidrNotFourOctets => {
                "entry is a CIDR block whose IPv4 address is not four decimal octets"
            }
            Self::Credentials => "entry looks like a proxy URL with credentials",
            Self::NamesScheme => "entry names a scheme, and a bypass entry applies to every scheme",
        };
        f.write_str(text)
    }
}

/// Destinations that must not go through a proxy
/// ([`parse::no_proxy`](crate::parse::no_proxy) / [`parse::proxy_override`](crate::parse::proxy_override)).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BypassRules {
    pub patterns: Vec<HostPattern>,
    /// Dot-less host bypass as a switch (macOS `ExcludeSimpleHostnames`). Unlike
    /// [`HostPattern::Local`] it covers dot-less IPv6 literals and is not inverted by
    /// [`reversed_exceptions`](Self::reversed_exceptions).
    pub exclude_simple_hostnames: bool,
    /// KDE/`config-kde` inclusion list: the entries name the destinations that use the
    /// proxy, and other destinations bypass it. The implicit set, where there is one, still
    /// applies; see [`matches`](Self::matches).
    pub reversed_exceptions: bool,
    /// Unparseable originals. They affect the result under
    /// [`reversed_exceptions`](Self::reversed_exceptions).
    pub rejected: Vec<RejectedValue>,
    /// Whether a destination's port counts only when the URL wrote one, so `example.com:80`
    /// does not match `http://example.com/`. Set for GNOME `ignore-hosts` only, as GLib
    /// compares port 0 for a portless URL. Read by [`matches_url`](Self::matches_url), not by
    /// [`matches`](Self::matches).
    ///
    /// `Url` drops a default port, so `http://host:80/` does not match `host:80` either; that
    /// destination uses the proxy.
    pub(crate) require_explicit_port: bool,
    /// The destinations bypassed with no entry naming them. [`ImplicitBypass::Broad`]
    /// unless the source says otherwise; each store sets its own resolver's set.
    pub implicit: ImplicitBypass,
    /// Whether an IPv4-mapped destination (`[::ffff:10.0.0.1]`) is matched against the
    /// [`Cidr`](HostPattern::Cidr) and address [`Exact`](HostPattern::Exact) entries as the
    /// IPv4 address it maps. A [`Wildcard`](HostPattern::Wildcard) sees the IPv6 text. Set
    /// by default and for [`parse::no_proxy`](crate::parse::no_proxy); cleared for every
    /// store's list. [`implicit`](Self::implicit) does not read it.
    pub(crate) ipv4_mapped_as_ipv4: bool,
    /// Whether a destination's trailing dot is removed before it is matched against the
    /// entries. Set by
    /// default, for [`parse::no_proxy`](crate::parse::no_proxy), and for macOS and iOS;
    /// cleared for the stores that compare the name as written. The implicit set and the
    /// simple-hostname switch do not read it.
    pub(crate) strip_trailing_dot: bool,
    /// Whether a [`HostPattern::Wildcard`] matches only where macOS also matches it, reading
    /// `name.*` label by label from the right: a destination label after `name` that
    /// repeats the last label of `name` stops the match, so `169.254.1.*` does not match
    /// `169.254.1.1`. A glob of another shape then matches nothing. Set for macOS and iOS
    /// only.
    pub(crate) globs_by_label: bool,
}

impl Default for BypassRules {
    fn default() -> Self {
        Self::new()
    }
}

impl BypassRules {
    /// An empty rule set with the [`ImplicitBypass::Broad`] implicit set, so loopback
    /// destinations are bypassed. It compares destinations as a
    /// [`parse::no_proxy`](crate::parse::no_proxy) list does.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            patterns: Vec::new(),
            exclude_simple_hostnames: false,
            reversed_exceptions: false,
            rejected: Vec::new(),
            require_explicit_port: false,
            implicit: ImplicitBypass::Broad,
            ipv4_mapped_as_ipv4: true,
            strip_trailing_dot: true,
            globs_by_label: false,
        }
    }

    pub(crate) fn for_dialect(dialect: BypassDialect) -> Self {
        let mut rules = Self::new();
        if dialect == BypassDialect::Suffix {
            return rules;
        }
        rules.ipv4_mapped_as_ipv4 = false;
        rules.strip_trailing_dot = dialect.rules().reads_trailing_dot();
        match dialect {
            BypassDialect::Suffix => {}
            BypassDialect::Windows => rules.implicit = ImplicitBypass::WinInet,
            BypassDialect::MacOs => {
                rules.implicit = ImplicitBypass::CfNetwork;
                rules.globs_by_label = true;
            }
            BypassDialect::Gnome => {
                rules.implicit = ImplicitBypass::Empty;
                rules.require_explicit_port = true;
            }
            BypassDialect::Kde | BypassDialect::Android => rules.implicit = ImplicitBypass::Empty,
        }
        rules
    }

    /// Whether an implicit bypass set is in force: [`implicit`](Self::implicit) is not
    /// [`ImplicitBypass::Empty`] and the list carries no [`HostPattern::SubtractImplicit`]
    /// (`<-loopback>`). Entries are not read, so a list under `Empty` that names
    /// `localhost` answers `false` and still bypasses `localhost`.
    /// Approximate, since `<-loopback>` subtracts only from the entries before it; ask
    /// [`matches`](Self::matches) about a destination.
    ///
    /// ```
    /// # use proxy_watch::{parse, ImplicitBypass};
    /// assert!(parse::no_proxy("localhost").bypass_loopback());
    /// assert!(!parse::proxy_override("<-loopback>").bypass_loopback());
    /// let mut listed = parse::no_proxy("localhost");
    /// listed.implicit = ImplicitBypass::Empty;
    /// assert!(!listed.bypass_loopback());
    /// assert!(listed.matches_authority("localhost"));
    /// assert!(!listed.matches_authority("127.0.0.1"));
    /// // The token is in the list, so this is `false`, but `localhost`, written after it,
    /// // still bypasses that one destination.
    /// let readded = parse::proxy_override("<-loopback>;localhost");
    /// assert!(!readded.bypass_loopback());
    /// assert!(readded.matches_authority("localhost"));
    /// assert!(!readded.matches_authority("127.0.0.1"));
    /// ```
    #[must_use]
    pub fn bypass_loopback(&self) -> bool {
        self.implicit != ImplicitBypass::Empty && !self.subtracts_implicit()
    }

    fn subtracts_implicit(&self) -> bool {
        self.patterns
            .iter()
            .any(|p| matches!(p, HostPattern::SubtractImplicit))
    }

    pub(crate) fn push_pattern(&mut self, pattern: HostPattern) {
        self.patterns.push(pattern);
    }

    pub(crate) fn dedup_patterns(&mut self) {
        let mut seen = HashSet::with_capacity(self.patterns.len());
        self.patterns.retain(|pattern| {
            if matches!(pattern, HostPattern::SubtractImplicit) {
                seen.clear();
                return true;
            }
            seen.insert(pattern.clone())
        });
    }

    pub(crate) fn push_entry_in(&mut self, entry: &str, rules: &EntryRules) {
        self.push_entry_from(entry, rules, RejectionSource::BypassList);
    }

    #[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
    pub(crate) fn push_entry_from(
        &mut self,
        entry: &str,
        rules: &EntryRules,
        source: RejectionSource,
    ) {
        match rules.parse(entry) {
            Ok(Some(pattern)) => self.push_pattern(pattern),
            Ok(None) => {}
            Err(err) => {
                crate::trace::warning!(
                    error = %crate::trace::SafeError(&err),
                    "skipping an unparseable bypass list entry"
                );
                self.rejected.push(RejectedValue::new(
                    RejectionKind::InvalidBypassPattern,
                    source,
                    entry,
                ));
            }
        }
    }

    /// Whether either representation of the dot-less host rule is present: the
    /// [`exclude_simple_hostnames`](Self::exclude_simple_hostnames) switch or a
    /// [`HostPattern::Local`] entry.
    ///
    /// The two differ on dot-less IPv6 literals and under
    /// [`reversed_exceptions`](Self::reversed_exceptions); ask [`matches`](Self::matches)
    /// about a destination.
    #[must_use]
    pub fn excludes_simple_hostnames(&self) -> bool {
        self.exclude_simple_hostnames
            || self
                .patterns
                .iter()
                .any(|p| matches!(p, HostPattern::Local))
    }

    /// No entries and neither switch. A list holding only `<-loopback>` is not empty. An
    /// empty list can still bypass the [`implicit`](Self::implicit) set.
    ///
    /// ```
    /// # use proxy_watch::{parse, BypassRules};
    /// assert!(BypassRules::new().is_empty());
    /// assert!(parse::no_proxy("").is_empty());
    /// // `<-loopback>` is an instruction, not an absence of one.
    /// assert!(!parse::proxy_override("<-loopback>").is_empty());
    /// ```
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty() && !self.exclude_simple_hostnames && !self.reversed_exceptions
    }

    /// Whether `host` bypasses the proxy.
    ///
    /// An empty host does not bypass. A `Host::Domain` is matched as text, not re-parsed as
    /// an address, and no name is resolved. A ported rule does not match `port = None`. A
    /// destination's trailing dot is ignored by a `no_proxy`, macOS or iOS list and
    /// compared as written by the other stores' lists.
    ///
    /// Entries are evaluated from last to first, and the first match decides. Order matters
    /// only with `<-loopback>`: `127.0.0.1;<-loopback>` proxies `127.0.0.1`,
    /// `<-loopback>;127.0.0.1` does not. With no match, the [`implicit`](Self::implicit) set
    /// decides. Neither it nor
    /// [`exclude_simple_hostnames`](Self::exclude_simple_hostnames) is inverted by
    /// [`reversed_exceptions`](Self::reversed_exceptions), under which a non-empty
    /// [`rejected`](Self::rejected) keeps unnamed destinations on the proxy.
    ///
    /// ```
    /// # use proxy_watch::parse;
    /// let rules = parse::no_proxy("localhost, .example.com, 10.0.0.0/8");
    /// assert!(rules.matches_authority("www.example.com"));
    /// assert!(rules.matches_authority("10.1.2.3:443"));
    /// assert!(!rules.matches_authority("example.org"));
    /// // Loopback bypasses even though the list above names only `localhost`; link-local
    /// // does not, in `no_proxy`.
    /// assert!(rules.matches_authority("127.0.0.2"));
    /// assert!(!rules.matches_authority("169.254.1.1"));
    /// // A Windows list carries WinINet's implicit set, which includes `127.0.0.1` but not
    /// // the rest of `127.0.0.0/8`, and includes link-local.
    /// assert!(parse::proxy_override("").matches_authority("169.254.1.1"));
    /// assert!(parse::proxy_override("").matches_authority("127.0.0.1"));
    /// assert!(!parse::proxy_override("").matches_authority("127.0.0.2"));
    /// ```
    #[must_use]
    pub fn matches(&self, host: &Host, port: Option<u16>) -> bool {
        let text = host_key(host);
        if text.is_empty() {
            return false;
        }
        let written = host_ip(host);
        let reduce = self.ipv4_mapped_as_ipv4;
        let ip = if reduce {
            written.map(reduce_mapped)
        } else {
            written
        };
        let implicit = self.implicit.covers(&text, written);
        let entry_text = if self.strip_trailing_dot {
            text.strip_suffix('.').unwrap_or(&text)
        } else {
            &text
        };
        let unnamed = self.reversed_exceptions && self.rejected.is_empty();

        if self.exclude_simple_hostnames
            && !text.contains('.')
            && (!self.subtracts_implicit() || !implicit)
        {
            return true;
        }

        for pattern in self.patterns.iter().rev() {
            if matches!(pattern, HostPattern::SubtractImplicit) {
                if implicit {
                    return unnamed;
                }
            } else if pattern.matches(
                if matches!(pattern, HostPattern::Local) {
                    &text
                } else {
                    entry_text
                },
                ip,
                written,
                port,
                reduce,
                self.globs_by_label,
            ) {
                return !self.reversed_exceptions;
            }
        }
        implicit || unnamed
    }

    /// Whether a destination URL bypasses the proxy.
    ///
    /// Prefer this over [`matches`](Self::matches) for a `Url`: a GNOME `ignore-hosts`
    /// entry with a port matches only a URL that writes that port, which only this method
    /// can tell. `Url` drops a default port, so under GNOME `http://host:80/` does not match
    /// `host:80` and uses the proxy. A URL with no host (`data:`) does not bypass.
    ///
    /// ```
    /// # use proxy_watch::parse;
    /// # use url::Url;
    /// let rules = parse::no_proxy(".example.com");
    /// assert!(rules.matches_url(&Url::parse("https://www.example.com/x").unwrap()));
    /// assert!(!rules.matches_url(&Url::parse("https://example.org/").unwrap()));
    /// assert!(!rules.matches_url(&Url::parse("data:,hello").unwrap()));
    /// ```
    #[must_use]
    pub fn matches_url(&self, url: &Url) -> bool {
        let Some(host) = crate::endpoint::request_host(url) else {
            return false;
        };
        let port = if self.require_explicit_port {
            url.port()
        } else {
            url.port_or_known_default()
        };
        self.matches(&host, port)
    }

    /// Convenience wrapper around [`BypassRules::matches`] taking a `host[:port]`
    /// string such as `example.com:8080` or `[::1]:443`.
    ///
    /// Unparseable input does not bypass. No default port is filled in, so `example.com:80`
    /// does not match `example.com`; [`matches_url`](Self::matches_url) fills one in.
    #[must_use]
    pub fn matches_authority(&self, authority: &str) -> bool {
        let Ok((host_text, port)) = split_host_port(authority.trim()) else {
            return false;
        };
        if host_text.trim() != host_text {
            return false;
        }
        let Ok(host) = crate::endpoint::parse_host(host_text) else {
            return false;
        };
        self.matches(&host, port)
    }
}

fn is_forbidden_host_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '#' | '%' | '<' | '>' | '?' | '[' | '\\' | ']' | '^' | '|'
        )
}

fn idna_ascii(host_text: &str) -> Result<String, Refusal> {
    const LOAN: &str = ".a";

    let mut out = String::with_capacity(host_text.len());
    for (index, label) in host_text.split('.').enumerate() {
        if index > 0 {
            out.push('.');
        }
        if label.is_ascii() {
            out.push_str(label);
            continue;
        }
        if label.contains('*') {
            return Err(Refusal::StarBesideNonAscii);
        }
        match Host::parse(&format!("{label}{LOAN}")) {
            Ok(Host::Domain(ascii)) if ascii.contains('*') => {
                return Err(Refusal::IdnaMapsToStar);
            }
            Ok(Host::Domain(ascii)) if ascii.len() > LOAN.len() && ascii.ends_with(LOAN) => {
                out.push_str(&ascii[..ascii.len() - LOAN.len()]);
            }
            _ => {
                return Err(Refusal::InvalidIdna);
            }
        }
    }
    Ok(out)
}

fn invalid_cidr(entry: &str) -> Error {
    Error::bypass(entry, Refusal::InvalidCidr)
}

fn cidr(how: CidrAs, entry: &str, lowered: &str) -> Result<HostPattern, Error> {
    use Ipv4Reading::{Folded, NotAnAddress, Short, Strict};
    let folded = || Error::bypass(entry, Refusal::CidrNotFourOctets);
    match how {
        CidrAs::UrlHost => parse_cidr(entry, lowered, |address| match address {
            Strict(v4) | Folded(v4) => Ok(v4),
            Short(_) | NotAnAddress => Err(invalid_cidr(entry)),
        }),
        CidrAs::Decimal => parse_cidr(entry, lowered, |address| match address {
            Strict(v4) => Ok(v4),
            Folded(_) => Err(folded()),
            Short(_) | NotAnAddress => Err(invalid_cidr(entry)),
        }),
        CidrAs::DecimalPadded => parse_cidr(entry, lowered, |address| match address {
            Strict(v4) => Ok(v4),
            Folded(_) => Err(folded()),
            Short(text) => pad_short_ipv4(text).ok_or_else(|| invalid_cidr(entry)),
            NotAnAddress => Err(invalid_cidr(entry)),
        }),
        CidrAs::Mask(otherwise) => mask(lowered)
            .map(HostPattern::Cidr)
            .ok_or_else(|| Error::bypass(entry, otherwise)),
    }
}

fn parse_cidr(
    entry: &str,
    lowered: &str,
    read_address: impl FnOnce(Ipv4Reading<'_>) -> Result<Ipv4Addr, Error>,
) -> Result<HostPattern, Error> {
    let Some((address, prefix)) = lowered.split_once('/') else {
        return Err(invalid_cidr(entry));
    };
    if address.contains(':') {
        return lowered
            .parse::<Ipv6Net>()
            .map(|net| HostPattern::Cidr(IpNet::V6(net)))
            .map_err(|_| invalid_cidr(entry));
    }
    let address = read_address(read_ipv4(address))?;
    let prefix = ipv4_prefix_len(prefix).ok_or_else(|| invalid_cidr(entry))?;
    Ipv4Net::new(address, prefix)
        .map(|net| HostPattern::Cidr(IpNet::V4(net)))
        .map_err(|_| invalid_cidr(entry))
}

fn name_dot_star_matches_by_label(pattern: &str, host_text: &str) -> bool {
    let Some(name) = pattern.strip_suffix(".*") else {
        return false;
    };
    if name.is_empty() || name.contains('*') {
        return false;
    }
    let name: Vec<&str> = name.split('.').collect();
    let labels: Vec<&str> = host_text.split('.').collect();
    labels
        .iter()
        .rposition(|label| Some(label) == name.last())
        .is_some_and(|last| last + 1 == name.len() && labels[..=last] == name[..])
}

fn port_matches(rule_port: Option<u16>, port: Option<u16>) -> bool {
    match rule_port {
        None => true,
        Some(expected) => port == Some(expected),
    }
}

fn refuse_non_host(entry: &str, lowered: &str) -> Result<(), Error> {
    if entry.contains('@') {
        return Err(Error::bypass(
            entry,
            format!(
                "{} ({})",
                Refusal::Credentials,
                redact_offending_token(entry)
            ),
        ));
    }

    if entry.chars().any(char::is_whitespace) {
        return Err(Error::bypass(entry, Refusal::Whitespace));
    }

    if lowered.contains("://") {
        return Err(Error::bypass(entry, Refusal::NamesScheme));
    }
    Ok(())
}

/// Whether a glob whose last label is a decimal number, so that only an IPv4 address can
/// match it, fixes an octet that no canonical dotted quad writes.
fn fixes_a_non_canonical_octet(pattern: &str) -> bool {
    let decimal = |label: &str| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit());
    if !pattern.rsplit('.').next().is_some_and(decimal) {
        return false;
    }
    pattern
        .split('.')
        .filter(|label| decimal(label))
        .any(|label| label.len() > 1 && label.starts_with('0') || label.parse::<u8>().is_err())
}

fn mask(entry: &str) -> Option<IpNet> {
    let (address, prefix) = match entry.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (entry, None),
    };
    let address: IpAddr = address.parse().ok()?;
    let full = if address.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(text) if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) => {
            text.parse::<u8>().ok()?
        }
        Some(_) => return None,
        None => full,
    };
    let net = IpNet::new(address, prefix).ok()?;
    (net.trunc().addr() == address).then_some(net)
}

fn is_loopback(host_text: &str, ip: Option<IpAddr>) -> bool {
    if let Some(ip) = ip {
        return ip.is_loopback();
    }
    let name = host_text.strip_suffix('.').unwrap_or(host_text);
    name == "localhost" || name == "loopback" || name.ends_with(".localhost")
}

fn is_link_local(ip: Option<IpAddr>) -> bool {
    match ip {
        Some(IpAddr::V4(v4)) => v4.is_link_local(),
        Some(IpAddr::V6(v6)) => v6.is_unicast_link_local(),
        None => false,
    }
}

fn is_simple_host_name(host_text: &str, ip: Option<IpAddr>) -> bool {
    ip.is_none() && !host_text.contains('.')
}

fn host_key(host: &Host) -> String {
    match host {
        Host::Domain(domain) if !domain.is_ascii() => idna_ascii(domain)
            .unwrap_or_else(|_| domain.clone())
            .to_ascii_lowercase(),
        Host::Domain(domain) => domain.to_ascii_lowercase(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    }
}

fn host_ip(host: &Host) -> Option<IpAddr> {
    match host {
        Host::Domain(_) => None,
        Host::Ipv4(ip) => Some(IpAddr::V4(*ip)),
        Host::Ipv6(ip) => Some(IpAddr::V6(*ip)),
    }
}

fn reduce_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn is_loopback_address(ip: IpAddr) -> bool {
    ip == IpAddr::V4(Ipv4Addr::LOCALHOST) || ip == IpAddr::V6(Ipv6Addr::LOCALHOST)
}

fn reduce_mapped_net(net: IpNet) -> IpNet {
    let IpNet::V6(v6) = net else {
        return net;
    };
    let (Some(addr), true) = (v6.addr().to_ipv4_mapped(), v6.prefix_len() >= 96) else {
        return net;
    };
    Ipv4Net::new(addr, v6.prefix_len() - 96).map_or(net, IpNet::V4)
}

fn write_with_port(f: &mut fmt::Formatter<'_>, base: &str, port: Option<u16>) -> fmt::Result {
    match port {
        Some(port) => write!(f, "{base}:{port}"),
        None => f.write_str(base),
    }
}

#[cfg(test)]
mod tests {
    use super::BypassDialect;

    const DIALECTS: [BypassDialect; 6] = [
        BypassDialect::Suffix,
        BypassDialect::Windows,
        BypassDialect::MacOs,
        BypassDialect::Gnome,
        BypassDialect::Kde,
        BypassDialect::Android,
    ];

    fn answer(entry: &str, dialect: BypassDialect) -> String {
        let rules = crate::parse::bypass_entries_in(std::iter::once(entry), dialect);
        if !rules.rejected.is_empty() {
            return "!".to_owned();
        }
        if rules.patterns.is_empty() {
            return "-".to_owned();
        }
        rules
            .patterns
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn the_destination_switches_change_only_what_they_name() {
        let mut exact = crate::parse::proxy_override("corp.example");
        exact.strip_trailing_dot = true;
        assert!(exact.matches_authority("corp.example."));
        assert!(exact.matches_authority("corp.example"));
        assert!(!exact.matches_authority("www.corp.example."));

        let mut block = crate::parse::no_proxy("10.0.0.0/8");
        block.ipv4_mapped_as_ipv4 = false;
        assert!(block.matches_authority("10.1.2.3"));
        assert!(!block.matches_authority("[::ffff:10.1.2.3]"));

        let mut address = crate::parse::no_proxy("10.0.0.1");
        address.ipv4_mapped_as_ipv4 = false;
        assert!(address.matches_authority("10.0.0.1"));
        assert!(!address.matches_authority("[::ffff:10.0.0.1]"));
    }

    #[test]
    fn a_dialect_strips_a_destination_s_trailing_dot_where_it_reads_an_entry_s() {
        use super::BypassRules;
        for (dialect, stripped) in [
            (BypassDialect::Suffix, true),
            (BypassDialect::Windows, false),
            (BypassDialect::MacOs, true),
            (BypassDialect::Gnome, false),
            (BypassDialect::Kde, false),
            (BypassDialect::Android, false),
        ] {
            let rules = BypassRules::for_dialect(dialect);
            assert_eq!(rules.strip_trailing_dot, stripped, "{dialect:?}");
            assert_eq!(
                dialect.rules().parse("example.com.").is_ok(),
                stripped,
                "{dialect:?}"
            );
        }
    }

    #[test]
    fn bypass_loopback_is_false_where_the_dialect_has_no_implicit_set() {
        use super::{BypassRules, ImplicitBypass};
        for (dialect, implicit) in [
            (BypassDialect::Suffix, ImplicitBypass::Broad),
            (BypassDialect::Windows, ImplicitBypass::WinInet),
            (BypassDialect::MacOs, ImplicitBypass::CfNetwork),
            (BypassDialect::Gnome, ImplicitBypass::Empty),
            (BypassDialect::Kde, ImplicitBypass::Empty),
            (BypassDialect::Android, ImplicitBypass::Empty),
        ] {
            let rules = BypassRules::for_dialect(dialect);
            assert_eq!(rules.implicit, implicit, "{dialect:?}");
            assert!(rules.patterns.is_empty(), "{dialect:?}");
            assert_eq!(
                rules.bypass_loopback(),
                implicit != ImplicitBypass::Empty,
                "{dialect:?}"
            );
            assert_eq!(
                rules.matches_authority("localhost"),
                implicit != ImplicitBypass::Empty,
                "{dialect:?}"
            );
        }
    }

    #[test]
    fn a_star_with_an_empty_port_is_the_same_rule_as_a_star() {
        assert_eq!(
            crate::parse::no_proxy("*:").patterns,
            crate::parse::no_proxy("*").patterns
        );
        assert_eq!(crate::parse::no_proxy("*,*:").patterns.len(), 1);
    }

    #[test]
    fn each_dialect_reads_the_entries_whose_answer_depends_on_the_dialect() {
        let table: &[(&str, [&str; 6])] = &[
            (":8080", ["-", "-", "!", "!", "-", "!"]),
            ("..", ["-", "-", "-", "!", "-", "-"]),
            ("*.", ["-", "-", "-", "!", "-", "-"]),
            ("*", ["*", "*", "!", "!", "*", "*"]),
            (
                "<local>",
                ["<local>", "<local>", "<local>", "!", "<local>", "!"],
            ),
            (
                "10.0.0.1",
                [
                    "10.0.0.1",
                    "10.0.0.1",
                    "10.0.0.1",
                    "10.0.0.1/32",
                    "10.0.0.1",
                    "10.0.0.1",
                ],
            ),
            ("::1", ["[::1]", "[::1]", "[::1]", "::1/128", "[::1]", "!"]),
            ("[::1]", ["[::1]", "[::1]", "[::1]", "!", "[::1]", "[::1]"]),
            (
                "10.0.0.1:80",
                [
                    "10.0.0.1:80",
                    "10.0.0.1:80",
                    "!",
                    "10.0.0.1:80",
                    "10.0.0.1:80",
                    "!",
                ],
            ),
            (
                "example.com:0",
                [
                    "example.com:0",
                    "example.com:0",
                    "!",
                    "!",
                    "example.com:0",
                    "!",
                ],
            ),
            (
                "example.com:",
                ["example.com", "!", "!", "example.com", "!", "!"],
            ),
            ("[::1]:", ["[::1]", "!", "!", "[::1]", "!", "!"]),
            ("*:", ["*", "!", "!", "!", "!", "!"]),
            (
                "[2001:0db8::1]:8080",
                [
                    "[2001:db8::1]:8080",
                    "[2001:db8::1]:8080",
                    "!",
                    "!",
                    "[2001:db8::1]:8080",
                    "!",
                ],
            ),
            (
                "[2001:db8::1]:8080",
                [
                    "[2001:db8::1]:8080",
                    "[2001:db8::1]:8080",
                    "!",
                    "[2001:db8::1]:8080",
                    "[2001:db8::1]:8080",
                    "!",
                ],
            ),
            (
                "example.com.",
                ["example.com", "!", "example.com", "!", "!", "!"],
            ),
            (
                "example。",
                ["example", "!", "example", "example", "!", "!"],
            ),
            (
                "。example",
                [".example", "!", ".example", "example", "!", "!"],
            ),
            (
                ".日本",
                [
                    ".xn--wgv71a",
                    "!",
                    ".xn--wgv71a",
                    "xn--wgv71a",
                    ".xn--wgv71a",
                    "!",
                ],
            ),
            (
                ".bücher.example",
                [
                    ".xn--bcher-kva.example",
                    "!",
                    ".xn--bcher-kva.example",
                    "xn--bcher-kva.example",
                    ".xn--bcher-kva.example",
                    "!",
                ],
            ),
            (
                ".example.com",
                [
                    ".example.com",
                    "!",
                    ".example.com",
                    "example.com",
                    ".example.com",
                    "!",
                ],
            ),
            (
                "*.example.com",
                [
                    ".example.com",
                    ".example.com",
                    ".example.com",
                    "example.com",
                    ".example.com",
                    ".example.com",
                ],
            ),
            (
                "name.*",
                ["name.*", "name.*", "name.*", "!", "name.*", "name.*"],
            ),
            (
                "*.name.*",
                ["*.name.*", "*.name.*", "!", "!", "*.name.*", "!"],
            ),
            ("*.*", ["*.*", "*.*", "!", "!", "*.*", "!"]),
            (
                "192.168.*",
                [
                    "192.168.*",
                    "192.168.*",
                    "192.168.*",
                    "!",
                    "192.168.*",
                    "192.168.*",
                ],
            ),
            ("0x0a.0.0.1", ["10.0.0.1", "!", "!", "!", "!", "!"]),
            (
                "10.0.0.0/8",
                [
                    "10.0.0.0/8",
                    "!",
                    "10.0.0.0/8",
                    "10.0.0.0/8",
                    "10.0.0.0/8",
                    "!",
                ],
            ),
            (
                "10.0.0.1/8",
                ["10.0.0.1/8", "!", "10.0.0.1/8", "!", "10.0.0.1/8", "!"],
            ),
            ("010.1.2.0/24", ["8.1.2.0/24", "!", "!", "!", "!", "!"]),
            ("1.2.3.07/32", ["1.2.3.7/32", "!", "!", "!", "!", "!"]),
            ("1.2.3.010/32", ["1.2.3.8/32", "!", "!", "!", "!", "!"]),
            ("1.2.3.08/32", ["!", "!", "!", "!", "!", "!"]),
            ("1.0.010.1/32", ["1.0.8.1/32", "!", "!", "!", "!", "!"]),
            ("1.0.08.1/32", ["!", "!", "!", "!", "!", "!"]),
            ("1.0.010.1", ["1.0.8.1", "!", "!", "!", "!", "!"]),
            ("1.0.08.1", ["!", "!", "!", "!", "!", "!"]),
            ("1.2.3.08", ["!", "!", "!", "!", "!", "!"]),
            ("012.1.2.0/8", ["10.1.2.0/8", "!", "!", "!", "!", "!"]),
            ("example。。com", ["!", "!", "!", "!", "!", "!"]),
            ("*.10.0.0.1", ["!", "!", "!", "!", "!", "!"]),
            ("10/8", ["!", "!", "10.0.0.0/8", "!", "!", "!"]),
            ("10.1/16", ["!", "!", "10.1.0.0/16", "!", "!", "!"]),
            ("192.168.1/24", ["!", "!", "192.168.1.0/24", "!", "!", "!"]),
            ("169.254/16", ["!", "!", "169.254.0.0/16", "!", "!", "!"]),
            ("10.1/99", ["!", "!", "!", "!", "!", "!"]),
            ("010.1/16", ["!", "!", "!", "!", "!", "!"]),
            ("0xa.1/16", ["!", "!", "!", "!", "!", "!"]),
            ("10./8", ["!", "!", "!", "!", "!", "!"]),
            ("10.1", ["10.0.0.1", "!", "!", "!", "!", "!"]),
            (
                "::ffff:10.0.0.0/104",
                [
                    "::ffff:10.0.0.0/104",
                    "!",
                    "::ffff:10.0.0.0/104",
                    "::ffff:10.0.0.0/104",
                    "::ffff:10.0.0.0/104",
                    "!",
                ],
            ),
            (
                "fe80::/10",
                ["fe80::/10", "!", "fe80::/10", "fe80::/10", "fe80::/10", "!"],
            ),
            (
                "10.0.0.0/08",
                [
                    "10.0.0.0/8",
                    "!",
                    "10.0.0.0/8",
                    "10.0.0.0/8",
                    "10.0.0.0/8",
                    "!",
                ],
            ),
            ("10.0.0.0/33", ["!", "!", "!", "!", "!", "!"]),
            ("<foo>", ["!", "!", "!", "!", "!", "!"]),
            ("*mid*", ["*mid*", "*mid*", "!", "!", "*mid*", "!"]),
            (
                "example.*",
                [
                    "example.*",
                    "example.*",
                    "example.*",
                    "!",
                    "example.*",
                    "example.*",
                ],
            ),
            (
                "2001:db8::1",
                [
                    "[2001:db8::1]",
                    "[2001:db8::1]",
                    "[2001:db8::1]",
                    "2001:db8::1/128",
                    "[2001:db8::1]",
                    "!",
                ],
            ),
            (".:80", ["-", "-", "!", "!", "-", "!"]),
            ("。", ["-", "!", "-", "!", "!", "!"]),
            (".。", ["-", "!", "-", "!", "!", "!"]),
            ("。:80", ["-", "!", "!", "!", "!", "!"]),
            (
                "１０.0.0.1",
                [
                    "10.0.0.1", "10.0.0.1", "10.0.0.1", "!", "10.0.0.1", "10.0.0.1",
                ],
            ),
            ("*192.168.001.001", ["!", "!", "!", "!", "!", "!"]),
            ("10.0.0.1。", ["10.0.0.1", "!", "10.0.0.1", "!", "!", "!"]),
            (
                "::ffff:1.2.3.4。",
                ["[::ffff:1.2.3.4]", "!", "[::ffff:1.2.3.4]", "!", "!", "!"],
            ),
            (".*", ["*.*", "!", "!", "!", "*.*", "!"]),
            ("*x", ["*x", "*x", "!", "!", "*x", "*x"]),
        ];
        for (entry, expected) in table {
            let actual = DIALECTS.map(|dialect| answer(entry, dialect));
            assert_eq!(actual, *expected, "{entry:?}");
        }
    }

    #[test]
    fn a_macos_name_dot_star_stops_at_a_repeated_label() {
        use super::BypassRules;
        let rules = crate::parse::bypass_entries_in(
            ["169.254.1.*", "a.b.*"].into_iter(),
            BypassDialect::MacOs,
        );
        assert!(rules.globs_by_label);
        assert!(rules.matches_authority("169.254.1.2"));
        assert!(!rules.matches_authority("169.254.1.1"));
        assert!(rules.matches_authority("a.b.c"));
        assert!(!rules.matches_authority("a.b.b"));
        assert!(!BypassRules::for_dialect(BypassDialect::Windows).globs_by_label);
    }

    fn short_entries() -> Vec<String> {
        const ALPHABET: [char; 7] = ['.', '*', 'a', '1', 'あ', '\u{ff0a}', '\u{3002}'];
        let mut all = Vec::new();
        let mut longest = vec![String::new()];
        for _ in 0..5 {
            longest = longest
                .iter()
                .flat_map(|head| ALPHABET.iter().map(move |c| format!("{head}{c}")))
                .collect();
            all.extend(longest.iter().cloned());
        }
        all
    }

    fn is_normalized_name(name: &str) -> bool {
        !name.is_empty()
            && name.is_ascii()
            && !name.bytes().any(|b| b.is_ascii_uppercase() || b == b'*')
            && !name.split('.').any(str::is_empty)
    }

    fn assert_none_failed(failures: &[String]) {
        assert!(
            failures.is_empty(),
            "{} failures, first: {:#?}",
            failures.len(),
            &failures[..failures.len().min(20)]
        );
    }

    #[test]
    fn no_short_entry_parses_to_a_rule_broader_than_its_text() {
        use super::{ExactHost, HostPattern};
        let entries = short_entries();
        let mut failures = Vec::new();
        for dialect in DIALECTS {
            let rules = dialect.rules();
            for entry in &entries {
                let Ok(Some(pattern)) = rules.parse(entry) else {
                    continue;
                };
                let text = pattern.to_string();
                let under_dot = usize::from(entry.starts_with(['.', '\u{3002}']));
                if text.matches('*').count() > entry.matches('*').count() + under_dot {
                    failures.push(format!("{dialect:?} {entry:?}: more '*' in {text:?}"));
                }
                if entry.ends_with('.') && !rules.reads_trailing_dot() {
                    failures.push(format!("{dialect:?} {entry:?}: read as {text:?}"));
                }
                let normalized = match &pattern {
                    HostPattern::Domain { suffix, .. } => is_normalized_name(suffix.as_str()),
                    HostPattern::Exact {
                        host: ExactHost::Name(name),
                        ..
                    } => is_normalized_name(name.as_str()),
                    HostPattern::Wildcard { pattern, .. } => {
                        let glob = pattern.as_str();
                        !glob.is_empty()
                            && glob.is_ascii()
                            && !glob.bytes().any(|b| b.is_ascii_uppercase())
                    }
                    _ => true,
                };
                if !normalized {
                    failures.push(format!("{dialect:?} {entry:?}: holds {pattern:?}"));
                }
            }
        }
        assert_none_failed(&failures);
    }

    #[test]
    fn a_short_suffix_entry_parses_back_from_its_display() {
        use super::HostPattern;
        let mut failures = Vec::new();
        for entry in short_entries() {
            let Ok(Some(pattern)) = HostPattern::parse(&entry) else {
                continue;
            };
            let again = HostPattern::parse(&pattern.to_string());
            if again.as_ref().ok() != Some(&Some(pattern.clone())) {
                failures.push(format!("{entry:?}: {pattern:?} parses back as {again:?}"));
            }
        }
        assert_none_failed(&failures);
    }

    fn cfnetwork_glob_matches(glob: &str, host: &str) -> bool {
        let pattern: Vec<&str> = glob.split('.').collect();
        let labels: Vec<&str> = host.split('.').collect();
        if pattern == ["*"] || pattern.iter().any(|p| p.contains('*') && *p != "*") {
            return false;
        }
        let mut left = labels.len();
        for (at, &part) in pattern.iter().enumerate().rev() {
            if part != "*" {
                if left == 0 || labels[left - 1] != part {
                    return false;
                }
                left -= 1;
            } else if at == 0 {
                return left >= 1;
            } else if pattern[at - 1] != "*" {
                match labels[..left].iter().rposition(|&l| l == pattern[at - 1]) {
                    Some(found) => left = found + 1,
                    None => return false,
                }
            }
        }
        left == 0
    }

    #[test]
    fn a_short_macos_glob_matches_only_where_cfnetwork_matches_it() {
        use super::{BypassRules, HostPattern, ImplicitBypass};
        const LABELS: [&str; 4] = ["a", "1", "b", "xn--l8j"];
        let mut hosts: Vec<String> = Vec::new();
        let mut longest = vec![String::new()];
        for _ in 0..4 {
            longest = longest
                .iter()
                .flat_map(|head| {
                    LABELS.iter().map(move |label| {
                        if head.is_empty() {
                            (*label).to_owned()
                        } else {
                            format!("{head}.{label}")
                        }
                    })
                })
                .collect();
            hosts.extend(longest.iter().cloned());
        }
        let hosts: Vec<url::Host> = hosts
            .iter()
            .filter_map(|text| url::Host::parse(text).ok())
            .collect();

        let mut failures = Vec::new();
        let mut globs = 0;
        for entry in short_entries().iter().filter(|entry| entry.contains('*')) {
            let Ok(Some(pattern)) = BypassDialect::MacOs.rules().parse(entry) else {
                continue;
            };
            let glob = match &pattern {
                HostPattern::Wildcard { pattern, .. } => pattern.as_str().to_owned(),
                HostPattern::Domain {
                    suffix,
                    match_self: false,
                    ..
                } => format!("*.{suffix}"),
                other => panic!("{entry:?}: {other:?}"),
            };
            globs += 1;
            let mut rules = BypassRules::for_dialect(BypassDialect::MacOs);
            rules.implicit = ImplicitBypass::Empty;
            rules.patterns.push(pattern);
            for host in &hosts {
                let text = super::host_key(host);
                if rules.matches(host, None) && !cfnetwork_glob_matches(&glob, &text) {
                    failures.push(format!("{entry:?} ({glob}) matches {text:?}"));
                }
            }
        }
        assert!(globs > 0);
        assert_none_failed(&failures);
    }

    #[test]
    fn each_dialect_refuses_an_entry_with_the_reason_for_that_store() {
        use super::*;
        use BypassDialect::{Android, Gnome, Kde, MacOs, Suffix, Windows};
        let table: &[(BypassDialect, &str, Refusal)] = &[
            (Suffix, "a b", Refusal::Whitespace),
            (Android, " example.com", Refusal::Whitespace),
            (Suffix, "*192.168.001.001", Refusal::NonCanonicalOctet),
            (Suffix, "*0.010.1", Refusal::NonCanonicalOctet),
            (Suffix, "10.*.256", Refusal::NonCanonicalOctet),
            (Kde, "*1.2.3.08:80", Refusal::NonCanonicalOctet),
            (Windows, "10.0.0.0/8", Refusal::Slash),
            (Windows, ".example.com", Refusal::LeadingDot),
            (Windows, "0x0a.0.0.1", Refusal::AddressSpelling),
            (Windows, "example.com.", Refusal::TrailingDot),
            (Windows, "**.", Refusal::TrailingDot),
            (Kde, ".*.", Refusal::TrailingDot),
            (Suffix, "\u{ff0a}", Refusal::IdnaMapsToStar),
            (Windows, "example.com。", Refusal::OtherFullStop),
            (Windows, "example.com:", Refusal::EmptyPort),
            (MacOs, "*", Refusal::LiteralStar),
            (MacOs, "example.com:80", Refusal::Colon),
            (Gnome, "<local>", Refusal::Token),
            (Gnome, "*", Refusal::LiteralStar),
            (Gnome, "10.0.0.1/8", Refusal::NotAMask),
            (Gnome, "10.1", Refusal::AddressSpelling),
            (Gnome, "１０.0.0.1", Refusal::AddressSpelling),
            (Gnome, ".", Refusal::NoName),
            (Gnome, "。", Refusal::NoName),
            (Gnome, "example.com:0", Refusal::PortZero),
            (Gnome, "[::1]", Refusal::BareBrackets),
            (Android, "<local>", Refusal::Token),
            (Android, "10.0.0.0/8", Refusal::Slash),
            (Android, ".example.com", Refusal::LeadingDot),
            (Android, "a*b*c", Refusal::LiteralStar),
            (Android, "::1", Refusal::Colon),
            (Android, "example.com:80", Refusal::Colon),
        ];
        for &(dialect, entry, expected) in table {
            match dialect.rules().parse(entry) {
                Err(crate::Error::InvalidBypassPattern { reason, .. }) => {
                    assert_eq!(reason, expected.to_string(), "{dialect:?} {entry:?}");
                }
                other => panic!("{dialect:?} {entry:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_refusal_every_dialect_shares_names_its_own_reason() {
        use super::{HostPattern, Refusal};
        let reason = |entry: &str| match HostPattern::parse(entry) {
            Err(crate::Error::InvalidBypassPattern { reason, .. }) => reason,
            other => panic!("{entry:?}: {other:?}"),
        };
        for bad in [
            '#', '%', '<', '>', '?', '[', '\\', ']', '^', '|', '\u{1}', '\u{7f}',
        ] {
            assert_eq!(
                reason(&format!("a{bad}b.example.com")),
                Refusal::ForbiddenChar(bad).to_string()
            );
        }
        for entry in ["2001:db8:1", ".2001:db8:1", "*.2001:db8:1"] {
            assert_eq!(
                reason(entry),
                Refusal::UnreachableName.to_string(),
                "{entry:?}"
            );
        }
        for entry in [
            "https://bad.example.com",
            "http://intranet",
            "https://10.0.0.0/8",
        ] {
            assert_eq!(reason(entry), Refusal::NamesScheme.to_string(), "{entry:?}");
        }
    }
}
