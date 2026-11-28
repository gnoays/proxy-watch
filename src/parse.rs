//! Pure parsers for OS proxy string formats.
//!
//! List parsers drop malformed *elements* and keep the rest: a dropped proxy endpoint is
//! recorded in [`SourceRecord::rejected`](crate::SourceRecord::rejected), a dropped bypass
//! entry in
//! [`BypassRules::rejected`](crate::BypassRules::rejected).
//!
//! # Writing a bypass list
//!
//! Every store has one, and no two read it the same way. The differences decide which
//! hosts go direct. What an entry means to this crate depends on the list it is written in.
//! It is the store's own reading, except where a cell says the two differ:
//!
//! | Entry | `no_proxy`, KDE `NoProxyFor` | Windows `ProxyOverride` | macOS `ExceptionsList` | GNOME `ignore-hosts` |
//! |---|---|---|---|---|
//! | separator between entries | `,` alone: a `;` joins the two names into one entry that matches nothing, and an entry that still contains a space is rejected | `;`, `,` or whitespace | the array is the separator | the array is the separator |
//! | `example.com` | that host **and everything under it** | that host alone | that host alone | that host **and everything under it** |
//! | `.example.com`, `*.example.com` | the subdomains, not `example.com` itself | `*.example.com` is the subdomains; `.example.com` is **rejected**: Windows has no reading for a leading `.` (below) | the subdomains | the same rule as the bare name: the domain *and* its subdomains |
//! | a `*` anywhere else (`192.168.*`) | a glob | a glob | syntax only as a trailing `.*`, which here does not match the bare host, while a Mac's own `name.*` matches it; anything else is rejected | not syntax; rejected |
//! | a bare `*` | every destination direct | every destination direct | rejected: it matches no host on a Mac | rejected, same reason |
//! | `10.0.0.0/8` | the network | **rejected**: Windows has no `/` in this grammar, and one entry that contains it turns the proxy off for every destination (below); write the range as `10.*` | the network | the network |
//! | `example.com:8080` | limits the entry to that port | the same | **rejected**: macOS compares the whole entry to the host name, so an entry with a port matches nothing | the same, but a portless `http://` URL is checked with port 0 and does not match it |
//! | `<local>`, `<-loopback>` | read | read | read | **rejected**: GLib reads neither and compares the token to a host so named |
//! | an entry ending in a dot (`example.com.`) | the dot is the DNS root and is removed; KDE: **rejected**; KIO compares the text | **rejected** | the dot is removed, as CFNetwork reads it | **rejected** |
//! | a trailing dot on the destination (`example.com.`) | removed, so `example.com` matches it; KDE: kept, so it does not | kept | removed | kept |
//! | no entry at all | `localhost`, `loopback`, `127.0.0.0/8`, `::1` and `*.localhost` go direct, link-local does not; KDE: nothing does | `localhost`, `loopback`, `127.0.0.1`, `::1` and link-local go direct | `localhost`, `127.0.0.1` and `::1` go direct while the dictionary has a bypass key; with none, nothing does | nothing goes direct |
//! | a space at either end | trimmed | trimmed | **kept**, and no host carries it, so the entry is rejected | trailing trimmed, leading kept and rejected |
//!
//! `<local>` and `<-loopback>` are read in every list except GNOME's, but only WinINet acts
//! on both. A macOS store that contains one gets a bypass from this crate and none from the
//! machine. The last row is
//! [`BypassRules::implicit`](crate::BypassRules::implicit).
//!
//! # Reading a SOCKS scheme
//!
//! A [`ProxyScheme`] says which SOCKS version to speak and where the destination's name is
//! looked up. The same spelling means different things by who reads it: curl looks the name
//! up on this machine for `socks5://` and sends it to the proxy for `socks5h://`, while the
//! network stacks behind an operating system's store send the name for both. Each value is
//! read as its own reader reads it:
//!
//! | Source | no scheme | `socks://` | `socks5://` | `socks5h://` | `socks4://` | `socks4a://` | a caller writing it back to the store writes |
//! |---|---|---|---|---|---|---|---|
//! | `*_proxy` variables, [`ProxyEndpoint::parse`] | `Http` | `Socks5h` | `Socks5` | `Socks5h` | `Socks4` | `Socks4a` | the scheme's own name |
//! | Windows `ProxyServer`, `socks=` key | `Socks4` | `Socks5h` | `Socks5h` | `Socks5h` | `Socks4` | `Socks4a` | `socks5://` for `Socks5h` |
//! | Windows `ProxyServer`, other keys and a bare token | `Http` | `Socks5h` | `Socks5h` | `Socks5h` | `Socks4` | `Socks4a` | the same |
//! | KDE `socksProxy` | `Socks5h` | `Socks5h` | `Socks5h` | `Socks5h` | `Socks4` | `Socks4a` | `socks5://` for `Socks5h` |
//! | GNOME `socks` child, macOS `SOCKSProxy` | `Socks5h` | `Socks5h` | `Socks5h` | `Socks5h` | `Socks4` | `Socks4a` | the bare host: the store has no place for a version |
//! | XDG portal answer | `Http` | `Socks5h` | `Socks5h` | `Socks5h` | `Socks4` | `Socks4a` | read only |
//!
//! So [`ProxyScheme::Socks5`], a local lookup, comes only from a `socks5://` the user wrote
//! in curl's spelling.
//!
//! The crate writes no store. `ProxyStep::to_url` and `Display` spell the scheme itself
//! (`socks5h://` for `Socks5h`). A `socks5://` from the last column reads back as `Socks5h`
//! only through that store, and as `Socks5` through [`ProxyEndpoint::parse`] or a `*_proxy`
//! variable.

use std::collections::HashMap;

use crate::bypass::{BypassDialect, BypassRules};
use crate::config::ProxyConfigSource;
use crate::diagnostic::{RejectedValue, RejectionKind, RejectionSource};
use crate::endpoint::{ProxyEndpoint, ProxyEntry, ProxyScheme, Scheme};
use crate::error::Error;
use crate::settings::{ManualProxy, SourceRecord};

/// The port assumed when a Windows `ProxyServer` entry omits one.
pub const WINDOWS_DEFAULT_PORT: u16 = 80;

const LIST_SEPARATORS: [char; 1] = [','];

const WINDOWS_BYPASS_SEPARATORS: [char; 6] = [';', ',', ' ', '\t', '\r', '\n'];

const WINDOWS_SERVER_SEPARATORS: [char; 5] = [';', ' ', '\t', '\r', '\n'];

/// Parses Windows `ProxyServer` into per-scheme endpoints.
///
/// Bare `host:port` → [`Scheme::All`]; or `http=`/`https=`/`ftp=`/`socks=`/`all=`. A
/// missing port is the token's own `scheme://` port, else [`WINDOWS_DEFAULT_PORT`] (1080
/// for bare `socks=`). An empty value (`http=`) counts as not written. Bad tokens are skipped
/// ([`windows_manual`] records them); a scheme named twice keeps its last good token.
/// `socks=` fills every scheme left unset, unless `all=` or a bare `host:port` is present.
///
/// ```
/// # use proxy_watch::{parse, ProxyScheme, Scheme};
/// let map = parse::proxy_server("http=h:8080;https=h");
/// assert_eq!(map[&Scheme::Http].endpoint().unwrap().port, 8080);
/// assert_eq!(map[&Scheme::Https].endpoint().unwrap().port, 80);
///
/// let map = parse::proxy_server("socks=127.0.0.1:1080");
/// assert_eq!(map[&Scheme::Http].endpoint().unwrap().authority(), "127.0.0.1:1080");
/// assert_eq!(
///     map[&Scheme::Http].endpoint().unwrap().scheme,
///     ProxyScheme::Socks4
/// );
/// let map = parse::proxy_server("http=h1:8080;socks=127.0.0.1:1080");
/// assert_eq!(map[&Scheme::Http].endpoint().unwrap().authority(), "h1:8080");
/// let map = parse::proxy_server("http=;socks=127.0.0.1:1080");
/// assert_eq!(map[&Scheme::Http].endpoint().unwrap().authority(), "127.0.0.1:1080");
/// ```
pub fn proxy_server(spec: &str) -> HashMap<Scheme, ProxyEntry> {
    proxy_server_with_rejected(spec).0
}

fn proxy_server_with_rejected(spec: &str) -> (HashMap<Scheme, ProxyEntry>, Vec<RejectedValue>) {
    let mut map = HashMap::new();
    let mut rejected = Vec::new();
    for token in spec.split(WINDOWS_SERVER_SEPARATORS) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        match split_scheme_key(token) {
            Some((key, value)) => {
                let Some(scheme) = Scheme::from_name(key) else {
                    crate::trace::warning!(
                        "skipping a ProxyServer token with an unrecognised scheme key"
                    );
                    rejected.push(RejectedValue::new(
                        RejectionKind::UnknownProxyScheme,
                        RejectionSource::ProxyServer,
                        token,
                    ));
                    continue;
                };
                if !value.trim().is_empty() {
                    let (default_scheme, default_port) = if scheme == Scheme::Socks {
                        (ProxyScheme::Socks4, ProxyScheme::Socks4.default_port())
                    } else {
                        (ProxyScheme::Http, WINDOWS_DEFAULT_PORT)
                    };
                    match ProxyEndpoint::parse_stored(value, default_scheme, default_port) {
                        Ok(endpoint) => {
                            map.insert(scheme, ProxyEntry::Use(endpoint));
                        }
                        Err(err) => {
                            warn_dropped_proxy_server_token(&err);
                            let affected = scope_of_a_drop(scheme);
                            rejected.push(
                                RejectedValue::new(
                                    RejectionKind::InvalidProxyEndpoint,
                                    RejectionSource::ProxyServer,
                                    token,
                                )
                                .for_scheme(Some(affected)),
                            );
                        }
                    }
                }
            }
            None => {
                match ProxyEndpoint::parse_stored(token, ProxyScheme::Http, WINDOWS_DEFAULT_PORT) {
                    Ok(endpoint) => {
                        map.insert(Scheme::All, ProxyEntry::Use(endpoint));
                    }
                    Err(err) => {
                        warn_dropped_proxy_server_token(&err);
                        rejected.push(
                            RejectedValue::new(
                                RejectionKind::InvalidProxyEndpoint,
                                RejectionSource::ProxyServer,
                                token,
                            )
                            .for_scheme(Some(Scheme::All)),
                        );
                    }
                }
            }
        }
    }
    apply_socks_catch_all(&mut map);
    (map, rejected)
}

pub(crate) fn scope_of_a_drop(scheme: Scheme) -> Scheme {
    if scheme == Scheme::Socks {
        Scheme::All
    } else {
        scheme
    }
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "ios", target_os = "linux")),
    allow(dead_code)
)]
pub(crate) fn parse_stored_slot(
    raw: &str,
    scheme: Scheme,
    default_port: u16,
) -> Result<ProxyEndpoint, Error> {
    let default_scheme = if scheme == Scheme::Socks {
        ProxyScheme::Socks5h
    } else {
        ProxyScheme::Http
    };
    ProxyEndpoint::parse_stored(raw, default_scheme, default_port)
}

pub(crate) fn apply_socks_catch_all(map: &mut HashMap<Scheme, ProxyEntry>) {
    if map.contains_key(&Scheme::All) {
        return;
    }
    let Some(ProxyEntry::Use(endpoint)) = map.get(&Scheme::Socks) else {
        return;
    };
    let endpoint = endpoint.clone();
    for scheme in [Scheme::Http, Scheme::Https, Scheme::Ftp, Scheme::All] {
        map.entry(scheme)
            .or_insert_with(|| ProxyEntry::Use(endpoint.clone()));
    }
}

#[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
fn warn_dropped_proxy_server_token(err: &Error) {
    crate::trace::warning!(
        error = %crate::trace::SafeError(err),
        "ProxyServer token does not parse"
    );
}

fn split_scheme_key(token: &str) -> Option<(&str, &str)> {
    let eq = token.find('=')?;
    let boundary = token.find([':', '/', '?', '#']).unwrap_or(token.len());
    if eq < boundary {
        Some((&token[..eq], &token[eq + 1..]))
    } else {
        None
    }
}

/// Parse a Windows `ProxyOverride` value into [`BypassRules`].
///
/// Entries split on `;`, `,` or whitespace, and a bare name matches that host alone:
/// write `*.contoso.com` for the subdomains. `.contoso.com`, `contoso.com.` and CIDR are
/// rejected, as Windows does not read them; write a range as `10.*`. An IPv4 entry is read
/// only as four decimal octets. The implicit set is [`ImplicitBypass::WinInet`](crate::ImplicitBypass::WinInet). Rejected
/// entries go to [`BypassRules::rejected`].
///
/// Destinations arrive folded by the URL parser, so `10.1.2.3` or `10.*` also bypasses a
/// destination written `012.1.2.3`, which Windows proxies.
///
/// ```
/// # use proxy_watch::parse;
/// let rules = parse::proxy_override("<local>;*.contoso.com;<-loopback>");
/// assert!(rules.excludes_simple_hostnames());
/// assert!(!rules.bypass_loopback());
/// assert!(rules.matches_authority("www.contoso.com"));
///
/// // Whitespace separates too, so this is two rules, not one that matches nothing.
/// let rules = parse::proxy_override("*.contoso.com intranet");
/// assert!(rules.matches_authority("www.contoso.com"));
/// assert!(rules.matches_authority("intranet"));
///
/// // A bare name is the host itself. The same text in `no_proxy` takes the subdomains.
/// let rules = parse::proxy_override("contoso.com");
/// assert!(rules.matches_authority("contoso.com"));
/// assert!(!rules.matches_authority("api.contoso.com"));
/// assert!(parse::no_proxy("contoso.com").matches_authority("api.contoso.com"));
///
/// // A `/` is recorded, not read. `no_proxy` takes the same text as a mask.
/// let rules = parse::proxy_override("10.0.0.0/8");
/// assert!(!rules.matches_authority("10.1.2.3"));
/// assert_eq!(rules.rejected.len(), 1);
/// assert!(parse::no_proxy("10.0.0.0/8").matches_authority("10.1.2.3"));
/// ```
pub fn proxy_override(spec: &str) -> BypassRules {
    bypass_entries_in(
        spec.split(WINDOWS_BYPASS_SEPARATORS.as_slice()),
        BypassDialect::Windows,
    )
}

/// Parse `no_proxy` into [`BypassRules`]: `*`, CIDR, domains, `:port`, `<local>` and
/// `<-loopback>`, split on `,` alone, with localhost bypassed unless an entry clears it. A
/// bare name covers its subdomains, and `*` elsewhere is a glob. Repeats are
/// dropped; malformed entries go to [`BypassRules::rejected`].
///
/// A non-decimal IPv4 such as `012.1.2.3` is read as the URL parser reads it, `10.1.2.3`.
///
/// ```
/// # use proxy_watch::parse;
/// let rules = parse::no_proxy("<local>,<-loopback>");
/// assert!(rules.excludes_simple_hostnames());
/// assert!(!rules.bypass_loopback());
/// ```
pub fn no_proxy(spec: &str) -> BypassRules {
    bypass_entries_in(
        spec.split(LIST_SEPARATORS.as_slice()),
        BypassDialect::Suffix,
    )
}

#[cfg_attr(not(all(target_os = "linux", feature = "linux-kde")), allow(dead_code))]
pub(crate) fn kde_no_proxy_for(spec: &str) -> BypassRules {
    bypass_entries_in(spec.split(LIST_SEPARATORS.as_slice()), BypassDialect::Kde)
}

pub(crate) fn bypass_entries_in<'a>(
    entries: impl Iterator<Item = &'a str>,
    dialect: BypassDialect,
) -> BypassRules {
    let mut rules = BypassRules::for_dialect(dialect);
    let entry_rules = dialect.rules();
    for entry in entries {
        rules.push_entry_in(entry_rules.trim(entry), entry_rules);
    }
    rules.dedup_patterns();
    rules
}

/// [`proxy_server`] + [`proxy_override`] as the record of `source` holding static proxies,
/// with the dropped server tokens in [`rejected`](SourceRecord::rejected). An empty server
/// with nothing rejected switches nothing on.
///
/// ```
/// # use proxy_watch::{parse, ProxyConfigSource, Scheme};
/// let record = parse::windows_manual(ProxyConfigSource::Caller, "http=h:8080;https=h:-1", "");
/// assert_eq!(record.rejected()[0].redacted_input(), "https=h:-1");
/// // The well formed `http=` entry survives alongside the dropped `https=` one.
/// let manual = record.effective().manual().unwrap();
/// assert!(manual.entry_for(Scheme::Http).and_then(|entry| entry.endpoint()).is_some());
/// ```
#[must_use]
pub fn windows_manual(
    source: ProxyConfigSource,
    server: &str,
    override_list: &str,
) -> SourceRecord {
    match windows_manual_proxy(server, override_list) {
        Some((manual, rejected)) => SourceRecord::manual(source, manual).with_rejected(rejected),
        None => SourceRecord::direct(source),
    }
}

pub(crate) fn windows_manual_proxy(
    server: &str,
    override_list: &str,
) -> Option<(ManualProxy, Vec<RejectedValue>)> {
    let (per_scheme, rejected) = proxy_server_with_rejected(server);
    if per_scheme.is_empty() && rejected.is_empty() {
        return None;
    }
    let manual = ManualProxy::with_drops(per_scheme, proxy_override(override_list), &rejected);
    Some((manual, rejected))
}
