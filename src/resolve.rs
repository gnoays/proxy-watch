use url::{Host, Url};

use crate::config::ProxyConfig;
use crate::endpoint::{ProxyEndpoint, ProxyEntry, ProxyScheme, Scheme, has_request_host};
use crate::error::Error;
use crate::settings::{Effective, PacSource};

/// One way to reach a destination ([`resolve`]).
///
/// The protocol used to talk **to the proxy** is the endpoint's
/// [`scheme`](ProxyEndpoint::scheme).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProxyStep {
    Direct,
    Proxy(ProxyEndpoint),
}

impl ProxyStep {
    #[must_use]
    pub fn is_direct(&self) -> bool {
        matches!(self, ProxyStep::Direct)
    }

    #[must_use]
    pub fn endpoint(&self) -> Option<&ProxyEndpoint> {
        match self {
            ProxyStep::Direct => None,
            ProxyStep::Proxy(endpoint) => Some(endpoint),
        }
    }

    #[must_use]
    pub fn scheme(&self) -> Option<ProxyScheme> {
        self.endpoint().map(|endpoint| endpoint.scheme)
    }

    /// Proxy URL for HTTP clients, or `None` for [`Direct`](Self::Direct).
    ///
    /// `None` also when the endpoint's host cannot be written into a URL. A hand-built
    /// `Host::Domain` can hold such a host; one from [`ProxyEndpoint::parse`] cannot. `None`
    /// does not mean "connect directly": [`endpoint`](Self::endpoint) tells you that.
    ///
    /// Percent-encodes credentials, including `%`. An empty user name
    /// with an empty password writes no userinfo. An empty password with a user name writes
    /// no `:`; [`ProxyAuth::password_state`](crate::ProxyAuth::password_state) still tells
    /// the two apart. Handling HTTP 407 is the client's job.
    ///
    /// ```
    /// # use proxy_watch::{ProxyEndpoint, ProxyStep};
    /// let e = ProxyEndpoint::parse("socks5h://proxy.example:1080", 80).unwrap();
    /// assert_eq!(ProxyStep::Proxy(e).to_url().unwrap().scheme(), "socks5h");
    /// assert!(ProxyStep::Direct.to_url().is_none());
    /// ```
    #[must_use]
    pub fn to_url(&self) -> Option<Url> {
        let endpoint = self.endpoint()?;
        let scheme = endpoint.scheme;
        let host = match &endpoint.host {
            Host::Domain(domain) => Host::parse(domain).ok()?,
            Host::Ipv4(ip) => Host::Ipv4(*ip),
            Host::Ipv6(ip) => Host::Ipv6(*ip),
        };
        let authority = ProxyEndpoint::new(host, endpoint.port).authority();
        let mut url = Url::parse(&format!("{scheme}://{authority}")).ok()?;
        if let Some(auth) = &endpoint.auth {
            url.set_username(&auth.username().replace('%', "%25"))
                .ok()?;
            if let Some(password) = auth.password() {
                url.set_password(Some(&password.replace('%', "%25"))).ok()?;
            }
        }
        Some(url)
    }
}

/// Decide how to reach `url` under `config`.
///
/// The result is not empty. A script or discovery returns [`Error::PacNotSupported`], also
/// for hostless URLs, because this function does not evaluate auto-config. Under static
/// proxies, a hostless or bypassed URL returns Direct. Otherwise the entry comes from
/// [`entry_for`](crate::ManualProxy::entry_for), or from
/// [`websocket_entry`](crate::ManualProxy::websocket_entry) for `ws`/`wss`.
///
/// The list copies the configuration and adds no alternatives. A single manual entry gives
/// a single step. A SOCKS host with no version is one step, with the version
/// [`ProxyScheme`](crate::ProxyScheme) documents.
///
/// An [`Effective::Direct`] from
/// [`ProxyConfigSource::Portal`](crate::ProxyConfigSource::Portal) says the portal has no
/// proxy for a fixed probe host, not for `url`; see that variant.
///
/// # Errors
///
/// [`Error::PacNotSupported`] for auto-config.
/// [`Error::ProxyEntryUnusable`] when the only entry that would have covered `url` was
/// dropped. [`Error::PacUnusable`] when the script in force is [`PacSource::Unusable`] and
/// `url` has a host. Both are errors and not Direct, because the proxy configured for `url`
/// cannot be used.
///
/// ```
/// # use proxy_watch::{parse, resolve, ProxyConfig, ProxyConfigSource, ProxyStep, Url};
/// let record = parse::windows_manual(
///     ProxyConfigSource::Registry,
///     "http=proxy.corp:8080",
///     "<local>;*.corp.example",
/// );
/// let config = ProxyConfig::from_records(vec![record]);
///
/// let steps = resolve(&config, &Url::parse("http://example.net/x").unwrap())?;
/// assert_eq!(steps[0].endpoint().unwrap().authority(), "proxy.corp:8080");
///
/// let steps = resolve(&config, &Url::parse("http://api.corp.example/x").unwrap())?;
/// assert_eq!(steps, vec![ProxyStep::Direct]);
/// # Ok::<(), proxy_watch::Error>(())
/// ```
pub fn resolve(config: &ProxyConfig, url: &Url) -> Result<Vec<ProxyStep>, Error> {
    resolve_effective(config.effective(), url)
}

pub(crate) fn resolve_effective(
    effective: Effective<'_>,
    url: &Url,
) -> Result<Vec<ProxyStep>, Error> {
    let manual = match effective {
        Effective::Direct => return Ok(vec![ProxyStep::Direct]),
        Effective::Pac(PacSource::Url(_)) => {
            return Err(Error::PacNotSupported {
                mode: crate::AutoConfigMode::Pac,
            });
        }
        Effective::Pac(PacSource::Inline(_)) => {
            return Err(Error::PacNotSupported {
                mode: crate::AutoConfigMode::PacInline,
            });
        }
        Effective::AutoDetect => {
            return Err(Error::PacNotSupported {
                mode: crate::AutoConfigMode::Wpad,
            });
        }
        Effective::Pac(PacSource::Unusable(cause)) => Err(cause),
        Effective::Manual(manual) => Ok(manual),
    };

    if !has_request_host(url) {
        return Ok(vec![ProxyStep::Direct]);
    }

    let manual = manual.map_err(|cause| Error::PacUnusable {
        rejected: cause.clone(),
    })?;

    if manual.bypass.matches_url(url) {
        return Ok(vec![ProxyStep::Direct]);
    }

    let entry = if matches!(url.scheme(), "ws" | "wss") {
        manual.websocket_entry()
    } else {
        manual.entry_for(request_scheme(url))
    };
    match entry {
        Some(ProxyEntry::Use(endpoint)) => Ok(vec![ProxyStep::Proxy(endpoint.clone())]),
        Some(ProxyEntry::Disabled) => Ok(vec![ProxyStep::Direct]),
        Some(ProxyEntry::Unusable(rejected)) => Err(Error::ProxyEntryUnusable {
            scheme: rejected.affected_scheme().unwrap_or(Scheme::All),
            rejected: rejected.clone(),
        }),
        None => Ok(vec![ProxyStep::Direct]),
    }
}

/// Like [`resolve`], but evaluates PAC when the mode requires it.
///
/// For [`Effective::Direct`], [`Effective::Manual`] and [`PacSource::Unusable`], this
/// returns what [`resolve`] returns and ignores `script`. [`PacSource::Inline`] uses
/// `script`, or its own script. [`PacSource::Url`] and [`Effective::AutoDetect`] need
/// `Some(script)`; otherwise the URL returns [`Error::PacFetchRequired`] and discovery
/// returns [`Error::PacNotSupported`]. This function does not download anything. Hostless
/// URLs return Direct. A script's answer goes through no bypass list.
/// [`PacResolver`](crate::pac::PacResolver) adds WinHTTP, CFNetwork or Android's PAC service
/// for the URL when one is attached, and WinHTTP or CFNetwork for discovery when it is built
/// `with_wpad(true)`.
///
/// # Errors
///
/// [`Error::PacFetchRequired`], [`Error::PacNotSupported`],
/// [`pac::evaluate`](crate::pac::evaluate), and (because what [`resolve`] answers is handed
/// straight to it)
/// [`Error::ProxyEntryUnusable`] and [`Error::PacUnusable`].
///
/// ```
/// # #[cfg(pac_quickjs)] {
/// use proxy_watch::pac::PacPolicy;
/// use proxy_watch::{Error, ProxyConfig, ProxyConfigSource, SourceRecord, Url, resolve_with_pac};
///
/// let url = Url::parse("http://wpad.corp/proxy.pac").unwrap();
/// let config =
///     ProxyConfig::from_records(vec![SourceRecord::pac(ProxyConfigSource::Registry, url)]);
/// let url = Url::parse("http://example.net/").unwrap();
///
/// let Error::PacFetchRequired { url: wanted } =
///     resolve_with_pac(&config, &url, None, &PacPolicy::new()).unwrap_err()
/// else { panic!() };
/// assert_eq!(wanted.as_str(), "http://wpad.corp/proxy.pac");
/// # }
/// # Ok::<(), proxy_watch::Error>(())
/// ```
#[cfg(feature = "pac")]
pub fn resolve_with_pac(
    config: &ProxyConfig,
    url: &Url,
    script: Option<&crate::pac::PacScript>,
    policy: &crate::pac::PacPolicy,
) -> Result<Vec<ProxyStep>, Error> {
    resolve_with_pac_using(config, url, script, |script| {
        crate::pac::evaluate(script, url, policy)
    })
}

#[cfg(feature = "pac")]
pub(crate) fn resolve_with_pac_using(
    config: &ProxyConfig,
    url: &Url,
    script: Option<&crate::pac::PacScript>,
    run: impl FnOnce(&crate::pac::PacScript) -> Result<Vec<ProxyStep>, Error>,
) -> Result<Vec<ProxyStep>, Error> {
    use crate::pac::PacScript;

    let effective = config.effective();
    let configured_script = match effective {
        Effective::Direct | Effective::Manual(_) | Effective::Pac(PacSource::Unusable(_)) => {
            return resolve_effective(effective, url);
        }
        Effective::Pac(PacSource::Inline(body)) => Ok(body),
        Effective::Pac(PacSource::Url(pac_url)) => Err(Error::PacFetchRequired {
            url: pac_url.clone(),
        }),
        Effective::AutoDetect => Err(Error::PacNotSupported {
            mode: crate::AutoConfigMode::Wpad,
        }),
    };

    if !has_request_host(url) {
        return Ok(vec![ProxyStep::Direct]);
    }

    let inline;
    let script = match script {
        Some(script) => script,
        None => {
            inline = PacScript::new(configured_script?.clone());
            &inline
        }
    };

    run(script)
}

fn request_scheme(url: &Url) -> Scheme {
    match url.scheme() {
        "http" => Scheme::Http,
        "https" => Scheme::Https,
        "ftp" => Scheme::Ftp,
        "socks" | "socks4" | "socks4a" | "socks5" | "socks5h" => Scheme::Socks,
        _ => Scheme::All,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use url::Host;

    use crate::auth::ProxyAuth;
    use crate::config::ProxyConfigSource;
    use crate::diagnostic::RejectedValue;
    use crate::settings::{ManualProxy, SourceRecord};

    const SOURCE: ProxyConfigSource = ProxyConfigSource::Registry;

    fn resolve_record(record: &SourceRecord, url: &Url) -> Result<Vec<ProxyStep>, Error> {
        resolve_effective(record.effective(), url)
    }

    #[test]
    fn a_bypass_list_that_wants_an_explicit_port_does_not_get_a_default_one() {
        let manual = |bypass| {
            let per_scheme = std::collections::HashMap::from([(
                Scheme::All,
                ProxyEntry::Use(ProxyEndpoint::new(
                    Host::Domain("proxy.corp".to_owned()),
                    8080,
                )),
            )]);
            SourceRecord::manual(SOURCE, ManualProxy::new(per_scheme, bypass))
        };
        let bare = Url::parse("http://intranet.corp/").unwrap();
        let ported = Url::parse("http://intranet.corp:8081/").unwrap();
        let proxied = |record: &SourceRecord, url: &Url| {
            resolve_record(record, url).unwrap()[0]
                .endpoint()
                .map(ProxyEndpoint::authority)
        };

        let usual = manual(crate::parse::no_proxy("intranet.corp:80"));
        assert_eq!(
            resolve_record(&usual, &bare).unwrap(),
            vec![ProxyStep::Direct]
        );

        let mut rules = crate::parse::no_proxy("intranet.corp:80");
        rules.require_explicit_port = true;
        assert_eq!(
            proxied(&manual(rules), &bare).as_deref(),
            Some("proxy.corp:8080")
        );

        let mut rules = crate::parse::no_proxy("intranet.corp:8081");
        rules.require_explicit_port = true;
        let gnome = manual(rules);
        assert_eq!(
            resolve_record(&gnome, &ported).unwrap(),
            vec![ProxyStep::Direct]
        );
        assert_eq!(proxied(&gnome, &bare).as_deref(), Some("proxy.corp:8080"));

        let mut default_port = crate::parse::no_proxy("intranet.corp:80");
        default_port.require_explicit_port = true;
        assert_eq!(
            proxied(
                &manual(default_port),
                &Url::parse("http://intranet.corp:80/").unwrap()
            )
            .as_deref(),
            Some("proxy.corp:8080")
        );

        let mut portless = crate::parse::no_proxy("intranet.corp");
        portless.require_explicit_port = true;
        assert_eq!(
            resolve_record(&manual(portless), &bare).unwrap(),
            vec![ProxyStep::Direct]
        );
    }

    #[test]
    fn to_url_keeps_an_ipv6_proxy_in_brackets() {
        let endpoint = ProxyEndpoint::parse("http://[2001:db8::1]:8080", 80).unwrap();
        let url = ProxyStep::Proxy(endpoint).to_url().unwrap();
        assert_eq!(url.as_str(), "http://[2001:db8::1]:8080/");

        let endpoint = ProxyEndpoint::parse("socks5h://[::1]", 80).unwrap();
        let url = ProxyStep::Proxy(endpoint).to_url().unwrap();
        assert_eq!(url.as_str(), "socks5h://[::1]:1080");
    }

    #[test]
    fn to_url_writes_no_colon_for_an_empty_password() {
        let proxy = || ProxyEndpoint::new(Host::Domain("proxy".to_owned()), 8080);
        let url = ProxyStep::Proxy(proxy().with_auth(ProxyAuth::new("alice", Some(""))))
            .to_url()
            .unwrap();
        assert_eq!(url.as_str(), "http://alice@proxy:8080/");

        let url = ProxyStep::Proxy(proxy().with_auth(ProxyAuth::new("", Some(""))))
            .to_url()
            .unwrap();
        assert_eq!(url.as_str(), "http://proxy:8080/");
    }

    #[test]
    fn the_step_scheme_and_url_name_the_endpoint_scheme() {
        for scheme in [
            ProxyScheme::Http,
            ProxyScheme::Https,
            ProxyScheme::Socks4,
            ProxyScheme::Socks4a,
            ProxyScheme::Socks5,
            ProxyScheme::Socks5h,
        ] {
            let endpoint = ProxyEndpoint::new(Host::Domain("proxy.example".to_owned()), 1080)
                .with_scheme(scheme);
            let step = ProxyStep::Proxy(endpoint);
            assert_eq!(step.scheme(), Some(scheme));
            assert_eq!(step.to_url().unwrap().scheme(), scheme.as_str());
        }
        assert_eq!(ProxyStep::Direct.scheme(), None);
    }

    #[test]
    fn to_url_answers_none_for_a_host_no_url_can_hold() {
        let step = ProxyStep::Proxy(ProxyEndpoint::new(
            Host::Domain("bad host".to_owned()),
            8080,
        ));
        assert!(step.to_url().is_none());
        assert!(step.endpoint().is_some(), "and yet the step is not Direct");

        for host in ["user@evil", "evil/x", "evil?x", "evil#x", " evil ", "::1"] {
            let step = ProxyStep::Proxy(ProxyEndpoint::new(Host::Domain(host.to_owned()), 8080));
            assert!(step.to_url().is_none(), "{host} produced a URL");
        }

        for scheme in [ProxyScheme::Http, ProxyScheme::Socks5h] {
            for (host, written) in [
                ("例え.jp", "xn--r8jz45g.jp"),
                ("Proxy.Example", "proxy.example"),
            ] {
                let endpoint =
                    ProxyEndpoint::new(Host::Domain(host.to_owned()), 8080).with_scheme(scheme);
                let url = ProxyStep::Proxy(endpoint).to_url();
                assert_eq!(
                    url.as_ref().and_then(Url::host_str),
                    Some(written),
                    "{scheme} {host}"
                );
            }
        }
    }

    #[test]
    fn to_url_percent_encodes_credentials() {
        let endpoint = ProxyEndpoint::new(Host::Domain("proxy".to_owned()), 8080)
            .with_auth(ProxyAuth::new("al ice", Some("p@ss")));
        let url = ProxyStep::Proxy(endpoint).to_url().unwrap();
        assert_eq!(url.as_str(), "http://al%20ice:p%40ss@proxy:8080/");
        assert_eq!(url.password(), Some("p%40ss"));
    }

    #[test]
    fn to_url_escapes_a_percent_in_credentials() {
        let endpoint = ProxyEndpoint::new(Host::Domain("proxy".to_owned()), 8080)
            .with_auth(ProxyAuth::new("a%41", Some("p%FF%zz")));
        let url = ProxyStep::Proxy(endpoint).to_url().unwrap();
        assert_eq!(url.as_str(), "http://a%2541:p%25FF%25zz@proxy:8080/");
        let decode = crate::util::percent_decode;
        assert_eq!(decode(url.username()), "a%41");
        assert_eq!(decode(url.password().unwrap()), "p%FF%zz");
        let parsed = ProxyEndpoint::parse(url.as_str(), 80).unwrap();
        let auth = parsed.auth.unwrap();
        assert_eq!(auth.username(), "a%41");
        assert_eq!(auth.password(), Some("p%FF%zz"));
    }

    #[test]
    fn a_snapshot_resolves_through_its_setting_in_force() {
        let record = crate::parse::windows_manual(SOURCE, "proxy:8080", "");
        let config = ProxyConfig::from_records(vec![record]);
        let url = Url::parse("http://example.com/").unwrap();
        assert_eq!(
            resolve(&config, &url).unwrap()[0].endpoint().unwrap().port,
            8080
        );
    }

    #[test]
    fn request_schemes_map_onto_entry_keys() {
        let cases = [
            ("http://h/", Scheme::Http),
            ("https://h/", Scheme::Https),
            ("ftp://h/", Scheme::Ftp),
            ("socks://h/", Scheme::Socks),
            ("socks4://h/", Scheme::Socks),
            ("socks4a://h/", Scheme::Socks),
            ("socks5://h/", Scheme::Socks),
            ("socks5h://h/", Scheme::Socks),
            ("gopher://h/", Scheme::All),
        ];
        for (input, expected) in cases {
            let url = Url::parse(input).unwrap();
            assert_eq!(request_scheme(&url), expected, "{input}");
        }
    }

    fn dropped(scheme: Option<Scheme>) -> RejectedValue {
        RejectedValue::new(
            crate::RejectionKind::UnsupportedMapping,
            crate::RejectionSource::Kioslaverc("ftpProxy".to_owned()),
            "$ftp_proxy",
        )
        .for_scheme(scheme)
    }

    fn record_with(
        entries: Vec<(Scheme, ProxyEntry)>,
        rejected: Vec<RejectedValue>,
    ) -> SourceRecord {
        let manual = ManualProxy::new(entries.into_iter().collect(), crate::BypassRules::new());
        SourceRecord::manual(SOURCE, manual).with_rejected(rejected)
    }

    #[test]
    fn a_drop_that_covered_the_requested_scheme_is_reported_not_called_direct() {
        let record = record_with(Vec::new(), vec![dropped(Some(Scheme::Ftp))]);
        let url = Url::parse("ftp://files.example/x").unwrap();
        let err = resolve_record(&record, &url).unwrap_err();
        assert!(
            matches!(&err, Error::ProxyEntryUnusable { scheme, rejected }
                if *scheme == Scheme::Ftp && rejected.affected_scheme() == Some(Scheme::Ftp)),
            "{err:?}"
        );
    }

    #[test]
    fn the_drop_reported_is_the_one_the_lookup_would_have_used_first() {
        let record = record_with(
            Vec::new(),
            vec![dropped(Some(Scheme::All)), dropped(Some(Scheme::Http))],
        );
        let url = Url::parse("http://intranet.corp/x").unwrap();
        let err = resolve_record(&record, &url).unwrap_err();
        assert!(
            matches!(&err, Error::ProxyEntryUnusable { scheme, .. } if *scheme == Scheme::Http),
            "{err:?}"
        );

        let record = record_with(
            Vec::new(),
            vec![dropped(Some(Scheme::Http)), dropped(Some(Scheme::Socks))],
        );
        let url = Url::parse("wss://chat.example/x").unwrap();
        let err = resolve_record(&record, &url).unwrap_err();
        assert!(
            matches!(&err, Error::ProxyEntryUnusable { scheme, .. } if *scheme == Scheme::Socks),
            "{err:?}"
        );
    }

    #[test]
    fn the_first_of_two_drops_naming_one_tier_is_the_one_reported() {
        let record = crate::parse::windows_manual(SOURCE, "http=h:99999;http=h:88888", "");
        let Ok([first, second]) = <&[_; 2]>::try_from(record.rejected()) else {
            panic!("both tokens must be refused, or this holds nothing: {record:?}");
        };
        assert_eq!(first.redacted_input(), "http=h:99999");
        assert_eq!(second.redacted_input(), "http=h:88888");

        let url = Url::parse("http://intranet.corp/x").unwrap();
        let err = resolve_record(&record, &url).unwrap_err();
        assert!(
            matches!(&err, Error::ProxyEntryUnusable { rejected, .. }
                if rejected.redacted_input() == "http=h:99999"),
            "{err:?}"
        );
    }

    #[test]
    fn a_live_catch_all_still_covers_a_dropped_scheme() {
        let socks = ProxyEndpoint::new(Host::Domain("s".to_owned()), 1080);
        let record = record_with(
            vec![(Scheme::All, ProxyEntry::Use(socks))],
            vec![dropped(Some(Scheme::Ftp))],
        );
        let url = Url::parse("ftp://files.example/x").unwrap();
        let steps = resolve_record(&record, &url).unwrap();
        assert!(!steps.contains(&ProxyStep::Direct), "{steps:?}");
    }

    #[test]
    fn a_drop_naming_another_scheme_leaves_this_one_direct() {
        let record = record_with(Vec::new(), vec![dropped(Some(Scheme::Ftp))]);
        let url = Url::parse("https://a.example/x").unwrap();
        assert_eq!(
            resolve_record(&record, &url).unwrap(),
            vec![ProxyStep::Direct]
        );
    }

    #[test]
    fn a_drop_naming_no_scheme_never_turns_direct_into_an_error() {
        let record = record_with(Vec::new(), vec![dropped(None)]);
        for input in [
            "ftp://f.example/x",
            "https://a.example/x",
            "ws://a.example/x",
        ] {
            let url = Url::parse(input).unwrap();
            assert_eq!(
                resolve_record(&record, &url).unwrap(),
                vec![ProxyStep::Direct],
                "{input}"
            );
        }
    }

    #[test]
    fn a_hand_built_drop_naming_no_scheme_is_reported_against_the_catch_all() {
        let record = record_with(
            vec![(Scheme::Ftp, ProxyEntry::Unusable(dropped(None)))],
            Vec::new(),
        );
        let config = ProxyConfig::from_records(vec![record]);
        let url = Url::parse("ftp://files.example/x").unwrap();
        let err = resolve(&config, &url).unwrap_err();
        assert!(
            matches!(&err, Error::ProxyEntryUnusable { scheme, .. } if *scheme == Scheme::All),
            "{err:?}"
        );
    }

    #[test]
    fn an_explicitly_disabled_scheme_stays_direct_beside_a_drop() {
        let record = record_with(
            vec![(Scheme::Ftp, ProxyEntry::Disabled)],
            vec![dropped(Some(Scheme::Ftp))],
        );
        let url = Url::parse("ftp://files.example/x").unwrap();
        assert_eq!(
            resolve_record(&record, &url).unwrap(),
            vec![ProxyStep::Direct]
        );
    }

    #[test]
    fn an_all_drop_does_not_reach_past_an_explicitly_disabled_scheme() {
        let record = record_with(
            vec![(Scheme::Http, ProxyEntry::Disabled)],
            vec![dropped(Some(Scheme::All))],
        );
        let url = Url::parse("http://a.example/x").unwrap();
        assert_eq!(
            resolve_record(&record, &url).unwrap(),
            vec![ProxyStep::Direct]
        );

        let url = Url::parse("ftp://files.example/x").unwrap();
        let err = resolve_record(&record, &url).unwrap_err();
        assert!(
            matches!(&err, Error::ProxyEntryUnusable { rejected, .. }
                if rejected.affected_scheme() == Some(Scheme::All)),
            "{err:?}"
        );
    }

    #[test]
    fn a_drop_never_pre_empts_an_answer_the_chain_reaches_later() {
        let proxy = ProxyEndpoint::parse("p.example:3128", 80).unwrap();
        let cases = [
            (
                "http://a.example/x",
                vec![(Scheme::All, ProxyEntry::Disabled)],
                Scheme::Http,
                vec![ProxyStep::Direct],
            ),
            (
                "ws://a.example/x",
                vec![(Scheme::Http, ProxyEntry::Use(proxy.clone()))],
                Scheme::Socks,
                vec![ProxyStep::Proxy(proxy)],
            ),
        ];
        for (input, entries, lost, expected) in cases {
            let record = record_with(entries, vec![dropped(Some(lost))]);
            let url = Url::parse(input).unwrap();
            assert_eq!(
                resolve_record(&record, &url).unwrap(),
                expected,
                "{input} without {lost:?}"
            );
        }
    }

    #[test]
    fn a_broken_socks_entry_fails_a_request_whose_scheme_entry_is_empty() {
        for (server, url) in [
            ("socks=h:99999", "ws://a.example/x"),
            ("socks=h:99999;all=", "ws://a.example/x"),
            ("http=;socks=h:99999", "http://a.example/x"),
        ] {
            let record = crate::parse::windows_manual(SOURCE, server, "");
            let err = resolve_record(&record, &Url::parse(url).unwrap()).unwrap_err();
            assert!(
                matches!(err, Error::ProxyEntryUnusable { .. }),
                "{server}: {err:?}"
            );
        }
    }

    #[test]
    fn a_websocket_request_is_covered_by_the_chain_it_would_have_walked() {
        let record = record_with(Vec::new(), vec![dropped(Some(Scheme::Https))]);
        let url = Url::parse("ws://a.example/x").unwrap();
        let err = resolve_record(&record, &url).unwrap_err();
        assert!(
            matches!(&err, Error::ProxyEntryUnusable { scheme, .. } if *scheme == Scheme::Https),
            "{err:?}"
        );
    }
}
