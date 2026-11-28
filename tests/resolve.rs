#![cfg(feature = "resolve")]

use proxy_watch::{
    AutoConfigMode, Error, ManualProxy, PacSource, ProxyConfig, ProxyConfigSource, ProxyEndpoint,
    ProxyEntry, ProxyScheme, ProxySettings, ProxyStep, Scheme, SourceRecord, Url, parse, resolve,
};
use std::collections::HashMap;

const SERVERS: &str = "http=http-proxy:8080;https=https-proxy:8443;\
                       socks=socks5://socks-proxy;ftp=";

const OVERRIDE: &str = "<local>;*.corp.example;10.*;[2001:db8::1];\
                        fixed.example:8080;tls.example:443";

fn manual() -> ProxyConfig {
    let record = parse::windows_manual(ProxyConfigSource::Registry, SERVERS, OVERRIDE);
    ProxyConfig::from_records(vec![record])
}

fn catch_all() -> ProxyConfig {
    let mut per_scheme = parse::proxy_server("proxy-all:3128");
    per_scheme.insert(Scheme::Ftp, ProxyEntry::Disabled);
    let record = SourceRecord::manual(
        ProxyConfigSource::Registry,
        ManualProxy::new(per_scheme, parse::proxy_override("")),
    );
    ProxyConfig::from_records(vec![record])
}

#[track_caller]
fn authority_for(config: &ProxyConfig, url: &str) -> Option<String> {
    let url = Url::parse(url).expect("valid test URL");
    let steps = resolve(config, &url).expect("no auto-config involved");
    assert_eq!(steps.len(), 1, "{url}: resolve() always returns one step");
    let step = &steps[0];
    assert_eq!(step.is_direct(), step.endpoint().is_none());
    step.endpoint().map(ProxyEndpoint::authority)
}

const MANUAL_CASES: &[(&str, Option<&str>)] = &[
    ("http://example.net/a?b=c", Some("http-proxy:8080")),
    ("https://example.net/", Some("https-proxy:8443")),
    ("socks5://example.net/", Some("socks-proxy:1080")),
    ("ws://example.net/", Some("socks-proxy:1080")),
    ("wss://example.net/", Some("socks-proxy:1080")),
    ("ftp://example.net/", Some("socks-proxy:1080")),
    ("gopher://example.net/", Some("socks-proxy:1080")),
    ("mailto:someone@example.net", None),
    ("data:text/plain,hello", None),
    ("http://intranet/", None),
    ("http://intranet.example/", Some("http-proxy:8080")),
    ("http://api.corp.example/", None),
    ("http://deep.api.corp.example/", None),
    ("http://corp.example/", Some("http-proxy:8080")),
    ("http://notcorp.example/", Some("http-proxy:8080")),
    ("http://10.1.2.3/", None),
    ("http://11.1.2.3/", Some("http-proxy:8080")),
    ("http://[2001:db8::1]/", None),
    ("http://[2001:db8::2]/", Some("http-proxy:8080")),
    ("https://[2001:db8::1]:8443/", None),
    ("http://localhost/", None),
    ("http://127.0.0.1:9000/", None),
    ("http://[::1]/", None),
    ("http://fixed.example:8080/", None),
    ("http://fixed.example/", Some("http-proxy:8080")),
    ("https://tls.example/", None),
    ("http://tls.example/", Some("http-proxy:8080")),
];

#[test]
fn manual_settings_route_and_bypass() {
    let config = manual();
    for (url, expected) in MANUAL_CASES {
        assert_eq!(authority_for(&config, url).as_deref(), *expected, "{url}");
    }
}

#[test]
fn a_cidr_bypass_reaches_resolve_from_the_environment_list() {
    let endpoint = ProxyEndpoint::parse("http-proxy:8080", 80).expect("valid endpoint");
    let record = SourceRecord::manual(
        ProxyConfigSource::Env,
        ManualProxy::new(
            HashMap::from([(Scheme::Http, ProxyEntry::Use(endpoint))]),
            parse::no_proxy("10.0.0.0/8"),
        ),
    );
    let config = ProxyConfig::from_records(vec![record]);
    assert_eq!(authority_for(&config, "http://10.1.2.3/"), None);
    assert_eq!(
        authority_for(&config, "http://11.1.2.3/").as_deref(),
        Some("http-proxy:8080")
    );
}

#[test]
fn a_url_whose_host_was_emptied_is_hostless_here_too() {
    let mut url = Url::parse("socks5://host:1080/path").unwrap();
    url.set_host(None)
        .expect("a non-special scheme may drop its host");
    assert!(
        url.host().is_some(),
        "the premise: this URL is hostless only by `request_host`'s reading, not by \
         `Url::host`'s; if url ever answers `None` here, this test stops being about the \
         arm it was written for"
    );

    assert_eq!(resolve(&manual(), &url).unwrap(), vec![ProxyStep::Direct]);
}

#[test]
fn the_all_entry_is_only_a_fallback() {
    let config = catch_all();
    assert_eq!(
        authority_for(&config, "http://example.net/").as_deref(),
        Some("proxy-all:3128")
    );
    assert_eq!(
        authority_for(&config, "gopher://example.net/").as_deref(),
        Some("proxy-all:3128")
    );
    assert_eq!(authority_for(&config, "ftp://example.net/"), None);
}

#[test]
fn a_lone_socks_entry_also_covers_unmodelled_schemes() {
    let record = parse::windows_manual(ProxyConfigSource::Registry, "socks=socks-proxy:1080", "");
    let config = ProxyConfig::from_records(vec![record]);

    assert_eq!(
        authority_for(&config, "http://example.net/").as_deref(),
        Some("socks-proxy:1080"),
        "the modelled schemes were already covered"
    );
    assert_eq!(
        authority_for(&config, "gopher://example.net/").as_deref(),
        Some("socks-proxy:1080"),
        "an unmodelled scheme must reach the socks= fallback, not go direct"
    );
}

#[test]
fn an_empty_scheme_entry_is_covered_by_the_socks_catch_all() {
    for server in ["socks=socks-proxy:1080;ftp=", "ftp=;socks=socks-proxy:1080"] {
        let record = parse::windows_manual(ProxyConfigSource::Registry, server, "");
        let config = ProxyConfig::from_records(vec![record]);
        for url in [
            "ftp://example.net/",
            "gopher://example.net/",
            "http://example.net/",
        ] {
            assert_eq!(
                authority_for(&config, url).as_deref(),
                Some("socks-proxy:1080"),
                "{server} {url}"
            );
        }
    }
}

#[test]
fn a_malformed_socks_entry_loses_the_catch_all_it_would_have_synthesised() {
    let record = parse::windows_manual(ProxyConfigSource::Registry, "socks=h:99999", "");
    let config = ProxyConfig::from_records(vec![record]);

    for scheme in ["http", "gopher"] {
        let url = Url::parse(&format!("{scheme}://example.net/")).unwrap();
        let err = resolve(&config, &url).unwrap_err();
        assert!(
            matches!(&err, Error::ProxyEntryUnusable { scheme, .. } if *scheme == Scheme::All),
            "{url}: {err:?}"
        );
    }
}

#[test]
fn websocket_urls_follow_the_socks_then_https_then_http_order() {
    let cases: &[(&str, &str)] = &[
        (
            "https=https-proxy:8443;http=http-proxy:8080",
            "https-proxy:8443",
        ),
        ("http=http-proxy:8080", "http-proxy:8080"),
        ("bare-proxy:3128", "bare-proxy:3128"),
    ];
    for (servers, expected) in cases {
        let record = parse::windows_manual(ProxyConfigSource::Registry, servers, "");
        let config = ProxyConfig::from_records(vec![record]);
        for scheme in ["ws", "wss"] {
            let url = format!("{scheme}://example.net/");
            assert_eq!(
                authority_for(&config, &url).as_deref(),
                Some(*expected),
                "{url} with ProxyServer={servers:?}"
            );
        }
    }

    let record = parse::windows_manual(
        ProxyConfigSource::Registry,
        "https=;http=http-proxy:8080",
        "",
    );
    let config = ProxyConfig::from_records(vec![record]);
    assert_eq!(
        authority_for(&config, "wss://example.net/").as_deref(),
        Some("http-proxy:8080")
    );
    assert_eq!(authority_for(&config, "https://example.net/"), None);
    assert_eq!(
        authority_for(&config, "http://example.net/").as_deref(),
        Some("http-proxy:8080")
    );

    let record = parse::windows_manual(ProxyConfigSource::Registry, "", "");
    let config = ProxyConfig::from_records(vec![record]);
    assert_eq!(authority_for(&config, "ws://example.net/"), None);
    assert_eq!(authority_for(&config, "wss://example.net/"), None);
}

#[test]
fn the_step_carries_the_scheme_of_the_entry() {
    let config = manual();
    let url = Url::parse("socks5://example.net/").unwrap();
    let steps = resolve(&config, &url).unwrap();
    assert_eq!(
        steps[0].scheme(),
        Some(ProxyScheme::Socks5h),
        "{:?}",
        steps[0]
    );
    assert_eq!(
        steps[0].to_url().map(|u| u.to_string()).as_deref(),
        Some("socks5h://socks-proxy:1080")
    );

    let url = Url::parse("http://example.net/").unwrap();
    let steps = resolve(&config, &url).unwrap();
    assert_eq!(steps[0].scheme(), Some(ProxyScheme::Http), "{:?}", steps[0]);
    assert_eq!(
        steps[0].to_url().map(|u| u.to_string()).as_deref(),
        Some("http://http-proxy:8080/")
    );
    assert!(ProxyStep::Direct.to_url().is_none());
}

#[test]
fn to_url_keeps_the_socks_remote_dns_hint_end_to_end() {
    let record = crate::parse::windows_manual(
        ProxyConfigSource::Registry,
        "socks=socks5h://socks-proxy:1080",
        "",
    );
    let config = ProxyConfig::from_records(vec![record]);
    let url = Url::parse("socks5://example.net/").unwrap();
    let steps = resolve(&config, &url).unwrap();
    assert_eq!(steps[0].scheme(), Some(ProxyScheme::Socks5h));
    assert_eq!(
        steps[0].to_url().unwrap().as_str(),
        "socks5h://socks-proxy:1080"
    );

    let record = crate::parse::windows_manual(
        ProxyConfigSource::Registry,
        "socks=socks4a://socks-proxy:1080",
        "",
    );
    let config = ProxyConfig::from_records(vec![record]);
    let steps = resolve(&config, &url).unwrap();
    assert_eq!(steps[0].scheme(), Some(ProxyScheme::Socks4a));
    assert_eq!(
        steps[0].to_url().unwrap().as_str(),
        "socks4a://socks-proxy:1080"
    );
}

#[test]
fn direct_configurations_need_no_proxy() {
    let config = ProxyConfig::direct();
    assert_eq!(authority_for(&config, "http://example.net/"), None);
    assert_eq!(authority_for(&config, "https://10.0.0.1/"), None);
}

#[test]
fn auto_config_modes_are_an_error_rather_than_a_silent_bypass() {
    const SOURCE: ProxyConfigSource = ProxyConfigSource::Registry;
    let cases = [
        (
            SourceRecord::pac(SOURCE, Url::parse("http://wpad.corp/proxy.pac").unwrap()),
            "pac",
        ),
        (
            SourceRecord::pac_inline(
                SOURCE,
                "function FindProxyForURL(u, h) { return 'DIRECT'; }".to_owned(),
            ),
            "pac-inline",
        ),
        (SourceRecord::auto_detect(SOURCE), "wpad"),
    ];

    for url in ["http://example.net/", "mailto:someone@example.net"] {
        let url = Url::parse(url).unwrap();
        for (record, expected) in cases.clone() {
            let config = ProxyConfig::from_records(vec![record]);
            match resolve(&config, &url) {
                Err(Error::PacNotSupported { mode }) => {
                    assert_eq!(mode.to_string(), expected, "{url}");
                }
                other => panic!("{url}: expected PacNotSupported({expected}), got {other:?}"),
            }
        }
    }
}

#[test]
fn resolve_reads_the_effective_source_and_not_a_losing_one() {
    let config = ProxyConfig::from_records(vec![
        parse::windows_manual(ProxyConfigSource::GroupPolicy, "policy-proxy:8080", ""),
        parse::windows_manual(ProxyConfigSource::Registry, "user-proxy:3128", ""),
    ]);
    assert_ne!(
        config.source(ProxyConfigSource::GroupPolicy),
        config.source(ProxyConfigSource::Registry)
    );
    assert_eq!(
        authority_for(&config, "http://example.net/"),
        Some("policy-proxy:8080".to_owned())
    );
}

#[test]
fn auto_config_fails_before_bypass_matching() {
    let config =
        ProxyConfig::from_records(vec![SourceRecord::auto_detect(ProxyConfigSource::Registry)]);
    let url = Url::parse("http://localhost:1234/").unwrap();
    assert!(matches!(
        resolve(&config, &url),
        Err(Error::PacNotSupported { .. })
    ));
}

#[test]
fn auto_config_in_force_never_falls_back_to_the_static_proxy_beside_it() {
    let static_proxy = || {
        ManualProxy::new(
            parse::proxy_server("h:8080"),
            parse::proxy_override("<local>;bypassed.example"),
        )
    };
    let mut discovery = ProxySettings::default();
    discovery.auto_detect = true;
    discovery.pac = Some(PacSource::Url(Url::parse("http://wpad/proxy.pac").unwrap()));
    discovery.manual = Some(static_proxy());
    let mut script = ProxySettings::default();
    script.pac = discovery.pac.clone();
    script.manual = Some(static_proxy());

    for (settings, expected) in [
        (discovery, AutoConfigMode::Wpad),
        (script, AutoConfigMode::Pac),
    ] {
        let config = ProxyConfig::from_records(vec![SourceRecord::new(
            ProxyConfigSource::Registry,
            settings,
        )]);
        for url in [
            "http://localhost/",
            "http://bypassed.example/",
            "http://example.net/",
        ] {
            let url = Url::parse(url).unwrap();
            assert!(
                matches!(
                    resolve(&config, &url),
                    Err(Error::PacNotSupported { mode }) if mode == expected
                ),
                "{url}: {:?}",
                resolve(&config, &url)
            );
        }
    }
}
