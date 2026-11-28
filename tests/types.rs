use std::collections::HashMap;
use std::time::{Duration, SystemTime};

use proxy_watch::{
    BypassRules, Effective, Host, ManualProxy, PacSource, ProxyAuth, ProxyConfig,
    ProxyConfigSource, ProxyEndpoint, ProxyEntry, ProxyScheme, Scheme, SourceRecord, Url, parse,
};

fn endpoint(record: &SourceRecord, scheme: Scheme) -> Option<&ProxyEndpoint> {
    record.effective().manual()?.entry_for(scheme)?.endpoint()
}

fn entry(record: &SourceRecord, scheme: Scheme) -> Option<&ProxyEntry> {
    record.effective().manual()?.entry_for(scheme)
}

#[test]
fn a_portless_proxy_url_takes_its_schemes_default_port() {
    for (scheme, port) in [
        (ProxyScheme::Http, 80),
        (ProxyScheme::Https, 443),
        (ProxyScheme::Socks4, 1080),
        (ProxyScheme::Socks4a, 1080),
        (ProxyScheme::Socks5, 1080),
        (ProxyScheme::Socks5h, 1080),
    ] {
        let endpoint = ProxyEndpoint::parse(&format!("{}://h", scheme.as_str()), 7).unwrap();
        assert_eq!(endpoint.port, port, "{scheme:?}");
    }
}

const PASSWORD: &str = "sup3r-s3cret-p4ssw0rd";

#[test]
fn debug_output_never_contains_the_password() {
    let auth = ProxyAuth::new("alice", Some(PASSWORD));
    let endpoint =
        ProxyEndpoint::parse("http://alice:sup3r-s3cret-p4ssw0rd@proxy:8080", 80).unwrap();
    let mut per_scheme = HashMap::new();
    per_scheme.insert(Scheme::Http, ProxyEntry::Use(endpoint.clone()));
    let record = SourceRecord::manual(
        ProxyConfigSource::Registry,
        ManualProxy::new(per_scheme, BypassRules::new()),
    );
    let config = ProxyConfig::from_records(vec![record.clone()]);

    for rendered in [
        format!("{auth:?}"),
        format!("{endpoint:?}"),
        format!("{record:?}"),
        format!("{config:?}"),
        format!("{:?}", Some(auth.clone())),
        format!("{config:#?}"),
    ] {
        assert!(
            !rendered.contains(PASSWORD),
            "password leaked into Debug output: {rendered}"
        );
        assert!(rendered.contains("***"), "mask missing from: {rendered}");
    }

    assert!(!format!("{auth:?}").contains("alice"));
    assert_eq!(auth.password(), Some(PASSWORD));
    assert_eq!(endpoint.auth.as_ref().unwrap().password(), Some(PASSWORD));
    assert!(auth.has_password());
}

#[test]
fn a_percent_encoded_colon_in_userinfo_is_not_the_credential_delimiter() {
    let address = format!("http://alice%3A{PASSWORD}@proxy:8080");

    let reference = url::Url::parse(&address).unwrap();
    assert_eq!(reference.username(), format!("alice%3A{PASSWORD}"));
    assert_eq!(reference.password(), None);

    let auth = ProxyEndpoint::parse(&address, 80).unwrap().auth.unwrap();
    assert_eq!(auth.username(), format!("alice:{PASSWORD}"));
    assert_eq!(auth.password(), None);
}

#[test]
fn the_last_at_sign_is_the_userinfo_delimiter_so_an_email_user_name_survives() {
    let address = format!("http://alice@corp.example:{PASSWORD}@proxy:8080");

    let reference = url::Url::parse(&address).unwrap();
    assert_eq!(reference.host_str(), Some("proxy"));
    assert_eq!(reference.username(), "alice%40corp.example");
    assert_eq!(reference.password(), Some(PASSWORD));

    let endpoint = ProxyEndpoint::parse(&address, 80).unwrap();
    assert_eq!(endpoint.authority(), "proxy:8080");
    let auth = endpoint.auth.unwrap();
    assert_eq!(auth.username(), "alice@corp.example");
    assert_eq!(auth.password(), Some(PASSWORD));
}

#[test]
fn display_of_an_endpoint_never_contains_credentials() {
    let endpoint =
        ProxyEndpoint::parse("http://alice:sup3r-s3cret-p4ssw0rd@proxy:8080", 80).unwrap();
    let rendered = endpoint.to_string();
    assert_eq!(rendered, "http://proxy:8080");
    assert!(!rendered.contains(PASSWORD));
    assert!(!rendered.contains("alice"));
}

#[test]
fn proxy_config_equality_ignores_captured_at() {
    let record = parse::windows_manual(ProxyConfigSource::Registry, "http=h:8080", "<local>");
    let a = ProxyConfig::from_records(vec![record.clone()]);
    let mut b = a.clone();
    b.captured_at = SystemTime::UNIX_EPOCH;
    assert_ne!(a.captured_at, b.captured_at);
    assert_eq!(a, b);

    let mut c = a.clone();
    c.captured_at = a.captured_at + Duration::from_secs(3600);
    assert_eq!(a, c);

    let other = ProxyConfig::from_records(vec![SourceRecord::direct(ProxyConfigSource::Registry)]);
    assert_ne!(a, other);

    let mut policy = record.clone();
    policy.source = ProxyConfigSource::GroupPolicy;
    let same_effective = ProxyConfig::from_records(vec![policy]);
    assert_eq!(same_effective.effective(), a.effective());
    assert_ne!(same_effective, a);

    let pac_only = ProxyConfig::from_records(vec![SourceRecord::pac(
        ProxyConfigSource::Registry,
        Url::parse("http://wpad.corp/proxy.pac").unwrap(),
    )]);
    let mut beside = record;
    beside.settings.pac = Some(PacSource::Url(
        Url::parse("http://wpad.corp/proxy.pac").unwrap(),
    ));
    let pac_beside_manual = ProxyConfig::from_records(vec![beside]);
    assert_eq!(pac_beside_manual.effective(), pac_only.effective());
    assert_ne!(pac_beside_manual, pac_only);
}

#[test]
fn concrete_scheme_beats_the_catch_all_entry() {
    let record = parse::windows_manual(
        ProxyConfigSource::Registry,
        "http=specific:1;proxy-for-everything:2",
        "",
    );
    assert_eq!(
        endpoint(&record, Scheme::Http).unwrap().authority(),
        "specific:1"
    );
    assert_eq!(
        endpoint(&record, Scheme::Https).unwrap().authority(),
        "proxy-for-everything:2"
    );
    assert_eq!(
        endpoint(&record, Scheme::All).unwrap().authority(),
        "proxy-for-everything:2"
    );
}

#[test]
fn disabled_entry_suppresses_the_catch_all_fallback() {
    let mut per_scheme = parse::proxy_server("everything:2");
    per_scheme.insert(Scheme::Http, ProxyEntry::Disabled);
    let record = SourceRecord::manual(
        ProxyConfigSource::Registry,
        ManualProxy::new(per_scheme, BypassRules::new()),
    );
    assert_eq!(entry(&record, Scheme::Http), Some(&ProxyEntry::Disabled));
    assert!(endpoint(&record, Scheme::Http).is_none());
    assert_eq!(
        endpoint(&record, Scheme::Ftp).unwrap().authority(),
        "everything:2"
    );
}

#[test]
fn an_empty_windows_entry_falls_to_the_catch_all() {
    let record = parse::windows_manual(ProxyConfigSource::Registry, "http=;everything:2", "");
    assert_eq!(
        endpoint(&record, Scheme::Http).unwrap().authority(),
        "everything:2"
    );
}

#[test]
fn records_without_static_proxies_resolve_to_nothing() {
    const SOURCE: ProxyConfigSource = ProxyConfigSource::Registry;
    for record in [
        SourceRecord::direct(SOURCE),
        SourceRecord::pac(SOURCE, "http://wpad.corp/proxy.pac".parse().unwrap()),
        SourceRecord::pac_inline(
            SOURCE,
            "function FindProxyForURL(u, h) { return 'DIRECT'; }".to_owned(),
        ),
        SourceRecord::auto_detect(SOURCE),
    ] {
        for scheme in Scheme::ALL {
            assert!(endpoint(&record, scheme).is_none(), "{record:?} / {scheme}");
        }
        assert!(record.effective().manual().is_none());
    }
}

#[test]
fn ipv6_brackets_are_resolved_at_parse_time() {
    let endpoint = ProxyEndpoint::parse("[2001:db8::1]:8080", 80).unwrap();
    assert!(matches!(endpoint.host, Host::Ipv6(_)));
    assert_eq!(endpoint.authority(), "[2001:db8::1]:8080");
}

#[test]
fn default_values_are_the_conservative_ones() {
    assert_eq!(
        SourceRecord::direct(ProxyConfigSource::Registry).effective(),
        Effective::Direct
    );
    assert!(ProxyConfig::default().effective().is_direct());
    assert!(ProxyConfig::default().sources.is_empty());

    let rules = BypassRules::default();
    assert!(rules.is_empty());
    assert!(rules.bypass_loopback());
    assert!(!rules.excludes_simple_hostnames());
}

#[test]
fn config_sources_are_queryable() {
    let registry = parse::windows_manual(ProxyConfigSource::Registry, "h:1", "");
    let policy = parse::windows_manual(ProxyConfigSource::GroupPolicy, "h:2", "");
    let config = ProxyConfig::from_records(vec![policy.clone(), registry.clone()]);
    assert_eq!(config.effective(), policy.effective());
    assert_eq!(config.source(ProxyConfigSource::Registry), Some(&registry));
    assert_eq!(config.source(ProxyConfigSource::Env), None);
}

#[test]
fn every_scheme_name_reads_back_as_the_scheme_that_wrote_it() {
    for scheme in Scheme::ALL {
        let name = scheme.as_str();
        assert_eq!(Scheme::from_name(name), Some(scheme), "{name:?}");
        let map = parse::proxy_server(&format!("{name}=proxy.corp:8080"));
        assert!(
            map.contains_key(&scheme),
            "{name}= did not land in {scheme:?}"
        );
    }

    const URL_SCHEMES: &[&str] = &["http", "https", "socks4", "socks4a", "socks5", "socks5h"];
    for name in URL_SCHEMES {
        let endpoint = ProxyEndpoint::parse(&format!("{name}://proxy.corp:8080"), 80).unwrap();
        let hint = endpoint.scheme;
        assert_eq!(hint.as_str(), *name, "{name} did not survive parse");
        let shown = endpoint.to_string();
        assert_eq!(shown, format!("{name}://proxy.corp:8080"));
        assert_eq!(
            ProxyEndpoint::parse(&shown, 80).unwrap(),
            endpoint,
            "{shown}"
        );
    }
}
