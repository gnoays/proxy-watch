use proxy_watch::{
    Error, ManualProxy, ProxyConfigSource, ProxyEndpoint, ProxyEntry, ProxyEnv, ProxyScheme,
    RejectedValue, RejectionKind, RejectionSource, Scheme, SourceRecord, parse,
};

fn manual(record: &SourceRecord) -> &ManualProxy {
    record.settings.manual.as_ref().expect("static proxies")
}

fn endpoint(record: &SourceRecord, scheme: Scheme) -> Option<&ProxyEndpoint> {
    record.effective().manual()?.entry_for(scheme)?.endpoint()
}

fn entry(record: &SourceRecord, scheme: Scheme) -> Option<&ProxyEntry> {
    record.effective().manual()?.entry_for(scheme)
}

fn rejected_texts(values: &[RejectedValue]) -> Vec<&str> {
    values.iter().map(RejectedValue::redacted_input).collect()
}

#[rustfmt::skip]
const OK_CASES: &[(&str, &[(Scheme, &str)])] = &[
    ("", &[]),
    ("   ", &[]),
    (";;", &[]),
    ("proxy.example.com:8080", &[(Scheme::All, "proxy.example.com:8080")]),
    ("proxy.example.com", &[(Scheme::All, "proxy.example.com:80")]),
    ("1.2.3.4", &[(Scheme::All, "1.2.3.4:80")]),
    (
        "http=h1:8080;https=h2:8443;ftp=h3:21;socks=h4:1080",
        &[
            (Scheme::Http, "h1:8080"),
            (Scheme::Https, "h2:8443"),
            (Scheme::Ftp, "h3:21"),
            (Scheme::Socks, "h4:1080"),
            (Scheme::All, "h4:1080"),
        ],
    ),
    ("http=h1;https=h2:8443", &[(Scheme::Http, "h1:80"), (Scheme::Https, "h2:8443")]),
    ("HTTP=h:1;HtTpS=h:2", &[(Scheme::Http, "h:1"), (Scheme::Https, "h:2")]),
    ("http=h1:8080 https=h2:8443", &[(Scheme::Http, "h1:8080"), (Scheme::Https, "h2:8443")]),
    (
        "http=h1:8080\thttps=h2:8443\r\nftp=h3:21",
        &[(Scheme::Http, "h1:8080"), (Scheme::Https, "h2:8443"), (Scheme::Ftp, "h3:21")],
    ),
    (" http=h1:8080 ; https=h2:8443 ", &[(Scheme::Http, "h1:8080"), (Scheme::Https, "h2:8443")]),
    ("[::1]:3128", &[(Scheme::All, "[::1]:3128")]),
    ("[2001:db8::1]", &[(Scheme::All, "[2001:db8::1]:80")]),
    ("http=[fe80::1]:8080", &[(Scheme::Http, "[fe80::1]:8080")]),
    ("gopher=g:70;http=h:80", &[(Scheme::Http, "h:80")]),
    ("gopher=g:70", &[]),
    ("http=;https=h:8443", &[(Scheme::Https, "h:8443")]),
    ("http= ;ftp=", &[]),
    ("http=a:1;http=", &[(Scheme::Http, "a:1")]),
    ("bare:9000;http=", &[(Scheme::All, "bare:9000")]),
    ("http://proxy:3128", &[(Scheme::All, "proxy:3128")]),
    ("http=http://proxy:3128", &[(Scheme::Http, "proxy:3128")]),
    ("http=a:1;http=b:2", &[(Scheme::Http, "b:2")]),
    ("http=a:1;http=b:99999", &[(Scheme::Http, "a:1")]),
];

const DROPPED_CASES: &[&str] = &[
    ":8080",
    "http=:8080",
    "h:99999",
    "h:abc",
    "[::1:8080",
    "[::zz]:80",
    "http=h:-1",
    "gopher://h:70",
    "h:",
    "[::1]:",
];

fn render(entry: &ProxyEntry) -> String {
    match entry.endpoint() {
        Some(endpoint) => endpoint.authority(),
        None => "-".to_owned(),
    }
}

#[test]
fn parses_valid_proxy_server_values() {
    for (input, expected) in OK_CASES {
        let map = parse::proxy_server(input);
        assert_eq!(
            map.len(),
            expected.len(),
            "entry count for {input:?}: {map:?}"
        );
        for (scheme, rendered) in *expected {
            let entry = map
                .get(scheme)
                .unwrap_or_else(|| panic!("{input:?} is missing an entry for {scheme}"));
            assert_eq!(&render(entry), rendered, "entry for {scheme} of {input:?}");
        }
    }
}

#[test]
fn drops_a_malformed_proxy_server_value_instead_of_failing() {
    for input in DROPPED_CASES {
        assert!(
            parse::proxy_server(input).is_empty(),
            "{input:?} should have parsed to no entries"
        );
    }
}

#[test]
fn rejects_only_the_malformed_token_and_keeps_the_rest() {
    for bad in DROPPED_CASES {
        if bad.contains('=') {
            continue;
        }
        let spec = format!("http=h1:8080;https={bad};ftp=h3:21");
        let map = parse::proxy_server(&spec);
        assert_eq!(
            map.get(&Scheme::Http).map(render).as_deref(),
            Some("h1:8080"),
            "http survives alongside bad https={bad:?}"
        );
        assert_eq!(
            map.get(&Scheme::Ftp).map(render).as_deref(),
            Some("h3:21"),
            "ftp survives alongside bad https={bad:?}"
        );
        assert!(
            !map.contains_key(&Scheme::Https),
            "the malformed https token itself must not produce an entry ({bad:?})"
        );
    }
}

#[test]
fn socks_alone_becomes_the_catch_all_for_every_other_scheme() {
    let map = parse::proxy_server("socks=127.0.0.1:1080");
    for scheme in [
        Scheme::Http,
        Scheme::Https,
        Scheme::Ftp,
        Scheme::Socks,
        Scheme::All,
    ] {
        assert_eq!(
            map.get(&scheme).map(render).as_deref(),
            Some("127.0.0.1:1080"),
            "entry for {scheme}"
        );
        assert_eq!(
            map[&scheme].endpoint().unwrap().scheme,
            ProxyScheme::Socks4,
            "proxy scheme for {scheme}"
        );
    }
}

#[test]
fn an_explicit_scheme_entry_still_wins_over_the_socks_catch_all() {
    let map = parse::proxy_server("http=h1:8080;socks=127.0.0.1:1080");
    assert_eq!(
        map.get(&Scheme::Http).map(render).as_deref(),
        Some("h1:8080")
    );
    assert_eq!(
        map.get(&Scheme::Https).map(render).as_deref(),
        Some("127.0.0.1:1080")
    );
    assert_eq!(
        map.get(&Scheme::Ftp).map(render).as_deref(),
        Some("127.0.0.1:1080")
    );
}

#[test]
fn a_bare_catch_all_wins_over_the_socks_catch_all_when_both_are_present() {
    let map = parse::proxy_server("bare:9000;socks=127.0.0.1:1080");
    assert_eq!(
        map.get(&Scheme::All).map(render).as_deref(),
        Some("bare:9000")
    );
    assert!(
        !map.contains_key(&Scheme::Http),
        "the socks= fallback must not fire once Scheme::All is present"
    );
    assert!(!map.contains_key(&Scheme::Https));
    assert!(!map.contains_key(&Scheme::Ftp));
    assert_eq!(
        map.get(&Scheme::Socks).map(render).as_deref(),
        Some("127.0.0.1:1080")
    );
}

#[test]
fn the_socks_scheme_table_holds_for_the_curl_readers_and_windows() {
    use ProxyScheme::{Socks4, Socks4a, Socks5, Socks5h};
    let rows = [
        ("socks", Socks5h, Socks5h),
        ("socks5", Socks5, Socks5h),
        ("socks5h", Socks5h, Socks5h),
        ("socks4", Socks4, Socks4),
        ("socks4a", Socks4a, Socks4a),
    ];
    for (written, curl, stored) in rows {
        let value = format!("{written}://proxy.corp");
        assert_eq!(
            ProxyEndpoint::parse(&value, 80).unwrap().scheme,
            curl,
            "ProxyEndpoint::parse({value})"
        );
        let env = ProxyEnv::from_vars([("all_proxy", value.as_str())]).unwrap();
        assert_eq!(
            env.entry_for(Scheme::All)
                .and_then(|entry| entry.endpoint())
                .unwrap()
                .scheme,
            curl,
            "all_proxy={value}"
        );
        for (spec, scheme) in [
            (format!("socks={value}"), Scheme::Socks),
            (format!("http={value}"), Scheme::Http),
            (value.clone(), Scheme::All),
        ] {
            let map = parse::proxy_server(&spec);
            let endpoint = map[&scheme].endpoint().unwrap();
            assert_eq!(endpoint.scheme, stored, "ProxyServer={spec}");
            assert_eq!(endpoint.port, 1080, "ProxyServer={spec}");
        }
    }
    assert_eq!(
        parse::proxy_server("socks=h")[&Scheme::Socks]
            .endpoint()
            .unwrap()
            .scheme,
        Socks4
    );
    for spec in ["http=h", "h"] {
        let map = parse::proxy_server(spec);
        let endpoint = map.values().next().unwrap().endpoint().unwrap();
        assert_eq!(endpoint.scheme, ProxyScheme::Http, "ProxyServer={spec}");
    }
    assert_eq!(
        ProxyEndpoint::parse("h", 80).unwrap().scheme,
        ProxyScheme::Http
    );
}

#[test]
fn an_empty_socks_entry_is_not_a_catch_all() {
    let map = parse::proxy_server("socks=;http=h:80");
    assert_eq!(map.keys().collect::<Vec<_>>(), [&Scheme::Http]);
}

#[test]
fn the_socks_fill_reaches_a_scheme_whose_entry_is_empty() {
    for server in [
        "http=;socks=s:1080",
        "socks=s:1080;http=",
        "http= ;socks=s:1080",
        "http=h:80;https=;socks=s:1080",
    ] {
        let map = parse::proxy_server(server);
        for scheme in [Scheme::Https, Scheme::Ftp, Scheme::All] {
            assert_eq!(
                map.get(&scheme).map(render).as_deref(),
                Some("s:1080"),
                "{server} {scheme:?}"
            );
        }
        let http = if server.starts_with("http=h") {
            "h:80"
        } else {
            "s:1080"
        };
        assert_eq!(
            map.get(&Scheme::Http).map(render).as_deref(),
            Some(http),
            "{server}"
        );
    }
}

#[test]
fn all_is_accepted_as_a_scheme_key_even_though_windows_has_no_such_key() {
    let map = parse::proxy_server("all=h:8080");
    assert_eq!(map.get(&Scheme::All).map(render).as_deref(), Some("h:8080"));

    let map = parse::proxy_server("all=;socks=s:1080");
    assert_eq!(
        map.get(&Scheme::Http).map(render).as_deref(),
        Some("s:1080")
    );
    assert_eq!(map.get(&Scheme::All).map(render).as_deref(), Some("s:1080"));
}

#[test]
fn an_all_entry_that_failed_to_parse_does_not_suppress_the_socks_fill() {
    let record = parse::windows_manual(ProxyConfigSource::Registry, "all=h:99999;socks=s:1080", "");
    assert_eq!(
        entry(&record, Scheme::All).map(render).as_deref(),
        Some("s:1080"),
        "the unparseable all= left no entry, so socks= filled the slot"
    );
    assert_eq!(rejected_texts(record.rejected()), ["all=h:99999"]);
}

#[test]
fn socks_without_a_port_defaults_to_1080_not_the_windows_default() {
    let map = parse::proxy_server("socks=127.0.0.1");
    assert_eq!(map[&Scheme::Socks].endpoint().unwrap().port, 1080);
}

#[test]
fn a_slash_in_the_password_does_not_leak_it_via_display_debug_or_reason() {
    const SECRET: &str = "secr3t";
    let input = format!("http://bob:{SECRET}/x@proxy.example:8080");
    let error = ProxyEndpoint::parse(&input, 80)
        .expect_err("the '/' strands the '@', so this must fail rather than silently misparse");

    let display = error.to_string();
    let debug = format!("{error:?}");
    assert!(!display.contains(SECRET), "{display}");
    assert!(!debug.contains(SECRET), "{debug}");
    assert!(display.contains("proxy.example"), "{display}");
    assert!(debug.contains("proxy.example"), "{debug}");

    match &error {
        Error::InvalidProxyServer { input, reason } => {
            assert!(!input.contains(SECRET), "input: {input}");
            assert!(!reason.contains(SECRET), "reason: {reason}");
        }
        other => panic!("expected InvalidProxyServer, got {other:?}"),
    }
}

#[test]
fn a_query_or_a_fragment_ends_the_authority_just_as_a_slash_does() {
    const SECRET: &str = "secr3t";
    for input in [
        format!("http://bob:{SECRET}?x@proxy.example:8080"),
        format!("http://bob:{SECRET}#x@proxy.example:8080"),
        "http://bob:123/x@proxy.example:8080".to_owned(),
        "http://bob:123?x@proxy.example:8080".to_owned(),
        "http://bob:123#x@proxy.example:8080".to_owned(),
        "http://bob/x@proxy.example:8080".to_owned(),
        "bob:123#x@proxy.example:8080".to_owned(),
    ] {
        match ProxyEndpoint::parse(&input, 80) {
            Err(error) => assert!(!format!("{error:?}").contains(SECRET), "{error:?}"),
            Ok(endpoint) => panic!("{input} resolved to {}", endpoint.authority()),
        }
    }
}

#[test]
fn a_replacement_character_is_refused_across_the_whole_authority() {
    for input in [
        "http://alice:hun\u{FFFD}ter2@proxy.example:8080",
        "http://pro\u{FFFD}xy.example:8080",
    ] {
        let error = ProxyEndpoint::parse(input, 80)
            .expect_err("a value the reader had to invent is not one to send traffic with");
        assert!(
            matches!(&error, Error::InvalidProxyServer { .. }),
            "{input}: {error:?}"
        );
    }

    assert_eq!(
        ProxyEndpoint::parse("http://proxy.example:8080/pa\u{FFFD}th?q=\u{FFFD}", 80)
            .expect("the authority is intact")
            .authority(),
        "proxy.example:8080"
    );
}

#[test]
fn a_password_may_hold_a_colon_and_the_user_name_may_not() {
    let endpoint = ProxyEndpoint::parse("http://alice:pa:ss@proxy.example:8080", 80).unwrap();
    let auth = endpoint
        .auth
        .as_ref()
        .expect("the userinfo carries credentials");
    assert_eq!(auth.username(), "alice");
    assert_eq!(auth.password(), Some("pa:ss"));
}

#[test]
fn a_scheme_written_in_capitals_is_the_same_scheme() {
    let endpoint = ProxyEndpoint::parse("SOCKS5://proxy.example", 80).unwrap();
    assert_eq!(endpoint.scheme, ProxyScheme::Socks5);
    assert_eq!(endpoint.port, 1080);
}

#[test]
fn a_password_holding_an_equals_sign_is_not_a_scheme_key() {
    let map = parse::proxy_server("alice:p=ss@proxy.corp:8080");
    let endpoint = map[&Scheme::All].endpoint().unwrap();
    assert_eq!(endpoint.authority(), "proxy.corp:8080");
    assert_eq!(
        endpoint.auth.as_ref().and_then(|auth| auth.password()),
        Some("p=ss")
    );
}

#[test]
fn a_path_query_or_fragment_before_any_colon_is_not_a_scheme_key() {
    for token in ["proxy.corp/path?a=b", "proxy.corp?a=b", "proxy.corp#a=b"] {
        let map = parse::proxy_server(token);
        assert_eq!(
            map[&Scheme::All].endpoint().unwrap().authority(),
            "proxy.corp:80",
            "{token}"
        );
    }
}

#[test]
fn a_comma_separates_a_bypass_list_and_not_a_server_list() {
    let map = parse::proxy_server("http=a,b:80");
    assert_eq!(map[&Scheme::Http].endpoint().unwrap().authority(), "a,b:80");
    assert!(!map.contains_key(&Scheme::All), "{map:?}");
}

#[test]
fn a_scheme_key_is_named_whatever_space_surrounds_it() {
    assert_eq!(Scheme::from_name(" http\t"), Some(Scheme::Http));
    assert_eq!(Scheme::from_name(" HTTPS "), Some(Scheme::Https));
}

#[test]
fn windows_manual_builds_static_proxies() {
    let record = parse::windows_manual(ProxyConfigSource::Registry, "http=h:8080", "<local>");
    assert_eq!(
        endpoint(&record, Scheme::Http).unwrap().authority(),
        "h:8080"
    );
    assert!(manual(&record).bypass.excludes_simple_hostnames());

    assert!(
        parse::windows_manual(ProxyConfigSource::Registry, "", "<local>")
            .effective()
            .is_direct()
    );
}

#[test]
fn windows_manual_records_a_rejected_token_alongside_the_surviving_ones() {
    let record = parse::windows_manual(
        ProxyConfigSource::Registry,
        "http=h1:8080;https=h2:99999;ftp=h3:21",
        "",
    );
    assert_eq!(
        endpoint(&record, Scheme::Http).unwrap().authority(),
        "h1:8080"
    );
    assert_eq!(endpoint(&record, Scheme::Ftp).unwrap().authority(), "h3:21");
    assert!(
        matches!(entry(&record, Scheme::Https), Some(ProxyEntry::Unusable(_))),
        "{:?}",
        entry(&record, Scheme::Https)
    );
    assert_eq!(rejected_texts(record.rejected()), ["https=h2:99999"]);
}

#[test]
fn windows_manual_keeps_the_record_even_when_nothing_else_parses() {
    let record = parse::windows_manual(ProxyConfigSource::Registry, "h:99999", "");
    assert!(!record.effective().is_direct());
    assert_eq!(rejected_texts(record.rejected()), ["h:99999"]);
}

#[test]
fn windows_manual_records_an_unrecognised_scheme_key() {
    let record =
        parse::windows_manual(ProxyConfigSource::Registry, "http=h1:8080;gopher=h2:70", "");
    assert_eq!(
        endpoint(&record, Scheme::Http).unwrap().authority(),
        "h1:8080"
    );
    assert_eq!(rejected_texts(record.rejected()), ["gopher=h2:70"]);
    assert_eq!(
        record.rejected()[0].kind(),
        RejectionKind::UnknownProxyScheme
    );
    assert_eq!(record.rejected()[0].source(), &RejectionSource::ProxyServer);

    let alone = parse::windows_manual(ProxyConfigSource::Registry, "htttp=h:8080", "");
    assert!(alone.effective().is_direct());
    assert_eq!(rejected_texts(alone.rejected()), ["htttp=h:8080"]);
}

#[test]
fn windows_manual_masks_credentials_in_the_rejected_token() {
    let record = parse::windows_manual(
        ProxyConfigSource::Registry,
        "http=alice:hunter2@h:99999",
        "",
    );
    let rejected = record.rejected();
    assert_eq!(rejected_texts(rejected), ["***@h:99999"]);
    assert!(!rejected[0].redacted_input().contains("hunter2"));
}

#[test]
fn windows_manual_is_equal_for_equal_input_including_the_rejected_token() {
    let a = parse::windows_manual(
        ProxyConfigSource::Registry,
        "http=h1:8080;https=h2:99999",
        "<local>",
    );
    let b = parse::windows_manual(
        ProxyConfigSource::Registry,
        "http=h1:8080;https=h2:99999",
        "<local>",
    );
    assert_eq!(a, b);

    let c = parse::windows_manual(
        ProxyConfigSource::Registry,
        "http=h1:8080;https=h2:abc",
        "<local>",
    );
    assert_ne!(a, c, "different rejected text must compare unequal");
}

#[test]
fn display_writes_the_scheme_also_when_the_input_named_none() {
    let bare = ProxyEndpoint::parse("proxy.corp:8080", 80).unwrap();
    assert_eq!(bare.to_string(), "http://proxy.corp:8080");

    let with_scheme = ProxyEndpoint::parse("socks5://proxy.corp:1080", 80).unwrap();
    assert_eq!(with_scheme.to_string(), "socks5://proxy.corp:1080");

    let from_registry = parse::proxy_server("socks=proxy.corp:1080");
    let endpoint = from_registry[&Scheme::Socks].endpoint().unwrap();
    assert_eq!(endpoint.to_string(), "socks4://proxy.corp:1080");

    let defaulted = ProxyEndpoint::parse("proxy.corp", 80).unwrap();
    assert_eq!(defaulted.to_string(), "http://proxy.corp:80");

    for input in ["alice:hunter2@proxy.corp:8080", "http://alice:hunter2@p:1"] {
        let rendered = ProxyEndpoint::parse(input, 80).unwrap().to_string();
        assert!(!rendered.contains("hunter2"), "{rendered}");
        assert!(!rendered.contains("alice"), "{rendered}");
    }
}

#[test]
fn a_dropped_socks_token_covers_a_scheme_whose_entry_is_empty() {
    let record = parse::windows_manual(ProxyConfigSource::Registry, "http=;socks=s:99999", "");
    assert_eq!(record.rejected()[0].affected_scheme(), Some(Scheme::All));
    assert!(
        matches!(entry(&record, Scheme::Http), Some(ProxyEntry::Unusable(_))),
        "{record:?}"
    );
}

#[test]
fn a_bare_ipv6_literal_ending_in_a_colon_is_a_host_not_an_empty_port() {
    let endpoint = ProxyEndpoint::parse("2001:db8::", 8080).unwrap();
    assert_eq!(endpoint.authority(), "[2001:db8::]:8080");

    for input in ["proxy.corp:", "[2001:db8::]:"] {
        assert!(ProxyEndpoint::parse(input, 80).is_err(), "{input}");
    }
}

#[test]
fn whitespace_around_an_address_is_not_part_of_it() {
    let padded = ProxyEndpoint::parse("  proxy.corp:8080\t", 80).unwrap();
    assert_eq!(padded.authority(), "proxy.corp:8080");

    assert!(ProxyEndpoint::parse("   ", 80).is_err());
}
