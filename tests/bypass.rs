use proxy_watch::{
    BypassRules, DomainName, Error, ExactHost, Glob, Host, HostPattern, ImplicitBypass,
    RejectedValue, RejectionKind, RejectionSource, Url, parse,
};

fn domain_name(written: &str) -> DomainName {
    match HostPattern::parse(written) {
        Ok(Some(HostPattern::Domain { suffix, .. })) => suffix,
        other => panic!("{written:?}: {other:?}"),
    }
}

fn glob(written: &str) -> Glob {
    match HostPattern::parse(written) {
        Ok(Some(HostPattern::Wildcard { pattern, .. })) => pattern,
        other => panic!("{written:?}: {other:?}"),
    }
}

fn rejected_texts(values: &[RejectedValue]) -> Vec<&str> {
    values.iter().map(RejectedValue::redacted_input).collect()
}

const GO_LIST: &str = "foobar.com, .barbaz.net, *.blobbar.org, 192.168.1.1, \
                       192.168.1.2:81, 192.168.1.3:80, 10.0.0.0/30, 2001:db8::52:0:1, \
                       [2001:db8::52:0:2]:81, [2001:db8::52:0:3]:80, 2002:db8:a::45/64";

const GO_CASES: &[(&str, bool)] = &[
    ("localhost", true),
    ("localhost:80", true),
    ("127.0.0.1", true),
    ("127.0.0.2", true),
    ("[::1]", true),
    ("[::2]", false),
    ("192.168.1.1", true),
    ("192.168.1.1:8080", true),
    ("192.168.1.2", false),
    ("192.168.1.2:80", false),
    ("192.168.1.2:81", true),
    ("192.168.1.3:80", true),
    ("192.168.1.3:81", false),
    ("192.168.1.4", false),
    ("10.0.0.2", true),
    ("10.0.0.3:443", true),
    ("10.0.0.4", false),
    ("[2001:db8::52:0:1]", true),
    ("[2001:db8::52:0:1]:8080", true),
    ("[2001:db8::52:0:2]", false),
    ("[2001:db8::52:0:2]:81", true),
    ("[2001:db8::52:0:3]:80", true),
    ("[2001:db8::52:0:3]:81", false),
    ("[2002:db8:a::123]", true),
    ("[fe80::424b:c8be:1643:a1b6]", false),
    ("foobar.com", true),
    ("foobar.com:8080", true),
    ("www.foobar.com", true),
    ("deep.www.foobar.com", true),
    ("foofoobar.com", false),
    ("barfoobar.com", false),
    ("barbaz.net", false),
    ("www.barbaz.net", true),
    ("blobbar.org", false),
    ("www.blobbar.org", true),
    ("google.com", false),
    ("", false),
];

#[test]
fn go_httpproxy_semantics() {
    let rules = parse::no_proxy(GO_LIST);
    for (authority, expected) in GO_CASES {
        assert_eq!(
            rules.matches_authority(authority),
            *expected,
            "bypass({authority:?}) with list {GO_LIST:?}"
        );
    }
}

#[test]
fn matching_is_case_insensitive() {
    let rules = parse::no_proxy("FooBar.COM, .BarBaz.net");
    assert!(rules.matches_authority("WWW.FOOBAR.COM"));
    assert!(rules.matches_authority("www.barbaz.NET"));
}

#[test]
fn a_parsed_rule_holds_its_name_normalized() {
    for (written, held) in [
        (".Example.COM", "example.com"),
        ("Example.COM", "example.com"),
        ("example.com.", "example.com"),
        ("B\u{fc}cher.example", "xn--bcher-kva.example"),
        ("\u{3002}example.com", "example.com"),
    ] {
        assert_eq!(domain_name(written).as_str(), held, "{written:?}");
    }
    assert_eq!(glob("W*.BlobBar.org").as_str(), "w*.blobbar.org");

    let suffix = domain_name(".Example.COM");
    assert_eq!(
        HostPattern::parse("Example.COM").unwrap(),
        Some(HostPattern::Domain {
            suffix: suffix.clone(),
            match_self: true,
            port: None,
        })
    );

    let mut rules = BypassRules::new();
    rules.patterns.push(HostPattern::Domain {
        suffix,
        match_self: true,
        port: None,
    });
    rules.patterns.push(HostPattern::Wildcard {
        pattern: glob("W*.BlobBar.org"),
        port: None,
    });
    rules.patterns.push(HostPattern::Exact {
        host: ExactHost::Name(domain_name("FooBar.com")),
        port: None,
    });

    assert!(rules.matches_authority("www.example.com"), "{rules:?}");
    assert!(rules.matches_authority("example.com"), "{rules:?}");
    assert!(rules.matches_authority("www.blobbar.org"), "{rules:?}");
    assert!(rules.matches_authority("foobar.com"), "{rules:?}");

    assert!(!rules.matches_authority("notexample.com"), "{rules:?}");
    assert!(!rules.matches_authority("blobbar.org"), "{rules:?}");
    assert!(!rules.matches_authority("foofoobar.com"), "{rules:?}");
}

#[test]
fn an_internationalised_entry_is_stored_as_punycode() {
    let rules = parse::no_proxy("日本.example, .Ünïcode.test, *.日本.example");
    assert!(rules.rejected.is_empty(), "{rules:?}");
    assert!(rules.matches_authority("日本.example"));
    assert!(rules.matches_authority("xn--wgv71a.example"));
    assert!(rules.matches_authority("www.日本.example"));
    assert!(rules.matches_authority("host.ünïcode.test"));
    assert!(!rules.matches_authority("ünïcode.test"), "leading dot");
    assert!(!rules.matches_authority("example.org"));

    for host in ["日本.example", "xn--wgv71a.example", "www.日本.example"] {
        assert!(
            rules.matches(&Host::Domain(host.to_owned()), None),
            "{host} via matches"
        );
    }
    assert!(!rules.matches(&Host::Domain("example.org".to_owned()), None));

    let mixed = parse::no_proxy("*日本*.example");
    assert!(mixed.patterns.is_empty(), "{mixed:?}");
    assert_eq!(mixed.rejected.len(), 1, "{mixed:?}");
}

#[test]
fn a_label_that_idna_maps_to_nothing_is_rejected_rather_than_dropped() {
    for entry in ["\u{ad}.example.com", "\u{ad}", "www.\u{ad}.example.com"] {
        let rules = parse::no_proxy(entry);
        assert!(rules.patterns.is_empty(), "{entry:?} {rules:?}");
        assert_eq!(rules.rejected.len(), 1, "{entry:?} {rules:?}");
        let rules = parse::proxy_override(entry);
        assert!(rules.patterns.is_empty(), "{entry:?} {rules:?}");
        assert_eq!(rules.rejected.len(), 1, "{entry:?} {rules:?}");
    }
}

#[test]
fn a_windows_entry_is_compared_in_its_punycode_form() {
    let rules = parse::proxy_override("bücher.test;*.münchen.test;ÜBER.test;ｅｘａｍｐｌｅ.test");
    assert!(rules.rejected.is_empty(), "{rules:?}");
    for destination in [
        "bücher.test",
        "xn--bcher-kva.test",
        "www.xn--mnchen-3ya.test",
        "www.münchen.test",
        "über.test",
        "example.test",
    ] {
        assert!(rules.matches_authority(destination), "{destination}");
    }
    assert!(!rules.matches_authority("buecher.test"));

    let rules = parse::proxy_override("example。test");
    assert!(rules.rejected.is_empty(), "{rules:?}");
    assert!(rules.matches_authority("example.test"));
}

#[test]
fn an_internationalised_label_of_digits_is_still_a_name() {
    let rules = parse::no_proxy("１２３.example");
    assert!(rules.rejected.is_empty(), "{rules:?}");
    assert!(rules.matches_authority("１２３.example"));
    assert!(rules.matches_authority("123.example"));
    assert!(!rules.matches_authority("124.example"));
    assert!(rules.matches(&Host::Domain("１２３.example".to_owned()), None));

    let bare = parse::no_proxy("１２３");
    assert!(bare.rejected.is_empty(), "{bare:?}");
    assert!(bare.matches_authority("１２３"));
    assert!(bare.matches_authority("0.0.0.123"), "{bare:?}");
}

#[test]
fn an_address_entry_is_stored_the_way_the_destination_side_spells_it() {
    let rules = parse::no_proxy("192.168.001.001, 010.0.0.1, 192.168.1");
    assert!(rules.rejected.is_empty(), "{rules:?}");
    assert!(rules.matches_authority("192.168.001.001"));
    assert!(rules.matches_authority("192.168.1.1"));
    assert!(rules.matches_authority("8.0.0.1"));
    assert!(!rules.matches_authority("10.0.0.1"));
    assert!(rules.matches_authority("192.168.0.1"));
    assert!(!rules.matches_authority("192.168.1.0"));

    let names = parse::no_proxy("corp.example");
    assert!(names.matches_authority("a.corp.example"));
    assert!(!names.matches_authority("corp.example.org"));

    let digits = parse::no_proxy("123");
    assert!(digits.matches_authority("123"));
    assert!(digits.matches_authority("0.0.0.123"));
    assert!(!digits.matches_authority("1.2.3.123"));
}

#[test]
fn star_disables_proxying_entirely() {
    let rules = parse::no_proxy("*");
    for authority in ["example.com", "1.2.3.4:80", "[2001:db8::1]:443", "intranet"] {
        assert!(rules.matches_authority(authority), "{authority}");
    }
}

#[test]
fn empty_list_reports_empty_and_bypasses_loopback() {
    let rules = parse::no_proxy("");
    assert!(rules.is_empty());
    assert!(rules.matches_authority("localhost"));
    assert!(rules.matches_authority("127.0.0.1"));
    assert!(!rules.matches_authority("example.com"));
}

#[test]
fn a_lone_no_loopback_token_is_not_an_empty_rule_set() {
    let rules = parse::proxy_override("<-loopback>");
    assert_eq!(rules.patterns, [HostPattern::SubtractImplicit]);
    assert!(!rules.bypass_loopback());
    assert!(!rules.is_empty());
    assert!(!rules.matches_authority("localhost"));
    assert!(parse::no_proxy("").matches_authority("localhost"));
}

#[test]
fn a_reversed_list_with_no_entries_is_not_empty() {
    let mut rules = parse::no_proxy("");
    rules.reversed_exceptions = true;
    assert!(!rules.is_empty());
    assert!(rules.matches_authority("example.net"));
}

#[test]
fn every_documented_rejection_reason_is_reachable() {
    for (entry, reason_names) in [
        ("user:pw@proxy.example", "credentials"),
        ("a.example b.example", "whitespace"),
        ("10.0.0/8", "not a valid CIDR block"),
        ("example.com:99999", "port"),
        ("[::1", "unbalanced"),
        ("*日本*.example", "non-ASCII"),
        ("https://bad.example.com", "scheme"),
        ("a#b.example.com", "'#'"),
        ("example.com..", "empty label"),
        (".10.0.0.1", "subdomain of an address"),
        ("example.123", "not a host name"),
    ] {
        let Err(Error::InvalidBypassPattern { reason, .. }) = HostPattern::parse(entry) else {
            panic!("{entry} should not parse");
        };
        assert!(reason.contains(reason_names), "{entry}: {reason}");
    }
    for entry in ["", ":8080", "*.", "."] {
        assert!(matches!(HostPattern::parse(entry), Ok(None)), "{entry}");
    }
}

#[test]
fn windows_local_token() {
    let rules = parse::proxy_override("<local>");
    assert!(rules.excludes_simple_hostnames());
    assert!(rules.matches_authority("intranet"));
    assert!(rules.matches_authority("build-server:8080"));
    assert!(!rules.matches_authority("intranet.corp.example"));
    assert!(!rules.matches_authority("10.0.0.1"));
    assert!(!rules.matches_authority("[fec0::1]"));
    assert!(!rules.matches_authority("[2001:db8::1]"));
}

#[test]
fn windows_no_loopback_token() {
    let default = parse::proxy_override("*.contoso.com");
    assert!(default.bypass_loopback());
    assert!(default.matches_authority("localhost"));
    assert!(default.matches_authority("127.0.0.1"));
    assert!(default.matches_authority("[::1]"));

    let disabled = parse::proxy_override("*.contoso.com;<-loopback>");
    assert!(!disabled.bypass_loopback());
    assert!(!disabled.matches_authority("localhost"));
    assert!(!disabled.matches_authority("127.0.0.1"));
    assert!(!disabled.matches_authority("[::1]"));
    assert!(disabled.matches_authority("www.contoso.com"));

    let subtract_last = parse::proxy_override("<local>;<-loopback>");
    assert!(!subtract_last.matches_authority("localhost"));
    assert!(!subtract_last.matches_authority("127.0.0.1"));

    let subtract_first = parse::proxy_override("<-loopback>;<local>");
    assert!(subtract_first.matches_authority("localhost"));
    assert!(!subtract_first.matches_authority("127.0.0.1"));
    assert!(subtract_last.matches_authority("intranet"));
    assert!(subtract_first.matches_authority("intranet"));

    let rules = parse::proxy_override("<LOCAL>;<-LoopBack>");
    assert!(rules.excludes_simple_hostnames());
    assert!(!rules.bypass_loopback());
}

#[test]
fn windows_style_wildcards() {
    let rules = parse::proxy_override("192.168.*;www.*.com;*.corp");
    assert!(rules.matches_authority("192.168.0.1"));
    assert!(!rules.matches_authority("192.169.0.1"));
    assert!(rules.matches_authority("www.example.com"));
    assert!(!rules.matches_authority("www.example.org"));
    assert!(rules.matches_authority("host.corp"));
    assert!(!rules.matches_authority("corp"));
}

#[test]
fn a_root_dot_on_a_glob_entry_is_shed_like_any_other() {
    let rules = parse::no_proxy("*.example.com.");
    assert!(rules.matches_authority("a.example.com"));
    assert!(rules.rejected.is_empty());
    assert_eq!(rules, parse::no_proxy("*.example.com"));
}

#[test]
fn a_leading_dot_on_a_glob_entry_is_a_rule_and_not_a_dead_one() {
    let rules = parse::no_proxy(".*.example.com");
    assert!(rules.matches_authority("a.b.example.com"));
    assert!(!rules.matches_authority("b.example.com"));
    assert!(rules.rejected.is_empty());

    assert!(parse::no_proxy("*.*.example.com").matches_authority("a.b.example.com"));
    let ported = parse::no_proxy(".*.example.com:8080");
    assert!(ported.matches_authority("a.b.example.com:8080"));
    assert!(!ported.matches_authority("a.b.example.com:80"));
}

#[test]
fn a_semicolon_separates_only_in_the_windows_dialect() {
    let semi = parse::no_proxy("a.example;b.example");
    assert_eq!(semi.patterns.len(), 1);
    assert!(!semi.matches_authority("a.example"));
    assert!(!semi.matches_authority("b.example"));
    assert!(semi.rejected.is_empty());

    let comma = parse::no_proxy("a.example,b.example");
    assert!(comma.matches_authority("a.example"));
    assert!(comma.matches_authority("b.example"));
    assert!(comma.rejected.is_empty());

    let windows = parse::proxy_override("a.example;b.example");
    assert!(windows.matches_authority("a.example"));
    assert!(windows.matches_authority("b.example"));
}

#[test]
fn malformed_entries_are_dropped_and_recorded_instead_of_failing_the_list() {
    for (input, echoed) in [
        ("example.com:abc", false),
        ("example.com:99999", true),
        ("[::1:80", false),
    ] {
        let rules = parse::no_proxy(input);
        assert!(rules.patterns.is_empty(), "{input:?}: {rules:?}");
        assert_eq!(rules.rejected.len(), 1, "{input:?}: {rules:?}");
        if echoed {
            assert_eq!(rules.rejected[0].redacted_input(), input, "{input:?}");
        } else {
            assert!(
                rules.rejected[0].redacted_input().contains("withheld"),
                "{input:?}: {rules:?}"
            );
        }
    }
}

#[test]
fn a_bracketed_entry_must_be_an_address_literal() {
    for accepted in [
        "[::1]",
        "[::1]:8080",
        "[2001:db8::1]",
        "[10.0.0.1]",
        "[010.0.0.1]",
        "[0x7f.0.0.1]",
        "[0xc0.0.2.1]",
    ] {
        let rules = parse::no_proxy(accepted);
        assert_eq!(rules.patterns.len(), 1, "{accepted:?}: {rules:?}");
        assert!(rules.rejected.is_empty(), "{accepted:?}: {rules:?}");
    }
    assert!(parse::no_proxy("[10.0.0.1]").matches_authority("10.0.0.1"));
    assert!(parse::no_proxy("[2001:db8::1]").matches_authority("[2001:db8::1]"));
    assert!(parse::no_proxy("[010.0.0.1]").matches_authority("8.0.0.1"));
    assert!(!parse::no_proxy("[010.0.0.1]").matches_authority("10.0.0.1"));
    assert!(parse::no_proxy("[0xc0.0.2.1]").matches_authority("192.0.2.1"));

    for rejected in [
        "[2001:db8::zz]",
        "[not-ip]",
        "[]",
        "[fe80::1%25eth0]",
        "[1.2.3.4.5]",
        "[256.0.0.1]",
    ] {
        let rules = parse::no_proxy(rejected);
        assert!(rules.patterns.is_empty(), "{rejected:?}: {rules:?}");
        assert_eq!(rules.rejected.len(), 1, "{rejected:?}: {rules:?}");
    }
}

#[test]
fn the_windows_bypass_list_separates_on_whitespace_as_well() {
    let rules = parse::proxy_override("*.contoso.com intranet\t10.1.2.3\r\n<local>");
    assert!(rules.matches_authority("www.contoso.com"));
    assert!(rules.matches_authority("intranet"));
    assert!(rules.matches_authority("10.1.2.3"));
    assert!(rules.excludes_simple_hostnames());
    assert!(rules.rejected.is_empty(), "{rules:?}");
    assert!(parse::proxy_override("a.example b.example;c.example").matches_authority("c.example"));

    let env = parse::no_proxy("a.example b.example");
    assert!(!env.matches_authority("a.example"));
    assert!(env.patterns.is_empty(), "{env:?}");
    assert_eq!(rejected_texts(&env.rejected), ["a.example b.example"]);
    assert_eq!(env.rejected[0].kind(), RejectionKind::InvalidBypassPattern);
    assert_eq!(env.rejected[0].source(), &RejectionSource::BypassList);
}

#[test]
fn a_slash_in_a_windows_entry_is_recorded_and_the_rest_of_the_list_stays() {
    let rules = parse::proxy_override("10.0.0.0/8");
    assert!(!rules.matches_authority("10.1.2.3"), "{rules:?}");
    assert!(rules.patterns.is_empty(), "{rules:?}");
    assert_eq!(rejected_texts(&rules.rejected), ["10.0.0.0/8"]);
    assert_eq!(
        rules.rejected[0].kind(),
        RejectionKind::InvalidBypassPattern
    );
    assert_eq!(rules.rejected[0].source(), &RejectionSource::BypassList);

    for entry in [
        "10.0.0/8",
        "some/thing",
        "https://contoso.com",
        "contoso.com/",
    ] {
        let one = parse::proxy_override(entry);
        assert!(one.patterns.is_empty(), "{entry:?}: {one:?}");
        assert_eq!(one.rejected.len(), 1, "{entry:?}: {one:?}");
    }

    assert!(parse::proxy_override("10.*").matches_authority("10.1.2.3"));

    assert!(parse::no_proxy("10.0.0.0/8").matches_authority("10.1.2.3"));

    let mixed = parse::proxy_override("contoso.com;10.0.0.0/8");
    assert!(mixed.matches_authority("contoso.com"), "{mixed:?}");
    assert_eq!(mixed.rejected.len(), 1, "{mixed:?}");
}

#[test]
fn a_leading_dot_is_not_a_windows_suffix() {
    let rules = parse::proxy_override(".contoso.com");
    assert!(!rules.matches_authority("api.contoso.com"), "{rules:?}");
    assert!(rules.patterns.is_empty(), "{rules:?}");
    assert_eq!(rejected_texts(&rules.rejected), [".contoso.com"]);
    assert_eq!(
        rules.rejected[0].kind(),
        RejectionKind::InvalidBypassPattern
    );
    assert_eq!(rules.rejected[0].source(), &RejectionSource::BypassList);

    assert!(parse::proxy_override("*.contoso.com").matches_authority("api.contoso.com"));

    for entry in [".", ".."] {
        let one = parse::proxy_override(entry);
        assert!(one.patterns.is_empty(), "{entry:?}: {one:?}");
        assert!(one.rejected.is_empty(), "{entry:?}: {one:?}");
    }

    assert!(parse::no_proxy(".contoso.com").matches_authority("api.contoso.com"));

    let mixed = parse::proxy_override("contoso.com;.fabrikam.com");
    assert!(mixed.matches_authority("contoso.com"), "{mixed:?}");
    assert_eq!(mixed.rejected.len(), 1, "{mixed:?}");
}

#[test]
fn a_non_decimal_ipv4_entry_is_refused_in_a_windows_list() {
    for entry in [
        "012.1.2.3",
        "0xa.1.2.3",
        "10.66051",
        "10.1.2.03",
        "010.0.0.1",
        "192.168.1",
        "123",
    ] {
        let one = parse::proxy_override(entry);
        assert!(one.patterns.is_empty(), "{entry:?}: {one:?}");
        assert_eq!(rejected_texts(&one.rejected), [entry]);
        assert_eq!(one.rejected[0].kind(), RejectionKind::InvalidBypassPattern);
    }
    let refused = parse::proxy_override("012.1.2.3");
    assert!(!refused.matches_authority("10.1.2.3"), "{refused:?}");
    assert!(!refused.matches_url(&Url::parse("http://10.1.2.3/").unwrap()));

    let decimal = parse::proxy_override("10.1.2.3");
    assert!(decimal.rejected.is_empty(), "{decimal:?}");
    assert!(decimal.matches_authority("10.1.2.3"));
    assert!(!decimal.matches_authority("10.1.2.4"));
    let glob = parse::proxy_override("10.*");
    assert!(glob.rejected.is_empty(), "{glob:?}");
    assert!(glob.matches_authority("10.1.2.3"));

    let mixed = parse::proxy_override("012.1.2.3;10.1.2.4");
    assert!(mixed.matches_authority("10.1.2.4"), "{mixed:?}");
    assert_eq!(mixed.rejected.len(), 1, "{mixed:?}");

    assert!(parse::no_proxy("012.1.2.3").matches_authority("10.1.2.3"));

    for destination in ["012.1.2.3", "0xa.1.2.3", "10.66051", "10.1.2.03"] {
        assert!(decimal.matches_authority(destination), "{destination}");
    }
    assert!(glob.matches_authority("012.1.2.3"));
}

#[test]
fn a_non_decimal_cidr_address_is_folded_in_no_proxy() {
    for (entry, inside, outside) in [
        ("012.1.2.0/24", "10.1.2.5", "12.1.2.5"),
        ("0xa.1.2.0/24", "10.1.2.5", "12.1.2.5"),
        ("010.1.2.0/24", "8.1.2.5", "10.1.2.5"),
    ] {
        let rules = parse::no_proxy(entry);
        assert!(rules.rejected.is_empty(), "{entry}: {rules:?}");
        assert!(rules.matches_authority(inside), "{entry} on {inside}");
        assert!(!rules.matches_authority(outside), "{entry} on {outside}");
    }
    assert_eq!(
        rejected_texts(&parse::no_proxy("192.168.1/24").rejected),
        ["192.168.1/24"]
    );
    assert_eq!(
        rejected_texts(&parse::no_proxy("1.2.3./24").rejected),
        ["1.2.3./24"]
    );
    let encoded = parse::no_proxy("%31%30.1.2.0/24");
    let [text] = rejected_texts(&encoded.rejected).try_into().unwrap();
    assert!(text.contains("withheld"), "{text}");
}

#[test]
fn a_bad_element_leaves_the_rest_of_the_list_active() {
    let list = "good.example.com,https://bad.example.com,[fe80::]/10,also-good.example.com";
    let rules = parse::no_proxy(list);

    assert!(rules.matches_authority("good.example.com"));
    assert!(rules.matches_authority("also-good.example.com"));
    assert_eq!(
        rules.patterns.len(),
        2,
        "only the two good entries should have parsed: {:?}",
        rules.patterns
    );
    assert_eq!(
        rejected_texts(&rules.rejected),
        ["https://bad.example.com", "[fe80::]/10"]
    );
}

#[test]
fn a_credential_bearing_entry_is_rejected_without_leaking_the_password() {
    const SECRET: &str = "hunter2";
    let entry = format!("alice:{SECRET}@proxy.example");

    let error = HostPattern::parse(&entry)
        .expect_err("an '@'-bearing entry must be rejected, not silently misparsed");

    let display = error.to_string();
    let debug = format!("{error:?}");
    assert!(!display.contains(SECRET), "{display}");
    assert!(!debug.contains(SECRET), "{debug}");

    match &error {
        Error::InvalidBypassPattern { input, reason } => {
            assert!(!input.contains(SECRET), "input: {input}");
            assert!(!reason.contains(SECRET), "reason: {reason}");
            assert!(
                reason.contains('@'),
                "reason should still name the shape: {reason}"
            );
        }
        other => panic!("expected InvalidBypassPattern, got {other:?}"),
    }
}

#[test]
fn no_proxy_drops_a_credential_bearing_entry_without_leaking_the_password() {
    const SECRET: &str = "hunter2";
    let list = format!("good.example.com,alice:{SECRET}@proxy.example,also-good.example.com");
    let rules = parse::no_proxy(&list);

    assert!(rules.matches_authority("good.example.com"));
    assert!(rules.matches_authority("also-good.example.com"));
    assert_eq!(rules.patterns.len(), 2, "{:?}", rules.patterns);
    assert_eq!(rules.rejected.len(), 1, "{:?}", rules.rejected);
    assert!(
        !rules.rejected[0].redacted_input().contains(SECRET),
        "{}",
        rules.rejected[0].redacted_input()
    );
}

#[test]
fn a_slash_entry_that_is_not_a_valid_cidr_is_rejected_rather_than_read_as_a_domain() {
    for input in ["10.0.0/8", "10.0.0.0/33", "not-a-network/8"] {
        let rules = parse::no_proxy(input);
        assert!(
            rules.patterns.is_empty(),
            "{input:?} must not become a pattern: {:?}",
            rules.patterns
        );
        assert_eq!(rejected_texts(&rules.rejected), [input], "{input:?}");
    }

    let rules = parse::no_proxy("10.0.0/8");
    assert!(!rules.matches_authority("10.1.2.3"));
    assert!(!rules.matches_authority("10.0.0/8"));
}

#[test]
fn a_character_no_host_can_hold_is_refused_rather_than_left_as_a_dead_rule() {
    for bad in [
        '#', '%', '<', '>', '?', '[', '\\', ']', '^', '|', '\u{1}', '\u{7f}',
    ] {
        let entry = format!("a{bad}b.example.com");
        let Err(Error::InvalidBypassPattern { .. }) = HostPattern::parse(&entry) else {
            panic!("{entry:?} must be refused");
        };

        let rules = parse::no_proxy(&format!("good.example.com,{entry}"));
        assert!(rules.matches_authority("good.example.com"), "{entry:?}");
        assert_eq!(rules.rejected.len(), 1, "{entry:?}: {:?}", rules.rejected);
    }

    let rules = parse::no_proxy("192.168.*");
    assert!(rules.matches_authority("192.168.0.1"));
    assert!(rules.rejected.is_empty());
}

#[test]
fn an_empty_label_is_refused_rather_than_left_as_a_dead_rule() {
    for entry in [
        "example.com..",
        "..example.com",
        "a..b.example.com",
        "*.example.com..",
        ".example.com..",
        "example.com..:8080",
    ] {
        assert!(
            HostPattern::parse(entry).is_err(),
            "{entry:?} must be refused"
        );
    }

    for entry in ["example.com.", ".example.com", "*.example.com"] {
        assert!(
            matches!(HostPattern::parse(entry), Ok(Some(_))),
            "{entry:?}"
        );
    }
    for entry in [".", "..", "*."] {
        assert!(matches!(HostPattern::parse(entry), Ok(None)), "{entry:?}");
    }

    let rules = parse::no_proxy("good.example.com,example.com..");
    assert!(rules.matches_authority("good.example.com"));
    assert_eq!(rejected_texts(&rules.rejected), ["example.com.."]);
}

#[test]
fn a_pattern_no_destination_could_match_is_refused() {
    for entry in [
        ".10.0.0.1",
        "*.10.0.0.1",
        ".192.168.001.001",
        ".0x0a.0.0.1",
        ".2001:db8::1",
        "*.2001:db8::1",
        ".10.0.0.1:8080",
        "example.123",
        "example.0x1",
        ".example.123",
        "*.example.123",
        ".*.10.0.0.1",
        "*.*.10.0.0.1",
        ".*.0x0a.0.0.1",
        ".*.example.123",
        "*192.168.001.001",
        "10.*.256",
        "*0.010.1",
    ] {
        assert!(
            HostPattern::parse(entry).is_err(),
            "{entry:?} must be refused"
        );
    }

    for entry in [
        "10.0.0.1",
        "192.168.001.001",
        "*10.0.0.1",
        "123",
        "192.168.001.*",
        "*0.10.1",
    ] {
        assert!(
            matches!(HostPattern::parse(entry), Ok(Some(_))),
            "{entry:?}"
        );
    }
    assert!(parse::no_proxy("*10.0.0.1").matches_authority("10.0.0.1"));
    assert!(parse::no_proxy("192.168.001.*").matches_authority("192.168.001.example"));

    for entry in [".*.example", ".a*b.example", ".*"] {
        assert!(
            matches!(HostPattern::parse(entry), Ok(Some(_))),
            "{entry:?}"
        );
    }
    assert!(parse::no_proxy(".*.example").matches_authority("www.corp.example"));

    let rules = parse::no_proxy("good.example.com,.10.0.0.1,example.123");
    assert!(rules.matches_authority("good.example.com"));
    assert_eq!(
        rejected_texts(&rules.rejected),
        [".10.0.0.1", "example.123"]
    );
}

#[test]
fn a_glob_body_the_leading_octets_can_satisfy_is_kept() {
    for entry in [".*.1", "*.*.1", ".*.0.1", ".*.*.1", "*.*.*.1"] {
        assert!(
            matches!(HostPattern::parse(entry), Ok(Some(_))),
            "{entry:?} must be kept"
        );
    }
    assert!(parse::no_proxy("*.*.*.1").matches_authority("10.0.0.1"));
    assert!(parse::no_proxy(".*.1").matches_authority("10.0.0.1"));
    assert!(parse::no_proxy(".*.0.1").matches_authority("192.168.0.1"));
    assert!(!parse::no_proxy(".*.1").matches_authority("10.0.0.2"));

    for entry in [".*.0.0.1", ".*.f.1"] {
        assert!(
            HostPattern::parse(entry).is_err(),
            "{entry:?} must be refused"
        );
    }

    assert!(HostPattern::parse(".256.1").is_err());
}

#[test]
fn a_refused_numeric_tail_is_only_unreachable_for_a_special_scheme() {
    let rules = parse::no_proxy(".example.123");
    assert_eq!(rejected_texts(&rules.rejected), [".example.123"]);
    assert!(rules.patterns.is_empty());

    assert!(Url::parse("http://a.example.123/").is_err());
    let url = Url::parse("custom://a.example.123/").expect("an opaque host is not IPv4-parsed");
    assert_eq!(url.host_str(), Some("a.example.123"));
}

#[test]
fn an_address_in_an_opaque_host_is_matched_as_an_address() {
    let url = Url::parse("redis://10.1.2.3:6379/").unwrap();
    assert_eq!(url.host(), Some(Host::Domain("10.1.2.3")));
    assert!(parse::no_proxy("10.0.0.0/8").matches_url(&url));
    assert!(parse::no_proxy("10.1.2.3").matches_url(&url));

    let loopback = Url::parse("redis://127.0.0.1:6379/").unwrap();
    assert!(parse::no_proxy("").matches_url(&loopback));

    let shorthand = Url::parse("redis://127.1/").unwrap();
    assert!(!parse::no_proxy("127.0.0.0/8").matches_url(&shorthand));
}

#[test]
fn a_broken_unbracketed_ipv6_is_refused_with_a_reason_that_covers_it() {
    for entry in ["2001:db8:1", ".2001:db8:1", "*.2001:db8:1"] {
        let Err(error) = HostPattern::parse(entry) else {
            panic!("{entry:?} must be refused");
        };
        let Error::InvalidBypassPattern { input, .. } = &error else {
            panic!("{entry:?}: {error:?}");
        };
        assert!(
            !input.contains("db8"),
            "a colon-bearing entry is withheld: {input}"
        );
    }
}

#[test]
fn a_unicode_space_inside_a_windows_entry_is_recorded_not_dropped() {
    for space in ['\u{00A0}', '\u{3000}', '\u{000B}'] {
        let spec = format!("a.example{space}b.example;ok.example");
        let rules = parse::proxy_override(&spec);
        assert_eq!(
            rejected_texts(&rules.rejected),
            [format!("a.example{space}b.example")],
            "for {space:?}"
        );
        assert!(rules.matches_authority("ok.example"), "for {space:?}");
    }

    let rules = parse::proxy_override("a.example b.example\tc.example");
    assert!(rules.rejected.is_empty(), "{:?}", rules.rejected);
    assert!(rules.matches_authority("c.example"));
}

#[test]
fn a_unicode_space_at_a_windows_entry_edge_is_recorded_not_trimmed() {
    for space in ['\u{00A0}', '\u{3000}'] {
        for entry in [format!("example.com{space}"), format!("{space}example.com")] {
            let rules = parse::proxy_override(&format!("ok.example;{entry}"));
            assert_eq!(
                rejected_texts(&rules.rejected),
                [entry.as_str()],
                "{entry:?}"
            );
            assert!(!rules.matches_authority("example.com"), "{entry:?}");
            assert!(rules.matches_authority("ok.example"), "{entry:?}");
        }
    }
}

#[test]
fn a_scheme_prefixed_entry_is_refused_as_one_and_not_as_a_broken_cidr() {
    for input in [
        "https://bad.example.com",
        "http://intranet",
        "https://10.0.0.0/8",
    ] {
        let Err(Error::InvalidBypassPattern { .. }) = HostPattern::parse(input) else {
            panic!("{input:?} must be refused");
        };
    }

    let rules = parse::no_proxy("good.example.com,https://bad.example.com");
    assert!(rules.matches_authority("good.example.com"));
    assert!(!rules.matches_authority("bad.example.com"));
    assert_eq!(rejected_texts(&rules.rejected), ["https://bad.example.com"]);
}

#[test]
fn a_rejected_entry_in_a_reversed_list_stops_unlisted_destinations_going_direct() {
    let mut rules = parse::no_proxy(".corp.example, 10.0.0/8");
    rules.reversed_exceptions = true;
    assert_eq!(rejected_texts(&rules.rejected), ["10.0.0/8"]);

    assert!(!rules.matches_authority("10.1.2.3"));
    assert!(!rules.matches_authority("example.net"));
    assert!(!rules.matches_authority("api.corp.example"));
    assert!(rules.matches_authority("localhost"));
    assert!(rules.matches_authority("127.0.0.2"));
}

#[test]
fn a_clean_reversed_list_still_sends_unlisted_destinations_direct() {
    let mut rules = parse::no_proxy(".corp.example");
    rules.reversed_exceptions = true;
    assert!(rules.rejected.is_empty());
    assert!(rules.matches_authority("example.net"));
    assert!(!rules.matches_authority("api.corp.example"));

    let rules = parse::no_proxy(".corp.example, 10.0.0/8");
    assert!(!rules.rejected.is_empty());
    assert!(rules.matches_authority("api.corp.example"));
    assert!(!rules.matches_authority("example.net"));
}

#[test]
fn a_reversed_list_of_nothing_but_a_rejected_entry_proxies_everything_reachable() {
    let mut rules = parse::no_proxy("10.0.0/8");
    rules.reversed_exceptions = true;
    assert!(rules.patterns.is_empty());
    assert!(!rules.rejected.is_empty());

    assert!(!rules.matches_authority("example.net"));
    assert!(!rules.matches_authority("10.1.2.3"));
    assert!(rules.matches_authority("localhost"));
}

#[test]
fn an_authority_that_does_not_parse_never_bypasses() {
    const PAIRS: &[(&str, &str)] = &[
        ("[::1", "[::1]"),
        ("[::1]x", "[::1]"),
        ("[127.0.0.1]", "127.0.0.1"),
        ("127.0.0.1:99999", "127.0.0.1:9999"),
        ("127.0.0.1:abc", "127.0.0.1:80"),
        ("127.0.0.1:+80", "127.0.0.1:80"),
        ("127.0.0.1:-80", "127.0.0.1:80"),
        ("", "localhost"),
    ];

    let plain = parse::no_proxy("localhost");
    let mut reversed = parse::no_proxy(".corp.example");
    reversed.reversed_exceptions = true;
    assert!(reversed.rejected.is_empty());

    for (malformed, twin) in PAIRS {
        for (mode, rules) in [("plain", &plain), ("reversed", &reversed)] {
            assert!(
                rules.matches_authority(twin),
                "{mode}: {twin:?} must bypass, or the case it is paired with proves nothing"
            );
            assert!(
                !rules.matches_authority(malformed),
                "{mode}: {malformed:?} cannot be read and so must not be reported as bypassed"
            );
        }
    }
}

#[test]
fn rejected_entries_do_not_break_partialeq_between_equal_inputs() {
    let list = "good.example.com,https://bad.example.com,also-good.example.com";

    let a = parse::no_proxy(list);
    let b = parse::no_proxy(list);
    assert!(!a.rejected.is_empty());
    assert_eq!(a, b, "identical input must still compare equal");

    let c = parse::no_proxy("good.example.com,https://other.example.com,also-good.example.com");
    assert_ne!(a, c);

    let server = "http=h:8080";
    let config = || {
        proxy_watch::ProxyConfig::from_records(vec![parse::windows_manual(
            proxy_watch::ProxyConfigSource::Registry,
            server,
            list,
        )])
    };
    let (x, y) = (config(), config());
    let manual = x.effective().manual().expect("static proxies");
    assert!(!manual.bypass.rejected.is_empty());
    assert_eq!(x, y);
}

#[test]
fn ignores_entries_without_a_host() {
    let rules = parse::no_proxy(":80, ., example.com");
    assert_eq!(rules.patterns.len(), 1);
    assert!(rules.matches_authority("example.com"));
    assert!(rules.rejected.is_empty());
}

#[test]
fn an_ipv4_mapped_destination_matches_the_address_it_maps() {
    let rules = parse::no_proxy("10.0.0.0/8, 192.0.2.7");
    assert!(rules.matches_authority("[::ffff:10.1.2.3]"), "cidr");
    assert!(rules.matches_authority("[::ffff:192.0.2.7]"), "exact");
    assert!(!rules.matches_authority("[::ffff:192.0.2.8]"), "over-match");
    let mapped_rule = parse::no_proxy("[::ffff:192.0.2.7]");
    assert!(mapped_rule.matches_authority("192.0.2.7"));
    assert!(!mapped_rule.matches_authority("192.0.2.8"));
}

#[test]
fn an_ipv4_mapped_cidr_rule_matches_the_block_it_maps() {
    let rules = parse::no_proxy("::ffff:10.0.0.0/104");
    assert!(rules.matches_authority("10.0.0.1"), "plain destination");
    assert!(
        rules.matches_authority("[::ffff:10.0.0.1]"),
        "mapped destination"
    );
    assert!(!rules.matches_authority("11.0.0.1"), "over-match");
    assert!(rules.rejected.is_empty(), "{:?}", rules.rejected);

    let whole = parse::no_proxy("::ffff:0.0.0.0/96");
    assert!(whole.matches_authority("10.0.0.1"), "boundary, plain");
    assert!(
        whole.matches_authority("[::ffff:203.0.113.9]"),
        "boundary, mapped"
    );

    let wide = parse::no_proxy("::ffff:10.0.0.0/80");
    assert!(!wide.matches_authority("10.0.0.1"));
    assert!(wide.matches_authority("[::ffff:10.0.0.1]"));
    let one_short = parse::no_proxy("::ffff:0.0.0.0/95");
    assert!(!one_short.matches_authority("10.0.0.1"));
    assert!(one_short.matches_authority("[::ffff:10.0.0.1]"));
    let all_v6 = parse::no_proxy("::/0");
    assert!(!all_v6.matches_authority("10.0.0.1"));
    assert!(all_v6.matches_authority("[::ffff:10.0.0.1]"));
}

#[test]
fn the_implicit_set_stops_short_of_every_other_kind_of_internal_address() {
    let rules = parse::no_proxy("");
    for authority in [
        "10.0.0.1",
        "100.64.0.1",
        "0.0.0.0",
        "192.0.0.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "192.88.99.1",
        "198.18.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "224.0.0.1",
        "[fd00::1]",
        "printer.local",
    ] {
        assert!(!rules.matches_authority(authority), "{authority}");
    }
}

#[test]
fn trailing_dots_on_the_destination_do_not_defeat_a_match() {
    let subdomain_only = parse::no_proxy(".corp.example");
    assert!(subdomain_only.matches_authority("www.corp.example."));
    assert!(!subdomain_only.matches_authority("corp.example"));
    assert!(!subdomain_only.matches_authority("corp.example."));

    let bare_domain = parse::no_proxy("corp.example");
    assert!(bare_domain.matches_authority("corp.example."));
    assert!(bare_domain.matches_authority("corp.example"));

    let wildcard = parse::no_proxy("w*.corp.example");
    assert!(wildcard.matches_authority("www.corp.example."));
    assert!(wildcard.matches_authority("www.corp.example"));
    assert!(!wildcard.matches_authority("api.corp.example."));

    let exact = parse::proxy_override("corp.example");
    assert_eq!(
        exact.patterns,
        vec![HostPattern::Exact {
            host: ExactHost::Name(domain_name("corp.example")),
            port: None,
        }]
    );
}

#[test]
fn a_store_list_compares_a_trailing_dot_as_written() {
    let windows = parse::proxy_override("corp.example;*.corp.example;w*.corp.example");
    for destination in ["corp.example.", "api.corp.example.", "www.corp.example."] {
        assert!(!windows.matches_authority(destination), "{destination}");
    }
    assert!(windows.matches_authority("corp.example"));
    assert!(windows.matches_authority("api.corp.example"));

    let under_loopback = parse::proxy_override("<-loopback>;localhost");
    assert!(under_loopback.matches_authority("localhost"));
    assert!(!under_loopback.matches_authority("localhost."));

    assert!(parse::no_proxy("corp.example").matches_authority("corp.example."));

    let dotted = parse::proxy_override("corp.example.;*.other.example.;intra");
    assert!(!dotted.matches_authority("corp.example"));
    assert!(!dotted.matches_authority("api.other.example"));
    assert!(dotted.matches_authority("intra"));
    assert_eq!(dotted.rejected.len(), 2, "{:?}", dotted.rejected);

    let address = parse::proxy_override("10.0.0.1;10.1.0.0/16");
    assert!(address.matches_authority("10.0.0.1"));
    assert!(!address.matches_authority("[::ffff:10.0.0.1]"));
}

#[test]
fn a_windows_entry_with_an_empty_port_is_recorded_rather_than_stored() {
    let rules =
        parse::proxy_override("example.test:;10.0.0.1:;[2001:db8::1]:;corp.example:8080;intra");
    for destination in [
        "example.test",
        "example.test:8080",
        "10.0.0.1",
        "[2001:db8::1]",
    ] {
        assert!(!rules.matches_authority(destination), "{destination}");
    }
    assert!(rules.matches_authority("corp.example:8080"));
    assert!(rules.matches_authority("intra"));
    assert_eq!(rules.rejected.len(), 3, "{:?}", rules.rejected);

    let suffix = parse::no_proxy("example.test:");
    assert!(suffix.matches_authority("example.test:8080"));
    assert!(suffix.rejected.is_empty(), "{:?}", suffix.rejected);
}

#[test]
fn an_ideographic_full_stop_is_checked_as_the_dot_it_becomes() {
    for dot in ['\u{3002}', '\u{ff0e}', '\u{ff61}'] {
        let windows = parse::proxy_override(&format!("{dot}corp.example;corp.example{dot};intra"));
        assert!(!windows.matches_authority("api.corp.example"), "{dot}");
        assert!(!windows.matches_authority("corp.example"), "{dot}");
        assert!(windows.matches_authority("intra"));
        assert_eq!(windows.rejected.len(), 2, "{dot} {:?}", windows.rejected);

        let suffix = parse::no_proxy(&format!("corp.example{dot}"));
        assert!(suffix.matches_authority("corp.example"), "{dot}");
    }
}

#[test]
fn a_trailing_dot_still_counts_as_a_dot_for_local() {
    let rules = parse::no_proxy("<local>");
    assert!(rules.matches_authority("intranet"));
    assert!(!rules.matches_authority("intranet."));

    let mut switch = BypassRules::new();
    switch.exclude_simple_hostnames = true;
    assert!(switch.matches_authority("intranet"));
    assert!(!switch.matches_authority("intranet."));
}

#[test]
fn the_cfnetwork_implicit_set_is_three_destinations() {
    let mut rules = BypassRules::new();
    rules.implicit = ImplicitBypass::CfNetwork;
    for (destination, direct) in [
        ("localhost", true),
        ("LOCALHOST", true),
        ("127.0.0.1", true),
        ("[::1]", true),
        ("localhost.", false),
        ("loopback", false),
        ("app.localhost", false),
        ("127.0.0.2", false),
        ("[::ffff:127.0.0.1]", false),
        ("169.254.169.254", false),
        ("[fe80::1]", false),
    ] {
        assert_eq!(
            rules.matches_authority(destination),
            direct,
            "{destination}"
        );
    }
}

#[test]
fn no_loopback_only_subtracts_from_the_entries_written_before_it() {
    let subtract_last = parse::proxy_override("127.0.0.1;<-loopback>");
    assert!(!subtract_last.matches_authority("127.0.0.1"));

    let subtract_first = parse::proxy_override("<-loopback>;127.0.0.1");
    assert!(subtract_first.matches_authority("127.0.0.1"));
    assert!(!subtract_first.matches_authority("localhost"));
    assert!(!subtract_first.matches_authority("169.254.169.254"));

    assert!(!parse::no_proxy("localhost,<-loopback>").matches_authority("localhost"));
    assert!(parse::no_proxy("<-loopback>,localhost").matches_authority("localhost"));

    for spec in ["www.example.com,<-loopback>", "<-loopback>,www.example.com"] {
        assert!(
            parse::no_proxy(spec).matches_authority("www.example.com"),
            "{spec}"
        );
    }

    let readded = parse::no_proxy("localhost,<-loopback>,localhost");
    assert_eq!(readded.patterns.len(), 3);
    assert!(readded.matches_authority("localhost"));
    assert!(!readded.matches_authority("127.0.0.1"));
}

#[test]
fn a_host_with_no_text_never_bypasses() {
    let nothing = Host::Domain(String::new());

    for spec in ["*", "", "localhost", ".example.com"] {
        assert!(!parse::no_proxy(spec).matches(&nothing, None), "{spec}");

        let mut reversed = parse::no_proxy(spec);
        reversed.reversed_exceptions = true;
        assert!(!reversed.matches(&nothing, None), "{spec} reversed");
    }

    assert!(parse::no_proxy("*").matches_authority("example.org"));
    let mut reversed_empty = parse::no_proxy("");
    reversed_empty.reversed_exceptions = true;
    assert!(reversed_empty.matches_authority("example.org"));
}

#[test]
fn an_authority_with_a_space_before_its_port_does_not_bypass() {
    let rules = parse::no_proxy("example.com");
    assert!(rules.matches_authority(" example.com:80 "));
    assert!(!rules.matches_authority("example.com :80"));
}

#[test]
fn no_loopback_still_wins_against_the_simple_hostname_switch() {
    let mut rules = parse::proxy_override("<-loopback>");
    rules.exclude_simple_hostnames = true;

    assert!(!rules.matches_authority("localhost"));
    assert!(!rules.matches_authority("loopback"));

    assert!(rules.matches_authority("intranet"));

    let mut switch_only = BypassRules::new();
    switch_only.exclude_simple_hostnames = true;
    assert!(switch_only.matches_authority("localhost"));
    assert!(!parse::proxy_override("<-loopback>").matches_authority("localhost"));
}

#[test]
fn no_loopback_in_a_reversed_list_leaves_loopback_to_the_unnamed_reading() {
    let mut rules = parse::no_proxy("<-loopback>,intranet.corp");
    rules.reversed_exceptions = true;

    assert!(!rules.matches_authority("intranet.corp"));
    assert!(rules.matches_authority("www.example.com"));
    assert!(rules.matches_authority("127.0.0.1"));

    let mut with_rejected = parse::no_proxy("<-loopback>,intranet.corp,a..b");
    with_rejected.reversed_exceptions = true;
    assert!(!with_rejected.rejected.is_empty());
    assert!(!with_rejected.matches_authority("127.0.0.1"));
}

#[test]
fn the_switch_and_the_pattern_spelling_of_local_diverge_once_a_list_is_reversed() {
    let mut as_pattern = parse::no_proxy("<local>");
    as_pattern.reversed_exceptions = true;

    let mut as_switch = proxy_watch::BypassRules::new();
    as_switch.exclude_simple_hostnames = true;
    as_switch.reversed_exceptions = true;

    assert!(as_pattern.excludes_simple_hostnames());
    assert!(as_switch.excludes_simple_hostnames());

    assert!(!as_pattern.matches_authority("intranet"));
    assert!(as_switch.matches_authority("intranet"));

    assert!(as_pattern.matches_authority("www.example.com"));
    assert!(as_switch.matches_authority("www.example.com"));

    let mut unreversed_switch = proxy_watch::BypassRules::new();
    unreversed_switch.exclude_simple_hostnames = true;
    assert!(parse::no_proxy("<local>").matches_authority("intranet"));
    assert!(unreversed_switch.matches_authority("intranet"));
}

#[test]
fn both_bypass_list_dialects_read_the_wininet_tokens() {
    for spec in ["<local>,<-loopback>", "<LOCAL>,<-LoopBack>"] {
        let from_env = parse::no_proxy(spec);
        let from_registry = parse::proxy_override(spec);
        assert_eq!(from_env.patterns, from_registry.patterns, "{spec}");
        assert!(from_env.excludes_simple_hostnames(), "{spec}");
        assert!(!from_env.bypass_loopback(), "{spec}");
        assert!(from_env.matches_authority("intranet"), "{spec}");
        assert!(!from_env.matches_authority("www.example.com"), "{spec}");
        assert!(!from_env.matches_authority("localhost"), "{spec}");
        assert!(!from_env.matches_authority("127.0.0.1"), "{spec}");
    }
}

#[test]
fn a_bare_name_in_a_windows_list_is_the_one_host() {
    let windows = parse::proxy_override("contoso.com");
    assert!(windows.matches_authority("contoso.com"));
    assert!(!windows.matches_authority("api.contoso.com"));
    assert!(!windows.matches_authority("xcontoso.com"));
    assert!(!windows.matches_authority("other.example"));

    let env = parse::no_proxy("contoso.com");
    assert!(env.matches_authority("contoso.com"));
    assert!(env.matches_authority("api.contoso.com"));

    let glob = parse::proxy_override("*.contoso.com");
    assert!(glob.matches_authority("api.contoso.com"));
    assert!(glob.matches_authority("a.b.contoso.com"));
    assert!(!glob.matches_authority("contoso.com"));

    let ported = parse::proxy_override("contoso.com:80");
    assert!(ported.matches_authority("contoso.com:80"));
    assert!(!ported.matches_authority("contoso.com:81"));
    assert!(parse::proxy_override("10.0.0.1").matches_authority("10.0.0.1"));
}

#[test]
fn wininet_implicit_bypass_is_the_measured_six() {
    let rows: &[(&str, [bool; 4])] = &[
        ("localhost", [true, false, true, false]),
        ("LOCALHOST", [true, false, true, false]),
        ("loopback", [true, false, false, false]),
        ("127.0.0.1", [true, false, false, false]),
        ("[::1]", [true, false, false, false]),
        ("169.254.169.254", [true, false, false, false]),
        ("169.254.1.1", [true, false, false, false]),
        ("[fe80::1]", [true, false, false, false]),
        ("[febf::1]", [true, false, false, false]),
        ("127.0.0.2", [false; 4]),
        ("localhost.", [false; 4]),
        ("app.localhost", [false; 4]),
        ("[::ffff:127.0.0.1]", [false; 4]),
        ("[fec0::1]", [false; 4]),
        ("intranet", [false; 4]),
        ("example.invalid", [false; 4]),
    ];
    let lists = [
        "",
        "<-loopback>",
        "<-loopback>;localhost",
        "localhost;<-loopback>",
    ];
    for (destination, measured) in rows {
        for (list, direct) in lists.iter().zip(measured) {
            assert_eq!(
                parse::proxy_override(list).matches_authority(destination),
                *direct,
                "{destination} under {list:?}"
            );
        }
    }

    let local = parse::proxy_override("<local>");
    assert!(local.matches_authority("intranet"));
    assert!(!local.matches_authority("127.0.0.2"));
    assert!(!parse::proxy_override("example.com").matches_authority("127.0.0.2"));
}

#[test]
fn no_proxy_keeps_the_broad_implicit_set() {
    let rules = parse::no_proxy("");
    assert_eq!(rules.implicit, ImplicitBypass::Broad);
    for destination in [
        "localhost",
        "localhost.",
        "app.localhost",
        "127.0.0.2",
        "[::ffff:127.0.0.1]",
    ] {
        assert!(rules.matches_authority(destination), "{destination}");
    }
    for destination in [
        "169.254.1.1",
        "169.254.169.254",
        "[fe80::1]",
        "[::ffff:169.254.1.1]",
        "[::ffff:169.254.169.254]",
        "169.255.1.1",
        "[::ffff:169.255.1.1]",
        "notlocalhost",
        "localhost.evil.com",
    ] {
        assert!(!rules.matches_authority(destination), "{destination}");
    }
}

#[test]
fn an_empty_implicit_set_bypasses_only_what_is_listed() {
    let mut rules = parse::no_proxy("10.0.0.0/8");
    rules.implicit = ImplicitBypass::Empty;
    for destination in [
        "localhost",
        "127.0.0.1",
        "[::1]",
        "169.254.169.254",
        "[fe80::1]",
    ] {
        assert!(!rules.matches_authority(destination), "{destination}");
    }
    assert!(rules.matches_authority("10.1.2.3"));
    assert!(rules.matches_authority("[::ffff:10.1.2.3]"));
}

#[test]
fn a_hand_built_domain_pattern_is_read_as_the_domain_it_names() {
    let built = |suffix: &str, match_self: bool| {
        let mut rules = proxy_watch::BypassRules::new();
        rules.patterns.push(HostPattern::Domain {
            suffix: domain_name(suffix),
            match_self,
            port: None,
        });
        rules
    };

    for suffix in [".example.com", "example.com"] {
        let rules = built(suffix, true);
        assert!(rules.matches_authority("example.com"), "{suffix}");
        assert!(rules.matches_authority("www.example.com"), "{suffix}");
        assert!(!rules.matches_authority("myexample.com"), "{suffix}");
        assert_eq!(rules.patterns[0].to_string(), "example.com", "{suffix}");
    }

    for suffix in [".example.com", "example.com"] {
        let rules = built(suffix, false);
        assert!(!rules.matches_authority("example.com"), "{suffix}");
        assert!(rules.matches_authority("www.example.com"), "{suffix}");

        let shown = rules.patterns[0].to_string();
        assert_eq!(shown, ".example.com", "{suffix}");
        let reread = parse::no_proxy(&shown);
        assert!(!reread.matches_authority("example.com"), "{suffix}");
        assert!(reread.matches_authority("www.example.com"), "{suffix}");
    }
}

#[test]
fn a_non_ascii_destination_does_not_panic_against_a_shorter_domain_rule() {
    let destination = Host::Domain("*\u{30a2}.example".to_owned());
    let rules = parse::no_proxy(".xx.example");
    assert!(!rules.matches(&destination, None));
    assert!(parse::no_proxy(".example").matches(&destination, None));
}

#[test]
fn rendering_a_pattern_and_reading_it_back_gives_the_same_rule() {
    const ENTRIES: &[&str] = &[
        "*",
        "<local>",
        "10.0.0.0/30",
        "2002:db8:a::45/64",
        "::ffff:10.0.0.0/104",
        "192.168.1.1",
        "192.168.1.2:81",
        "[2001:db8::1]",
        "[2001:db8::2]:81",
        "example.com",
        ".example.com",
        "*.example.com",
        "example.com:8080",
        ".example.com:8080",
        "*.foo*.example.com",
        ".*.example.com",
        "10.0.0.1:80",
        "EXAMPLE.COM",
        "example.com.",
        "*10.0.0.1",
        "日本.example",
        "[::ffff:10.0.0.1]",
        "0.0.0.0/0",
        "10.0.0.1/32",
        "*.example.com:8080",
        "010.0.0.1",
        "192.168.1",
        "*.*",
        "a.b.c.d.e.f",
        ".co.uk:443",
        "*x*",
    ];
    let mut bad = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for entry in ENTRIES {
        let once = HostPattern::parse(entry).unwrap().unwrap();
        seen.insert(match &once {
            HostPattern::All => "All",
            HostPattern::Cidr(_) => "Cidr",
            HostPattern::Exact { .. } => "Exact",
            HostPattern::Domain {
                match_self: true, ..
            } => "Domain/self",
            HostPattern::Domain { .. } => "Domain/subdomains",
            HostPattern::Wildcard { .. } => "Wildcard",
            HostPattern::Local => "Local",
            _ => "other",
        });
        let shown = once.to_string();
        match HostPattern::parse(&shown) {
            Ok(Some(twice)) if twice == once => {}
            other => bad.push(format!(
                "{entry:?} -> {shown:?} -> {other:?}  (was {once:?})"
            )),
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    assert_eq!(
        seen.iter().copied().collect::<Vec<_>>(),
        [
            "All",
            "Cidr",
            "Domain/self",
            "Domain/subdomains",
            "Exact",
            "Local",
            "Wildcard",
        ]
    );

    let spec = ENTRIES.join(",");
    let first = parse::no_proxy(&spec);
    let shown = first
        .patterns
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let second = parse::no_proxy(&shown);
    assert_eq!(
        second.patterns, first.patterns,
        "\nfirst : {:?}\nshown : {shown}\nsecond: {:?}",
        first.patterns, second.patterns
    );
    assert!(second.rejected.is_empty(), "{:?}", second.rejected);
}

#[test]
fn a_long_list_of_distinct_entries_does_not_stall_the_parse() {
    let spec = (0..16_000)
        .map(|i| format!("h{i}.example.com"))
        .collect::<Vec<_>>()
        .join(",");
    let start = std::time::Instant::now();
    let rules = parse::no_proxy(&spec);
    let elapsed = start.elapsed();
    assert_eq!(rules.patterns.len(), 16_000, "entries were lost");
    assert!(
        rules.rejected.is_empty(),
        "{:?}",
        rejected_texts(&rules.rejected)
    );
    assert!(
        elapsed < std::time::Duration::from_secs(20),
        "parsing {} entries took {elapsed:?}",
        rules.patterns.len()
    );
}

#[test]
fn a_wildcards_literal_text_anchors_at_both_ends() {
    let rules = parse::no_proxy("w*.corp");
    assert!(rules.matches_authority("wx.corp"));
    assert!(!rules.matches_authority("wx.corp.evil"));
    assert!(!rules.matches_authority("evil-wx.corp"));
}

#[test]
fn repeated_entries_still_collapse_to_one_pattern() {
    let rules = parse::no_proxy("a.example.com,b.example.com,a.example.com");
    assert_eq!(rules.patterns.len(), 2);
    assert_eq!(rules.patterns[0].to_string(), "a.example.com");
    assert_eq!(rules.patterns[1].to_string(), "b.example.com");
}
