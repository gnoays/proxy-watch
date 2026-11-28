use std::net::{Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;
use proxy_watch::{Host, ProxyEndpoint, ProxyScheme, parse};

const SCHEMES: [ProxyScheme; 6] = [
    ProxyScheme::Http,
    ProxyScheme::Https,
    ProxyScheme::Socks4,
    ProxyScheme::Socks4a,
    ProxyScheme::Socks5,
    ProxyScheme::Socks5h,
];

fn scheme() -> impl Strategy<Value = ProxyScheme> {
    prop::sample::select(SCHEMES.to_vec())
}

fn host() -> impl Strategy<Value = Host> {
    prop_oneof![
        "[a-z][a-z0-9-]{0,10}(\\.[a-z][a-z0-9-]{0,10}){0,3}"
            .prop_filter("an xn-- label is punycode", |domain| {
                !domain.split('.').any(|label| label.starts_with("xn--"))
            })
            .prop_map(Host::Domain),
        any::<u32>().prop_map(|bits| Host::Ipv4(Ipv4Addr::from(bits))),
        any::<u128>().prop_map(|bits| Host::Ipv6(Ipv6Addr::from(bits))),
    ]
}

fn noise() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            3 => prop::sample::select(vec![
                "@", ":", "/", "?", "#", "%", "%3A", "%40", "://", "[", "]", " ", "\t", ";", "=",
            ])
            .prop_map(str::to_owned),
            2 => "[a-z0-9.]{1,4}",
            1 => any::<char>().prop_map(String::from),
        ],
        0..5,
    )
    .prop_map(|parts| parts.concat())
}

proptest! {
    #[test]
    fn display_parses_back_to_the_same_endpoint(
        scheme in scheme(),
        host in host(),
        port in any::<u16>(),
        default_port in any::<u16>(),
    ) {
        let endpoint = ProxyEndpoint::new(host, port).with_scheme(scheme);
        let text = endpoint.to_string();
        prop_assert_eq!(ProxyEndpoint::parse(&text, default_port).unwrap(), endpoint);
    }

    #[test]
    fn no_rendering_of_a_parsed_address_contains_its_password(
        scheme in prop::option::of(scheme()),
        user in noise(),
        secret in "PW9[A-Za-z0-9]{8}",
        between in noise(),
        at in prop::sample::select(vec!["@", ""]),
        host in "[a-z][a-z0-9.-]{0,12}",
        port in prop::option::of(any::<u16>()),
        before in noise(),
        after in noise(),
    ) {
        let (before, user) = if at.is_empty() {
            (before.replace(['/', '?', '#'], ""), user.replace(['/', '?', '#'], ""))
        } else {
            (before, user)
        };
        let scheme = scheme.map(|scheme| format!("{scheme}://")).unwrap_or_default();
        let port = port.map(|port| format!(":{port}")).unwrap_or_default();
        let input = format!("{before}{scheme}{user}:{secret}{between}{at}{host}{port}{after}");

        let rendered = match ProxyEndpoint::parse(&input, 80) {
            Ok(endpoint) => format!("{endpoint} {endpoint:?}"),
            Err(error) => format!("{error} {error:?}"),
        };
        prop_assert!(!rendered.contains(&secret), "{input:?} rendered as {rendered}");

        let entries = format!("{:?}", parse::proxy_server(&input));
        prop_assert!(!entries.contains(&secret), "{input:?} rendered as {entries}");

        let assigned = format!("{:?}", parse::proxy_server(&format!("socks={input}")));
        prop_assert!(!assigned.contains(&secret), "{input:?} rendered as {assigned}");
    }
}
