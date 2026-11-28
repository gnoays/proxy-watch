#![cfg(target_os = "macos")]

use std::ffi::c_void;
use std::ptr;

use core_foundation::array::{CFArray, CFArrayGetValueAtIndex, CFArrayRef};
use core_foundation::base::{CFAllocatorRef, CFType, TCFType, kCFAllocatorDefault};
use core_foundation::boolean::CFBoolean;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::number::CFNumber;
use core_foundation::string::{CFString, CFStringRef};
use core_foundation::url::{CFURL, CFURLRef};

use proxy_watch::parse;

#[link(name = "CFNetwork", kind = "framework")]
#[allow(non_upper_case_globals)]
unsafe extern "C" {
    fn CFNetworkCopyProxiesForURL(url: CFURLRef, proxy_settings: CFDictionaryRef) -> CFArrayRef;
    static kCFProxyTypeKey: CFStringRef;
    static kCFProxyTypeNone: CFStringRef;
    static kCFProxyHostNameKey: CFStringRef;
    static kCFProxyTypeHTTP: CFStringRef;
    static kCFProxyTypeHTTPS: CFStringRef;
    static kCFProxyTypeAutoConfigurationURL: CFStringRef;
    static kCFProxyAutoConfigurationURLKey: CFStringRef;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFURLCreateWithString(
        allocator: CFAllocatorRef,
        url_string: CFStringRef,
        base_url: CFURLRef,
    ) -> CFURLRef;
}

const PROXY_HOST: &str = "127.0.0.1";
const PROXY_PORT: i64 = 8080;

const DOMAIN: &str = "pw-probe.invalid";

fn cfnetwork_bypasses(exceptions: &[&str], exclude_simple_hostnames: bool, dest: &str) -> bool {
    let mut settings: Vec<(CFString, CFType)> = vec![
        (
            CFString::new("HTTPEnable"),
            CFNumber::from(1i64).as_CFType(),
        ),
        (
            CFString::new("HTTPProxy"),
            CFString::new(PROXY_HOST).as_CFType(),
        ),
        (
            CFString::new("HTTPPort"),
            CFNumber::from(PROXY_PORT).as_CFType(),
        ),
    ];
    if !exceptions.is_empty() {
        let entries: Vec<CFString> = exceptions.iter().map(|e| CFString::new(e)).collect();
        settings.push((
            CFString::new("ExceptionsList"),
            CFArray::from_CFTypes(&entries).as_CFType(),
        ));
    }
    if exclude_simple_hostnames {
        settings.push((
            CFString::new("ExcludeSimpleHostnames"),
            CFNumber::from(1i64).as_CFType(),
        ));
    }
    let settings = CFDictionary::from_CFType_pairs(&settings);

    let text = CFString::new(&format!("http://{dest}/"));
    // SAFETY: `CFURLCreateWithString` takes a `CFStringRef` alive for the call and a NULL
    // base URL, which the API documents as "no base". It follows the Create rule, so
    // `wrap_under_create_rule` takes the reference rather than adding one.
    let url = unsafe {
        let raw =
            CFURLCreateWithString(kCFAllocatorDefault, text.as_concrete_TypeRef(), ptr::null());
        assert!(
            !raw.is_null(),
            "CFURLCreateWithString rejected http://{dest}/"
        );
        CFURL::wrap_under_create_rule(raw)
    };

    // SAFETY: both arguments are alive for the call. The name says Copy, so the returned
    // array follows the Create rule too.
    let proxies = unsafe {
        let raw =
            CFNetworkCopyProxiesForURL(url.as_concrete_TypeRef(), settings.as_concrete_TypeRef());
        assert!(
            !raw.is_null(),
            "CFNetworkCopyProxiesForURL returned NULL for {dest} under {exceptions:?}"
        );
        CFArray::<*const c_void>::wrap_under_create_rule(raw)
    };
    assert!(
        !proxies.is_empty(),
        "CFNetworkCopyProxiesForURL returned an empty array for {dest} under {exceptions:?}"
    );

    // SAFETY: index 0 is below the count just checked, and the array outlives this borrow.
    let first = unsafe { CFArrayGetValueAtIndex(proxies.as_concrete_TypeRef(), 0) };
    assert!(!first.is_null(), "the first proxy entry for {dest} is NULL");
    // SAFETY: the header states every element is a dictionary and every dictionary has an
    // entry for `kCFProxyTypeKey`; the array owns the element and outlives this borrow, and
    // `wrap_under_get_rule` retains rather than stealing the array's reference.
    let (entry, type_key, type_none) = unsafe {
        (
            CFDictionary::<CFString, CFType>::wrap_under_get_rule(first.cast()),
            CFString::wrap_under_get_rule(kCFProxyTypeKey),
            CFString::wrap_under_get_rule(kCFProxyTypeNone),
        )
    };
    let kind = entry
        .find(&type_key)
        .expect("a proxy entry with no kCFProxyTypeKey")
        .downcast::<CFString>()
        .expect("a kCFProxyTypeKey holding something that is not a CFString");
    kind == type_none
}

fn this_crate_bypasses(exceptions: &[&str], dest: &str) -> bool {
    parse::no_proxy(&exceptions.join(",")).matches_authority(dest)
}

fn verdict(bypasses: bool) -> &'static str {
    if bypasses { "bypass" } else { "proxy " }
}

fn read_row(exceptions: &[&str], dest: &str) -> bool {
    let measured = cfnetwork_bypasses(exceptions, false, dest);
    println!(
        "CFNETWORK  {:<24} {:<26} -> {}   (this crate: {})",
        exceptions.join(","),
        dest,
        verdict(measured),
        verdict(this_crate_bypasses(exceptions, dest)),
    );
    measured
}

#[test]
fn the_harness_can_tell_a_proxied_destination_from_a_bypassed_one() {
    assert!(
        !cfnetwork_bypasses(&[], false, DOMAIN),
        "with no ExceptionsList at all, {DOMAIN} should have gone to the proxy"
    );
    assert!(
        cfnetwork_bypasses(&[DOMAIN], false, DOMAIN),
        "an ExceptionsList naming {DOMAIN} exactly did not bypass it; \
         CFNetworkCopyProxiesForURL may be ignoring a caller-supplied list, \
         which would invalidate every reading in this file"
    );
    let subdomain = format!("api.{DOMAIN}");
    assert!(
        cfnetwork_bypasses(&[&format!("*.{DOMAIN}")], false, &subdomain),
        "an ExceptionsList of *.{DOMAIN} did not bypass {subdomain}"
    );
}

fn hold_row(exceptions: &[&str], dest: &str, bypasses: bool) {
    assert_eq!(
        read_row(exceptions, dest),
        bypasses,
        "CFNetwork changed its answer for {dest} under {exceptions:?}"
    );
}

#[test]
fn a_bare_name_is_the_one_host_and_not_anything_under_it() {
    println!("--- CFNetwork ExceptionsList, a bare name ---");
    hold_row(&[DOMAIN], DOMAIN, true);
    hold_row(&[DOMAIN], &format!("api.{DOMAIN}"), false);
    hold_row(&[DOMAIN], &format!("x{DOMAIN}"), false);
    hold_row(&[DOMAIN], "other.invalid", false);
    hold_row(&[&DOMAIN.to_uppercase()], DOMAIN, true);
    hold_row(&[&format!("api.{DOMAIN}")], DOMAIN, false);
}

#[test]
fn a_leading_star_dot_or_dot_takes_what_is_under_the_domain_and_not_the_domain() {
    println!("--- CFNetwork ExceptionsList, subdomain forms ---");
    for entry in [format!("*.{DOMAIN}"), format!(".{DOMAIN}")] {
        hold_row(&[&entry], &format!("api.{DOMAIN}"), true);
        hold_row(&[&entry], &format!("a.b.{DOMAIN}"), true);
        hold_row(&[&entry], DOMAIN, false);
        hold_row(&[&entry], &format!("x{DOMAIN}"), false);
    }
}

#[test]
fn the_abbreviated_cidr_means_what_apple_means_by_it() {
    println!("--- CFNetwork ExceptionsList, abbreviated CIDR ---");
    for (dest, bypasses) in [("169.254.1.1", true), ("169.0.0.254", false)] {
        let measured = cfnetwork_bypasses(&["169.254/16"], false, dest);
        println!(
            "CFNETWORK  {:<24} {:<26} -> {}",
            "169.254/16",
            dest,
            verdict(measured)
        );
        assert_eq!(measured, bypasses, "169.254/16 against {dest}");
    }
    hold_row(&["10.0.0.0/8"], "10.1.2.3", true);
    hold_row(&["10.0.0.0/8"], "11.1.2.3", false);
}

#[test]
fn exclude_simple_hostnames_is_the_names_with_no_dot_in_them() {
    println!("--- CFNetwork ExcludeSimpleHostnames ---");
    for (dest, bypasses) in [("simplehost", true), (DOMAIN, false)] {
        let measured = cfnetwork_bypasses(&[], true, dest);
        println!(
            "CFNETWORK  {:<24} {:<26} -> {}",
            "(ExcludeSimpleHostnames)",
            dest,
            verdict(measured)
        );
        assert_eq!(measured, bypasses, "ExcludeSimpleHostnames against {dest}");
    }
}

#[test]
fn the_local_token_bypasses_nothing_here() {
    println!("--- CFNetwork ExceptionsList, WinINet tokens ---");
    hold_row(&["<local>"], "simplehost", false);
    hold_row(&["<local>"], DOMAIN, false);
}

#[test]
fn a_star_is_syntax_at_a_label_boundary_and_a_literal_anywhere_else() {
    println!("--- CFNetwork ExceptionsList, star placement ---");
    hold_row(&[&format!("{DOMAIN}.*")], DOMAIN, true);
    hold_row(
        &[&format!("{DOMAIN}.*")],
        &format!("{DOMAIN}.example"),
        true,
    );
    hold_row(&["pw-probe.*"], DOMAIN, true);
    hold_row(&["*.invalid"], DOMAIN, true);

    hold_row(&["*probe*"], &format!("api.{DOMAIN}"), false);
    hold_row(&["*probe*"], DOMAIN, false);
    hold_row(&["*invalid"], DOMAIN, false);
    hold_row(&["pw-*.invalid"], DOMAIN, false);
    hold_row(&["*"], DOMAIN, false);
    hold_row(&[""], DOMAIN, false);
}

#[test]
fn a_port_in_an_entry_makes_it_match_nothing() {
    println!("--- CFNetwork ExceptionsList, ports ---");
    hold_row(&[&format!("{DOMAIN}:80")], DOMAIN, false);
    hold_row(
        &[&format!("{DOMAIN}:8081")],
        &format!("{DOMAIN}:8081"),
        false,
    );
    hold_row(
        &[&format!("{DOMAIN}:8081")],
        &format!("{DOMAIN}:8082"),
        false,
    );
    hold_row(&[DOMAIN], &format!("{DOMAIN}:8081"), true);
}

#[test]
fn a_bypass_key_is_what_turns_on_the_loopback_bypass_not_any_entry_in_it() {
    println!("--- CFNetwork, loopback with no bypass key at all ---");
    for dest in ["127.0.0.1", "localhost", "[::1]"] {
        let measured = cfnetwork_bypasses(&[], false, dest);
        println!(
            "CFNETWORK  {:<24} {:<26} -> {}",
            "(no list)",
            dest,
            verdict(measured)
        );
        assert!(
            !measured,
            "a Mac with no bypass key at all sent {dest} to the proxy on three runs"
        );
    }

    println!("--- CFNetwork, loopback with a list present ---");
    for entry in ["<-loopback>", "<local>", "other.invalid", ""] {
        for dest in ["127.0.0.1", "localhost"] {
            hold_row(&[entry], dest, true);
        }
    }
    hold_row(&["<-loopback>"], DOMAIN, false);

    println!("--- CFNetwork ExcludeSimpleHostnames, addresses ---");
    for dest in ["127.0.0.1", "localhost"] {
        let measured = cfnetwork_bypasses(&[], true, dest);
        println!(
            "CFNETWORK  {:<24} {:<26} -> {}",
            "(ExcludeSimpleHostnames)",
            dest,
            verdict(measured)
        );
        assert!(measured, "ExcludeSimpleHostnames did not bypass {dest}");
    }
}

#[test]
fn whitespace_around_an_entry_is_part_of_the_name_and_kills_it() {
    println!("--- CFNetwork ExceptionsList, whitespace around an entry ---");
    for entry in [format!(" {DOMAIN}"), format!("{DOMAIN} ")] {
        hold_row(&[&entry], DOMAIN, false);
    }
}

#[test]
fn a_dead_entry_beside_a_live_one_costs_only_itself() {
    println!("--- CFNetwork ExceptionsList, one dead entry beside a live one ---");
    hold_row(&["*probe*", DOMAIN], DOMAIN, true);
    hold_row(&[" ", DOMAIN], DOMAIN, true);
    hold_row(&["!!!", DOMAIN], DOMAIN, true);
}

#[test]
fn a_trailing_star_reaches_the_bare_host_and_this_crate_does_not() {
    println!("--- CFNetwork ExceptionsList, a trailing star over no labels ---");
    hold_row(&["pw-probe.*"], "pw-probe", true);
}

#[test]
fn ipv6_loopback_bypasses_with_a_list_present() {
    println!("--- CFNetwork, IPv6 loopback with a list present ---");
    hold_row(&["other.invalid"], "[::1]", true);
}

#[test]
fn cfnetwork_implicit_bypass_is_three_destinations() {
    println!("--- CFNetwork, implicit set with a list present ---");
    let mut rules = proxy_watch::BypassRules::new();
    rules.implicit = proxy_watch::ImplicitBypass::CfNetwork;
    for (dest, bypasses) in [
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
        ("169.254.1.1", false),
        ("[fe80::1]", false),
        ("[febf::1]", false),
    ] {
        hold_row(&["other.invalid"], dest, bypasses);
        assert_eq!(
            rules.matches_authority(dest),
            bypasses,
            "this crate on {dest}"
        );
    }
}

fn hold_rows(rows: &[(&[&str], &str, bool)]) {
    let moved: Vec<String> = rows
        .iter()
        .filter(|(list, dest, bypasses)| read_row(list, dest) != *bypasses)
        .map(|(list, dest, bypasses)| format!("{dest} under {list:?}: expected {bypasses}"))
        .collect();
    assert!(moved.is_empty(), "CFNetwork changed its answer: {moved:#?}");
}

#[test]
fn cfnetwork_sheds_a_trailing_dot() {
    println!("--- CFNetwork, a trailing dot ---");
    let dotted = format!("{DOMAIN}.");
    let api = format!("api.{DOMAIN}");
    let api_dotted = format!("{api}.");
    let star = format!("*.{DOMAIN}");
    let star_dotted = format!("*.{DOMAIN}.");
    hold_rows(&[
        (&[DOMAIN], DOMAIN, true),
        (&[DOMAIN], &dotted, true),
        (&[&dotted], DOMAIN, true),
        (&[&dotted], &dotted, true),
        (&[&star], &api, true),
        (&[&star], &api_dotted, true),
        (&[&star_dotted], &api, true),
    ]);
}

#[test]
fn cfnetwork_reads_a_mapped_destination_as_written() {
    println!("--- CFNetwork, an IPv4 entry against a mapped destination ---");
    hold_rows(&[
        (&["192.0.2.7"], "192.0.2.7", true),
        (&["192.0.2.7"], "[::ffff:192.0.2.7]", false),
    ]);
}

#[test]
fn non_decimal_ipv4_spellings_are_compared_as_text() {
    println!("--- CFNetwork, IPv4 spellings ---");
    let spellings = [
        "10.1.2.3",
        "012.1.2.3",
        "0xa.1.2.3",
        "10.66051",
        "10.1.2.03",
    ];
    let mut rows: Vec<(&[&str], &str, bool)> = Vec::new();
    for entry in &spellings {
        for dest in spellings {
            rows.push((std::slice::from_ref(entry), dest, *entry == dest));
        }
    }
    let globs: [(&[&str], [bool; 5]); 4] = [
        (&["10.*"], [true, false, false, true, true]),
        (&["*.3"], [true, true, true, false, false]),
        (&["012.*"], [false, true, false, false, false]),
        (&["10.0.0.0/8"], [true, false, false, false, true]),
    ];
    for (entry, verdicts) in globs {
        for (dest, bypasses) in spellings.into_iter().zip(verdicts) {
            rows.push((entry, dest, bypasses));
        }
    }
    hold_rows(&rows);
}

#[test]
fn cidr_addresses_are_read_as_decimal() {
    println!("--- CFNetwork, CIDR address spellings ---");
    let dests = ["10.1.2.5", "012.1.2.5", "010.1.2.5", "12.1.2.5"];
    let ten = [true, false, true, false];
    let table: [(&[&str], [bool; 4]); 6] = [
        (&["10.1.2.0/24"], ten),
        (&["012.1.2.0/24"], [false, true, false, true]),
        (&["010.1.2.0/24"], ten),
        (&["0xa.1.2.0/24"], [false; 4]),
        (&["10.1.2.0/024"], ten),
        (&["10.1.2.00/24"], ten),
    ];
    let mut rows: Vec<(&[&str], &str, bool)> = Vec::new();
    for (entry, verdicts) in table {
        for (dest, bypasses) in dests.into_iter().zip(verdicts) {
            rows.push((entry, dest, bypasses));
        }
    }
    hold_rows(&rows);
}

#[test]
fn the_cidr_blocks_cfnetwork_matches() {
    println!("--- CFNetwork, CIDR prefixes and host bits ---");
    hold_rows(&[
        (&["10.0.0.0/7"], "11.1.2.3", true),
        (&["172.16.0.0/12"], "172.31.0.1", true),
        (&["10.1.2.2/31"], "10.1.2.3", true),
        (&["0.0.0.0/1"], "8.8.8.8", true),
        (&["10.1.2.3/32"], "10.1.2.3", false),
        (&["0.0.0.0/0"], "8.8.8.8", false),
        (&["10.1.2.3/8"], "10.9.9.9", false),
        (&["10.1.2.3/8"], "10.1.2.3", false),
        (&["fe80::/10"], "[fe80::1]", false),
        (&["2001:db8::/32"], "[2001:db8::1]", false),
    ]);
}

fn cfnetwork_route(settings: &[(&str, CFType)], url: &str) -> Vec<String> {
    cfnetwork_entries(settings, url)
        .into_iter()
        .map(|(kind, host, _)| format!("{kind} {host}"))
        .collect()
}

fn cfnetwork_entries(settings: &[(&str, CFType)], url: &str) -> Vec<(String, String, String)> {
    let pairs: Vec<(CFString, CFType)> = settings
        .iter()
        .map(|(key, value)| (CFString::new(key), value.clone()))
        .collect();
    let settings = CFDictionary::from_CFType_pairs(&pairs);
    let text = CFString::new(url);
    // SAFETY: as in `cfnetwork_bypasses`.
    let url_ref = unsafe {
        let raw =
            CFURLCreateWithString(kCFAllocatorDefault, text.as_concrete_TypeRef(), ptr::null());
        assert!(!raw.is_null(), "CFURLCreateWithString rejected {url}");
        CFURL::wrap_under_create_rule(raw)
    };
    // SAFETY: as in `cfnetwork_bypasses`.
    let proxies = unsafe {
        let raw = CFNetworkCopyProxiesForURL(
            url_ref.as_concrete_TypeRef(),
            settings.as_concrete_TypeRef(),
        );
        assert!(
            !raw.is_null(),
            "CFNetworkCopyProxiesForURL returned NULL for {url}"
        );
        CFArray::<*const c_void>::wrap_under_create_rule(raw)
    };
    // SAFETY: the linked symbols are CFStrings for the life of the process.
    let (type_key, host_key, script_key) = unsafe {
        (
            CFString::wrap_under_get_rule(kCFProxyTypeKey),
            CFString::wrap_under_get_rule(kCFProxyHostNameKey),
            CFString::wrap_under_get_rule(kCFProxyAutoConfigurationURLKey),
        )
    };
    (0..proxies.len())
        .map(|index| {
            // SAFETY: `index` is below the count, and every element is a dictionary that
            // the array owns and outlives this borrow.
            let entry = unsafe {
                let item = CFArrayGetValueAtIndex(proxies.as_concrete_TypeRef(), index);
                assert!(!item.is_null(), "a NULL proxy entry for {url}");
                CFDictionary::<CFString, CFType>::wrap_under_get_rule(item.cast())
            };
            let read = |key: &CFString| {
                entry
                    .find(key)
                    .and_then(|value| value.downcast::<CFString>())
                    .map_or_else(|| "-".to_owned(), |value| value.to_string())
            };
            let script = entry
                .find(&script_key)
                .and_then(|value| value.downcast::<CFURL>())
                .map_or_else(|| "-".to_owned(), |value| value.get_string().to_string());
            (read(&type_key), read(&host_key), script)
        })
        .collect()
}

fn kind(symbol: CFStringRef) -> String {
    // SAFETY: the linked symbols are CFStrings for the life of the process.
    unsafe { CFString::wrap_under_get_rule(symbol) }.to_string()
}

fn hold_route(
    label: &str,
    settings: &[(&str, CFType)],
    url: &str,
    expected: &[(CFStringRef, &str)],
) {
    let route = cfnetwork_route(settings, url);
    println!("ROUTE  {label:<34} {url:<40} -> {}", route.join(" | "));
    let expected: Vec<String> = expected
        .iter()
        .map(|(symbol, host)| format!("{} {host}", kind(*symbol)))
        .collect();
    assert_eq!(
        route, expected,
        "CFNetwork changed its route for {url} under {label}"
    );
}

fn number(value: i64) -> CFType {
    CFNumber::from(value).as_CFType()
}

fn text(value: &str) -> CFType {
    CFString::new(value).as_CFType()
}

fn list(values: &[&str]) -> CFType {
    let items: Vec<CFString> = values.iter().map(|value| CFString::new(value)).collect();
    CFArray::from_CFTypes(&items).as_CFType()
}

#[test]
fn exclude_simple_hostnames_set_to_off_values() {
    println!("--- CFNetwork, ExcludeSimpleHostnames by value ---");
    let values: [(&str, Option<CFType>); 5] = [
        ("absent", None),
        ("1", Some(number(1))),
        ("0", Some(number(0))),
        ("false", Some(CFBoolean::false_value().as_CFType())),
        ("\"0\"", Some(text("0"))),
    ];
    // SAFETY: linked CFString symbols, alive for the process.
    let (none, http) = unsafe { (kCFProxyTypeNone, kCFProxyTypeHTTP) };
    for (label, value) in values {
        let present = value.is_some();
        let mut settings = vec![
            ("HTTPEnable", number(1)),
            ("HTTPProxy", text(PROXY_HOST)),
            ("HTTPPort", number(PROXY_PORT)),
        ];
        if let Some(value) = value {
            settings.push(("ExcludeSimpleHostnames", value));
        }
        for dest in ["localhost", "127.0.0.1", "[::1]", "simplehost", DOMAIN] {
            let bypassed = present && dest != DOMAIN;
            let expected = if bypassed {
                (none, "-")
            } else {
                (http, PROXY_HOST)
            };
            hold_route(
                &format!("ExcludeSimpleHostnames={label}"),
                &settings,
                &format!("http://{dest}/"),
                &[expected],
            );
        }
    }
}

#[test]
fn a_web_proxy_beside_a_pac_url() {
    println!("--- CFNetwork, web proxy beside a PAC URL ---");
    let excluded = format!("excluded.{DOMAIN}");
    let http = [
        ("HTTPEnable", number(1)),
        ("HTTPProxy", text("127.0.0.11")),
        ("HTTPPort", number(8080)),
    ];
    let https = [
        ("HTTPSEnable", number(1)),
        ("HTTPSProxy", text("127.0.0.12")),
        ("HTTPSPort", number(8443)),
    ];
    let pac = [
        ("ProxyAutoConfigEnable", number(1)),
        (
            "ProxyAutoConfigURLString",
            text("http://127.0.0.1:9/proxy.pac"),
        ),
    ];
    let exceptions = [("ExceptionsList", list(&[&excluded]))];
    // SAFETY: linked CFString symbols, alive for the process.
    let (auto, none, web, secure) = unsafe {
        (
            kCFProxyTypeAutoConfigurationURL,
            kCFProxyTypeNone,
            kCFProxyTypeHTTP,
            kCFProxyTypeHTTPS,
        )
    };
    let to_web = (web, "127.0.0.11");
    let to_secure = (secure, "127.0.0.12");
    let direct = (none, "-");
    let urls = [
        format!("http://{DOMAIN}/"),
        format!("https://{DOMAIN}/"),
        format!("http://{excluded}/"),
        format!("https://{excluded}/"),
        "http://localhost/".to_owned(),
    ];
    type Shape<'a> = (&'a str, Vec<(&'a str, CFType)>, [(CFStringRef, &'a str); 5]);
    let shapes: [Shape; 5] = [
        (
            "http+pac",
            [&http[..], &pac[..]].concat(),
            [to_web, direct, to_web, direct, to_web],
        ),
        (
            "http+pac+list",
            [&http[..], &pac[..], &exceptions[..]].concat(),
            [to_web, direct, direct, direct, direct],
        ),
        (
            "http+https+pac+list",
            [&http[..], &https[..], &pac[..], &exceptions[..]].concat(),
            [to_web, to_secure, direct, direct, direct],
        ),
        (
            "pac+list",
            [&pac[..], &exceptions[..]].concat(),
            [direct; 5],
        ),
        ("pac", pac.to_vec(), [direct; 5]),
    ];
    for (label, settings, beneath) in &shapes {
        for (url, below) in urls.iter().zip(beneath) {
            hold_route(label, settings, url, &[(auto, "-"), *below]);
        }
    }
}

#[test]
fn auto_discovery_beside_a_pac_url_is_still_being_read() {
    println!("--- CFNetwork, auto-discovery beside a PAC URL (still being read) ---");
    let discovery = [("ProxyAutoDiscoveryEnable", number(1))];
    let pac = [
        ("ProxyAutoConfigEnable", number(1)),
        (
            "ProxyAutoConfigURLString",
            text("http://127.0.0.1:9/proxy.pac"),
        ),
    ];
    let http = [
        ("HTTPEnable", number(1)),
        ("HTTPProxy", text("127.0.0.11")),
        ("HTTPPort", number(8080)),
    ];
    let shapes: [(&str, Vec<(&str, CFType)>); 4] = [
        ("discovery", discovery.to_vec()),
        ("discovery+pac", [&discovery[..], &pac[..]].concat()),
        (
            "discovery+pac+http",
            [&discovery[..], &pac[..], &http[..]].concat(),
        ),
        ("discovery+http", [&discovery[..], &http[..]].concat()),
    ];
    for (label, settings) in &shapes {
        for url in [format!("http://{DOMAIN}/"), format!("https://{DOMAIN}/")] {
            let entries = cfnetwork_entries(settings, &url);
            assert!(
                !entries.is_empty(),
                "CFNetworkCopyProxiesForURL returned an empty array for {url} under {label}"
            );
            for (kind, _, _) in &entries {
                assert_ne!(kind, "-", "an entry with no kCFProxyTypeKey under {label}");
            }
            let shown: Vec<String> = entries
                .iter()
                .map(|(kind, host, script)| format!("{kind} {host} {script}"))
                .collect();
            println!("READ   {label:<34} {url:<40} -> {}", shown.join(" | "));
        }
    }
}
