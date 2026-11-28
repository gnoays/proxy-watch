#![cfg(all(windows, feature = "pac-windows-native"))]

use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use proxy_watch::pac::{PacPolicy, PacResolver, PacScript, WinHttpPacResolver, WinHttpPacSource};
use proxy_watch::{
    Error, ManualProxy, PacSource, ProxyConfig, ProxyConfigSource, ProxyStep, SourceRecord, Url,
    parse, resolve,
};

#[path = "support/pac_server.rs"]
mod pac_server;
use pac_server::PacServer;

const BUDGET: Duration = Duration::from_secs(30);

const GIVE_UP_BUDGET: Duration = Duration::from_secs(3);

fn target() -> Url {
    Url::parse("http://example.net/some/path").unwrap()
}

fn resolver() -> WinHttpPacResolver {
    WinHttpPacResolver::with_timeout(BUDGET).expect("opening a WinHTTP session")
}

fn give_up_resolver() -> WinHttpPacResolver {
    WinHttpPacResolver::with_timeout(GIVE_UP_BUDGET).expect("opening a WinHTTP session")
}

#[test]
fn a_served_script_is_downloaded_and_its_chain_comes_back_in_order() {
    let server = PacServer::start(
        "function FindProxyForURL(url, host) {
             return 'PROXY proxy.corp.example:8080; SOCKS socks.corp.example:1080; DIRECT';
         }",
    );

    let steps = resolver()
        .resolve(&target(), &WinHttpPacSource::Url(server.url()))
        .expect("resolving through the served PAC file");

    assert_eq!(steps.len(), 3, "{steps:?}");
    assert_eq!(steps[0].scheme(), Some(proxy_watch::ProxyScheme::Http));
    assert_eq!(
        steps[0].endpoint().unwrap().authority(),
        "proxy.corp.example:8080"
    );
    assert_eq!(steps[1].scheme(), Some(proxy_watch::ProxyScheme::Socks4));
    assert_eq!(
        steps[1].endpoint().unwrap().authority(),
        "socks.corp.example:1080"
    );
    assert_eq!(steps[2], ProxyStep::Direct);
}

#[test]
fn a_hop_the_script_names_twice_is_tried_once() {
    let server = PacServer::start(
        "function FindProxyForURL(url, host) {
             return 'PROXY dup.example:8080; PROXY dup.example:8080; DIRECT; DIRECT';
         }",
    );

    let steps = resolver()
        .resolve(&target(), &WinHttpPacSource::Url(server.url()))
        .expect("resolving through the served PAC file");

    assert_eq!(steps.len(), 2, "{steps:?}");
    assert_eq!(
        steps[0].endpoint().unwrap().authority(),
        "dup.example:8080",
        "{steps:?}"
    );
    assert_eq!(steps[1], ProxyStep::Direct, "{steps:?}");
}

#[test]
fn a_hop_the_script_returns_to_is_still_tried_once() {
    let server = PacServer::start(
        "function FindProxyForURL(url, host) {
             return 'PROXY first.example:8080; PROXY second.example:8080; PROXY first.example:8080';
         }",
    );

    let steps = resolver()
        .resolve(&target(), &WinHttpPacSource::Url(server.url()))
        .expect("resolving through the served PAC file");

    assert_eq!(steps.len(), 2, "{steps:?}");
    assert_eq!(
        steps[0].endpoint().unwrap().authority(),
        "first.example:8080",
        "{steps:?}"
    );
    assert_eq!(
        steps[1].endpoint().unwrap().authority(),
        "second.example:8080",
        "{steps:?}"
    );
}

#[test]
fn a_script_returning_direct_yields_exactly_one_direct_step() {
    let server = PacServer::start("function FindProxyForURL(url, host) { return 'DIRECT'; }");

    let steps = resolver()
        .resolve(&target(), &WinHttpPacSource::Url(server.url()))
        .expect("resolving through the served PAC file");

    assert_eq!(steps, vec![ProxyStep::Direct]);
}

#[test]
fn the_script_actually_sees_the_url_and_host_arguments() {
    let server = PacServer::start(
        "function FindProxyForURL(url, host) {
             if (host === 'example.net' && url.indexOf('http://example.net') === 0) {
                 return 'PROXY matched.example:3128';
             }
             return 'PROXY wrong.example:1';
         }",
    );

    let steps = resolver()
        .resolve(&target(), &WinHttpPacSource::Url(server.url()))
        .expect("resolving through the served PAC file");

    assert_eq!(
        steps[0].endpoint().unwrap().authority(),
        "matched.example:3128",
        "{steps:?}"
    );
}

#[test]
fn a_websocket_destination_is_resolved_through_the_scheme_winhttp_understands() {
    let server = PacServer::start(
        "function FindProxyForURL(url, host) {
             return 'PROXY ' + url.split(':')[0] + '.example:3128';
         }",
    );

    let steps = resolver()
        .resolve(
            &Url::parse("wss://chat.example/room").unwrap(),
            &WinHttpPacSource::Url(server.url()),
        )
        .expect("a wss: destination has to reach WinHTTP as something it will route");

    assert_eq!(
        steps[0].endpoint().unwrap().authority(),
        "https.example:3128",
        "{steps:?}"
    );
}

#[test]
fn the_script_is_handed_the_sanitized_url_through_winhttp_too() {
    let server = PacServer::start(
        "function FindProxyForURL(url, host) {
             if (url.indexOf('alice') >= 0 || url.indexOf('hunter2') >= 0) {
                 return 'PROXY credentials.example:1';
             }
             if (url.indexOf('#') >= 0 || url.indexOf('frag') >= 0) {
                 return 'PROXY fragment.example:1';
             }
             if (url.indexOf('/room?q=1') < 0) {
                 return 'PROXY overcut.example:1';
             }
             return 'PROXY clean.example:3128';
         }",
    );

    let steps = resolver()
        .resolve(
            &Url::parse("http://alice:hunter2@chat.example/room?q=1#frag").unwrap(),
            &WinHttpPacSource::Url(server.url()),
        )
        .expect("a destination carrying userinfo still has to resolve");

    assert_eq!(
        steps[0].endpoint().unwrap().authority(),
        "clean.example:3128",
        "{steps:?}"
    );
}

#[test]
fn an_ipv6_proxy_literal_survives_the_round_trip() {
    let server = PacServer::start(
        "function FindProxyForURL(url, host) { return 'PROXY [2001:db8::1]:8080'; }",
    );

    let steps = resolver()
        .resolve(&target(), &WinHttpPacSource::Url(server.url()))
        .expect("resolving through the served PAC file");

    assert_eq!(
        steps[0].endpoint().unwrap().authority(),
        "[2001:db8::1]:8080",
        "{steps:?}"
    );
}

#[test]
fn a_script_that_does_not_parse_is_an_error_not_a_silent_direct() {
    let server = PacServer::start("this is not JavaScript at all {{{");

    let error = resolver()
        .resolve(&target(), &WinHttpPacSource::Url(server.url()))
        .expect_err("a broken script must not resolve");

    assert!(
        matches!(error, Error::PacEvaluation { .. } | Error::Io { .. }),
        "{error:?}"
    );
}

#[test]
fn a_script_that_names_nothing_routable_is_an_error_not_an_empty_chain() {
    for body in [
        "function FindProxyForURL(url, host) { return 'FTP 203.0.113.7:21'; }",
        "function FindProxyForURL(url, host) { return 'PROXY '; }",
    ] {
        let server = PacServer::start(body);
        let error = resolver()
            .resolve(&target(), &WinHttpPacSource::Url(server.url()))
            .expect_err(body);
        assert!(matches!(error, Error::PacInvalidResult { .. }), "{error:?}");
    }
}

#[test]
fn a_pac_url_with_nothing_listening_fails_promptly() {
    let port = {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let url = Url::parse(&format!("http://127.0.0.1:{port}/missing.pac")).unwrap();

    let started = Instant::now();
    let error = give_up_resolver()
        .resolve(&target(), &WinHttpPacSource::Url(url))
        .expect_err("an undownloadable script must not resolve");

    let elapsed = started.elapsed();

    if elapsed < GIVE_UP_BUDGET {
        assert!(
            matches!(error, Error::Io { .. } | Error::PacEvaluation { .. }),
            "{error:?} after {elapsed:?}"
        );
        if let Error::Io { source, .. } = &error {
            assert_ne!(source.raw_os_error(), Some(12004), "{error:?}");
        }
    } else {
        assert!(
            matches!(
                error,
                Error::PacTimeout { .. } | Error::Io { .. } | Error::PacEvaluation { .. }
            ),
            "{error:?} after {elapsed:?}"
        );
    }
    assert!(elapsed < GIVE_UP_BUDGET * 2, "took {elapsed:?}");
}

#[test]
fn a_server_that_never_answers_is_abandoned_and_the_resolver_still_works() {
    let stalling = PacServer::stalling();
    let budget = Duration::from_millis(400);
    let resolver = WinHttpPacResolver::with_timeout(budget).expect("opening a WinHTTP session");

    let started = Instant::now();
    let error = resolver
        .resolve(&target(), &WinHttpPacSource::Url(stalling.url()))
        .expect_err("a script that never arrives must not resolve");
    let elapsed = started.elapsed();

    assert!(
        matches!(
            error,
            Error::PacTimeout { .. } | Error::PacEvaluation { .. } | Error::Io { .. }
        ),
        "{error:?}"
    );
    assert!(elapsed < budget * 8, "took {elapsed:?}");

    let working = PacServer::start(
        "function FindProxyForURL(url, host) { return 'PROXY after-timeout.example:8080'; }",
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    let steps = loop {
        match resolver.resolve(&target(), &WinHttpPacSource::Url(working.url())) {
            Ok(steps) => break steps,
            Err(error) => {
                assert!(
                    Instant::now() < deadline,
                    "the session never recovered from a cancelled resolution: {error:?}"
                );
            }
        }
    };
    assert_eq!(
        steps[0].endpoint().unwrap().authority(),
        "after-timeout.example:8080"
    );
}

#[test]
fn an_unroutable_pac_url_gives_up_inside_the_budget() {
    let url = Url::parse("http://192.0.2.1/proxy.pac").unwrap();

    let started = Instant::now();
    let error = give_up_resolver()
        .resolve(&target(), &WinHttpPacSource::Url(url))
        .expect_err("an unreachable script must not resolve");
    let elapsed = started.elapsed();

    assert!(
        matches!(error, Error::PacTimeout { .. } | Error::Io { .. }),
        "{error:?}"
    );
    assert!(elapsed < GIVE_UP_BUDGET * 3, "took {elapsed:?}");
}

#[test]
fn a_url_scheme_winhttp_cannot_route_is_an_error() {
    let server = PacServer::start("function FindProxyForURL(url, host) { return 'DIRECT'; }");

    let error = resolver()
        .resolve(
            &Url::parse("gopher://example.net/").unwrap(),
            &WinHttpPacSource::Url(server.url()),
        )
        .expect_err("WinHTTP does not understand gopher:// destinations");

    assert!(matches!(error, Error::Io { .. }), "{error:?}");
}

#[test]
fn wpad_auto_detect_terminates_and_never_returns_an_empty_chain() {
    let started = Instant::now();
    let outcome = give_up_resolver()
        .with_wpad(true)
        .resolve(&target(), &WinHttpPacSource::AutoDetect);
    let elapsed = started.elapsed();

    match outcome {
        Ok(steps) => {
            assert!(!steps.is_empty(), "an empty chain is never a valid answer");
            for (i, step) in steps.iter().enumerate() {
                assert!(
                    !steps[..i].contains(step),
                    "duplicate step {step:?} in {steps:?}"
                );
            }
        }
        Err(error) => assert!(
            matches!(
                error,
                Error::Io { .. } | Error::PacTimeout { .. } | Error::PacEvaluation { .. }
            ),
            "{error:?}"
        ),
    }
    assert!(elapsed < GIVE_UP_BUDGET * 3, "took {elapsed:?}");
}

#[test]
fn auto_detect_falling_back_to_a_url_still_reaches_the_url() {
    let server = PacServer::start(
        "function FindProxyForURL(url, host) { return 'PROXY fallback.example:9000'; }",
    );

    let resolver = resolver().with_wpad(true);
    let wpad_alone = resolver.resolve(&target(), &WinHttpPacSource::AutoDetect);

    let steps = resolver
        .resolve(
            &target(),
            &WinHttpPacSource::AutoDetectThenUrl(server.url()),
        )
        .expect("the configured URL must be used when auto-detection finds nothing");

    if matches!(wpad_alone.as_deref(), Ok([ProxyStep::Direct])) {
        assert_eq!(
            steps
                .first()
                .and_then(ProxyStep::endpoint)
                .map(|e| e.authority()),
            Some("fallback.example:9000".to_owned()),
            "{steps:?}"
        );
    }
}

#[test]
fn wpad_is_refused_until_the_caller_turns_it_on() {
    let resolver = resolver();
    assert!(!resolver.wpad());
    let url = Url::parse("http://unused.invalid/wpad.dat").unwrap();
    for source in [
        WinHttpPacSource::AutoDetect,
        WinHttpPacSource::AutoDetectThenUrl(url),
    ] {
        let result = resolver.resolve(&target(), &source);
        assert!(
            matches!(
                result,
                Err(Error::PacNotSupported {
                    mode: proxy_watch::AutoConfigMode::Wpad
                })
            ),
            "{source:?}: {result:?}"
        );
    }
    let result = resolver.resolve_config(&config(SourceRecord::auto_detect(SOURCE)), &target());
    assert!(
        matches!(
            result,
            Err(Error::PacNotSupported {
                mode: proxy_watch::AutoConfigMode::Wpad
            })
        ),
        "{result:?}"
    );
}

const SOURCE: ProxyConfigSource = ProxyConfigSource::Registry;

fn config(record: SourceRecord) -> ProxyConfig {
    ProxyConfig::from_records(vec![record])
}

#[test]
fn resolve_config_answers_the_modes_plain_resolve_refuses() {
    let server = PacServer::start(
        "function FindProxyForURL(url, host) { return 'PROXY snapshot.example:8080'; }",
    );
    let snapshot = config(SourceRecord::pac(SOURCE, server.url()));

    assert!(matches!(
        resolve(&snapshot, &target()),
        Err(Error::PacNotSupported { .. })
    ));

    let steps = resolver()
        .resolve_config(&snapshot, &target())
        .expect("the native resolver needs no script from the caller");
    assert_eq!(
        steps[0].endpoint().unwrap().authority(),
        "snapshot.example:8080"
    );
}

#[test]
fn resolve_config_delegates_the_non_pac_modes_verbatim() {
    let resolver = resolver();

    let direct = config(SourceRecord::direct(SOURCE));
    assert_eq!(
        resolver.resolve_config(&direct, &target()).unwrap(),
        vec![ProxyStep::Direct]
    );

    let manual = config(parse::windows_manual(
        SOURCE,
        "http=p.example:8080",
        "<local>",
    ));
    let url = target();
    assert_eq!(
        resolver.resolve_config(&manual, &url).unwrap(),
        resolve(&manual, &url).unwrap()
    );
    assert_eq!(
        resolver.resolve_config(&manual, &url).unwrap()[0]
            .endpoint()
            .unwrap()
            .authority(),
        "p.example:8080"
    );

    let intranet = Url::parse("http://intranet/").unwrap();
    assert_eq!(
        resolver.resolve_config(&manual, &intranet).unwrap(),
        vec![ProxyStep::Direct]
    );
}

#[test]
fn an_inline_script_is_refused_because_winhttp_takes_no_body() {
    let snapshot = config(SourceRecord::pac_inline(
        SOURCE,
        "function FindProxyForURL(u, h) { return 'DIRECT'; }".to_owned(),
    ));

    let error = resolver()
        .resolve_config(&snapshot, &target())
        .expect_err("WinHTTP has no entry point taking a script body");
    assert!(
        matches!(
            error,
            Error::PacNotSupported {
                mode: proxy_watch::AutoConfigMode::PacInline
            }
        ),
        "{error:?}"
    );

    let error = resolver()
        .resolve_config(
            &snapshot,
            &Url::parse("mailto:someone@example.net").unwrap(),
        )
        .expect_err("a body WinHTTP cannot take is refused with or without a host");
    assert!(
        matches!(
            error,
            Error::PacNotSupported {
                mode: proxy_watch::AutoConfigMode::PacInline
            }
        ),
        "{error:?}"
    );
}

fn static_proxy() -> ManualProxy {
    parse::windows_manual(SOURCE, "127.0.0.1:18080", "<local>")
        .settings
        .manual
        .expect("static proxies")
}

fn with_beside(
    mut record: SourceRecord,
    pac_url: Option<Url>,
    with_static_proxy: bool,
) -> ProxyConfig {
    if let Some(url) = pac_url {
        record.settings.pac = Some(PacSource::Url(url));
    }
    if with_static_proxy {
        record.settings.manual = Some(static_proxy());
    }
    ProxyConfig::from_records(vec![record])
}

#[test]
fn an_undownloadable_pac_url_falls_back_to_the_static_proxy_beside_it() {
    let port = {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let pac = SourceRecord::pac(
        SOURCE,
        Url::parse(&format!("http://127.0.0.1:{port}/missing.pac")).unwrap(),
    );

    let steps = resolver()
        .resolve_config(&with_beside(pac.clone(), None, true), &target())
        .expect("the static proxy beside the PAC URL answers");
    assert_eq!(
        steps[0].endpoint().map(|endpoint| endpoint.authority()),
        Some("127.0.0.1:18080".to_owned()),
        "{steps:?}"
    );

    let alone = resolver().resolve_config(&config(pac), &target());
    assert!(
        matches!(alone, Err(Error::Io { .. } | Error::PacEvaluation { .. })),
        "a snapshot with nothing beside its PAC URL has nothing to fall back to: {alone:?}"
    );
}

#[test]
fn auto_detect_then_an_undownloadable_url_reports_one_of_two_failures() {
    let port = {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let url = Url::parse(&format!("http://127.0.0.1:{port}/missing.pac")).unwrap();
    let resolver = resolver().with_wpad(true);

    let wpad_alone = resolver.resolve(&target(), &WinHttpPacSource::AutoDetect);
    let then_url = resolver.resolve(&target(), &WinHttpPacSource::AutoDetectThenUrl(url.clone()));
    let snapshot = with_beside(SourceRecord::auto_detect(SOURCE), Some(url), false);
    let through_snapshot = resolver.resolve_config(&snapshot, &target());
    let code = |result: &Result<Vec<ProxyStep>, Error>| match result {
        Err(Error::Io { source, .. }) => source.raw_os_error(),
        _ => None,
    };
    println!(
        "MEASURE auto-detect then an undownloadable URL: WPAD alone {wpad_alone:?}; \
         AutoDetectThenUrl {then_url:?} (code {:?}); resolve_config {through_snapshot:?}",
        code(&then_url)
    );

    if matches!(wpad_alone.as_deref(), Ok([ProxyStep::Direct])) {
        assert!(
            matches!(then_url.as_deref(), Ok([ProxyStep::Direct]))
                || code(&then_url) == Some(12167),
            "neither the WPAD miss nor the download failure: {then_url:?}"
        );
    }
}

#[test]
fn auto_detect_with_a_static_proxy_beside_it_does_not_answer_a_bare_direct() {
    let shared = give_up_resolver().with_wpad(true);
    let unreachable = Url::parse("http://192.0.2.1/proxy.pac").unwrap();
    for (name, pac_url, attempts) in [
        ("static proxy", None, 1),
        (
            "unreachable PAC URL, then static proxy",
            Some(unreachable),
            3,
        ),
    ] {
        let snapshot = with_beside(SourceRecord::auto_detect(SOURCE), pac_url, true);
        for attempt in 1..=attempts {
            let result = shared.resolve_config(&snapshot, &target());
            assert!(
                !matches!(&result, Ok(steps) if steps == &[ProxyStep::Direct]),
                "{name}, attempt {attempt}: auto-detect must not discard the static proxy \
                 configured beside it: {result:?}"
            );
        }
    }
}

#[test]
fn auto_detect_tries_the_pac_url_beside_it_before_the_static_proxy() {
    let server = PacServer::start(
        "function FindProxyForURL(url, host) { return 'PROXY fallback.example:9000'; }",
    );
    let resolver = resolver().with_wpad(true);
    let wpad_alone = resolver.resolve(&target(), &WinHttpPacSource::AutoDetect);

    let snapshot = with_beside(SourceRecord::auto_detect(SOURCE), Some(server.url()), true);
    let steps = resolver
        .resolve_config(&snapshot, &target())
        .expect("the PAC URL beside auto-detect is reachable");

    if matches!(wpad_alone.as_deref(), Ok([ProxyStep::Direct])) {
        assert_eq!(
            steps
                .first()
                .and_then(ProxyStep::endpoint)
                .map(|e| e.authority()),
            Some("fallback.example:9000".to_owned()),
            "the PAC URL answers before the static proxy: {steps:?}"
        );
    }
}

#[test]
fn a_url_without_a_host_never_reaches_winhttp() {
    let server = PacServer::start("function FindProxyForURL(url, host) { return 'PROXY p:1'; }");
    let snapshot = config(SourceRecord::pac(SOURCE, server.url()));

    let steps = resolver()
        .resolve_config(
            &snapshot,
            &Url::parse("mailto:someone@example.net").unwrap(),
        )
        .expect("a URL with no host has no destination to proxy");
    assert_eq!(steps, vec![ProxyStep::Direct]);

    let mut emptied = Url::parse("socks5://host:1080/path").unwrap();
    emptied
        .set_host(None)
        .expect("a non-special scheme may drop its host");
    let steps = resolver()
        .resolve_config(&snapshot, &emptied)
        .expect("an empty host is still no destination to proxy");
    assert_eq!(steps, vec![ProxyStep::Direct]);

    let wpad = config(SourceRecord::auto_detect(SOURCE));
    for url in [Url::parse("mailto:someone@example.net").unwrap(), emptied] {
        let steps = resolver()
            .resolve_config(&wpad, &url)
            .expect("auto-detect has nothing to discover for a hostless URL");
        assert_eq!(steps, vec![ProxyStep::Direct], "{url}");
    }
}

#[test]
fn a_resolver_may_be_shared_between_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<WinHttpPacResolver>();

    let server = PacServer::start(
        "function FindProxyForURL(url, host) { return 'PROXY shared.example:8080'; }",
    );
    let source = WinHttpPacSource::Url(server.url());
    let shared = Arc::new(resolver());

    let handles: Vec<_> = (0..4)
        .map(|_| {
            let shared = Arc::clone(&shared);
            let source = source.clone();
            thread::spawn(move || {
                shared
                    .resolve(&target(), &source)
                    .expect("concurrent resolution")
            })
        })
        .collect();

    for handle in handles {
        let steps = handle.join().expect("the worker must not panic");
        assert_eq!(
            steps[0].endpoint().unwrap().authority(),
            "shared.example:8080"
        );
    }
}

#[test]
fn the_default_budget_is_reported() {
    let resolver = WinHttpPacResolver::new().expect("opening a WinHTTP session");
    assert_eq!(
        resolver.timeout(),
        proxy_watch::pac::DEFAULT_WINHTTP_PAC_TIMEOUT
    );
}

#[test]
fn sources_map_onto_the_auto_config_modes() {
    let url = Url::parse("http://wpad.corp.example/proxy.pac").unwrap();
    assert_eq!(
        WinHttpPacSource::from_effective(SourceRecord::pac(SOURCE, url.clone()).effective()),
        Some(WinHttpPacSource::Url(url))
    );
    assert_eq!(
        WinHttpPacSource::from_effective(SourceRecord::auto_detect(SOURCE).effective()),
        Some(WinHttpPacSource::AutoDetect)
    );
    assert_eq!(
        WinHttpPacSource::from_effective(SourceRecord::direct(SOURCE).effective()),
        None
    );
    assert_eq!(
        WinHttpPacSource::from_effective(
            SourceRecord::pac_inline(SOURCE, String::new()).effective()
        ),
        None
    );
}

#[test]
fn a_pac_resolver_hands_a_url_mode_to_winhttp() {
    let server = PacServer::start(
        "function FindProxyForURL(url, host) { return 'PROXY native.example:8080'; }",
    );
    let resolver = PacResolver::new(PacPolicy::new()).with_native(resolver());
    let steps = resolver
        .resolve_config(
            &config(SourceRecord::pac(SOURCE, server.url())),
            &target(),
            None,
        )
        .expect("WinHTTP downloads the script the mode names");
    assert_eq!(
        steps[0].endpoint().unwrap().authority(),
        "native.example:8080"
    );
}

#[test]
fn a_pac_resolver_reports_a_native_failure_without_falling_back() {
    let port = {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let url = Url::parse(&format!("http://127.0.0.1:{port}/missing.pac")).unwrap();
    let error = PacResolver::new(PacPolicy::new())
        .with_native(give_up_resolver())
        .resolve_config(
            &ProxyConfig::from_records(vec![SourceRecord::pac(ProxyConfigSource::Caller, url)]),
            &target(),
            None,
        )
        .expect_err("an undownloadable script must not resolve");
    assert!(
        matches!(
            error,
            Error::PacTimeout { .. } | Error::Io { .. } | Error::PacEvaluation { .. }
        ),
        "{error:?}"
    );
}

#[test]
fn a_pac_resolver_keeps_script_bodies_away_from_winhttp() {
    let server = PacServer::start(
        "function FindProxyForURL(url, host) { return 'PROXY native.example:8080'; }",
    );
    let resolver = PacResolver::new(PacPolicy::new()).with_native(resolver());
    let inline = config(SourceRecord::pac_inline(
        SOURCE,
        "function FindProxyForURL(u, h) { return 'PROXY inline.example:1'; }".to_owned(),
    ));
    let supplied =
        PacScript::new("function FindProxyForURL(u, h) { return 'PROXY supplied.example:1'; }");

    #[cfg(pac_quickjs)]
    {
        let steps = resolver.resolve_config(&inline, &target(), None).unwrap();
        assert_eq!(steps[0].endpoint().unwrap().authority(), "inline.example:1");
        let steps = resolver
            .resolve_config(
                &config(SourceRecord::pac(SOURCE, server.url())),
                &target(),
                Some(&supplied),
            )
            .unwrap();
        assert_eq!(
            steps[0].endpoint().unwrap().authority(),
            "supplied.example:1"
        );
    }
    #[cfg(not(pac_quickjs))]
    {
        let error = resolver
            .resolve_config(&inline, &target(), None)
            .unwrap_err();
        assert!(matches!(error, Error::PacEngineUnavailable), "{error:?}");
        let error = resolver
            .resolve_config(
                &config(SourceRecord::pac(SOURCE, server.url())),
                &target(),
                Some(&supplied),
            )
            .unwrap_err();
        assert!(matches!(error, Error::PacEngineUnavailable), "{error:?}");
    }
}
