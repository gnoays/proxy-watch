#![cfg(feature = "pac")]

use proxy_watch::pac::{PacPolicy, PacRequirement, PacResolver, PacScript, requirement};
use proxy_watch::{
    Error, ProxyConfig, ProxyConfigSource, SourceRecord, Url, resolve, resolve_with_pac,
};

const SOURCE: ProxyConfigSource = ProxyConfigSource::Registry;

fn config(record: SourceRecord) -> ProxyConfig {
    ProxyConfig::from_records(vec![record])
}

fn pac_url() -> Url {
    Url::parse("http://wpad.corp.example/proxy.pac").unwrap()
}

#[test]
fn a_url_mode_asks_the_caller_to_fetch() {
    let record = SourceRecord::pac(SOURCE, pac_url());
    assert_eq!(
        requirement(record.effective()),
        PacRequirement::Fetch(&pac_url())
    );

    let error = resolve_with_pac(
        &config(record),
        &Url::parse("http://example.net/").unwrap(),
        None,
        &PacPolicy::new(),
    )
    .unwrap_err();
    match error {
        Error::PacFetchRequired { url } => assert_eq!(url, pac_url()),
        other => panic!("unexpected error: {other:?}"),
    }
}

type Asked = std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>;

struct Recording(Asked);

impl proxy_watch::pac::PacEvaluator for Recording {
    fn evaluate(
        &self,
        _: &PacScript,
        url: &Url,
        host: &str,
    ) -> Result<Vec<proxy_watch::ProxyStep>, Error> {
        self.0
            .lock()
            .unwrap()
            .push((url.to_string(), host.to_owned()));
        Ok(vec![proxy_watch::ProxyStep::Direct])
    }
}

#[test]
fn a_pac_resolver_hands_the_js_arms_to_an_attached_evaluator() {
    let asked = Asked::default();
    let resolver = PacResolver::new(PacPolicy::new()).with_evaluator(Recording(asked.clone()));
    let target = Url::parse("http://user:secret@example.net/a#frag").unwrap();
    let proxy = "function FindProxyForURL() { return 'PROXY p.example:1'; }";

    let inline = config(SourceRecord::pac_inline(SOURCE, proxy.to_owned()));
    assert!(resolver.resolve_config(&inline, &target, None).unwrap()[0].is_direct());
    let fetched = PacScript::new(proxy);
    let by_url = config(SourceRecord::pac(SOURCE, pac_url()));
    assert!(
        resolver
            .resolve_config(&by_url, &target, Some(&fetched))
            .unwrap()[0]
            .is_direct()
    );
    assert!(matches!(
        resolver.resolve_config(&by_url, &target, None),
        Err(Error::PacFetchRequired { .. })
    ));

    let seen = asked.lock().unwrap().clone();
    let expected = ("http://example.net/a".to_owned(), "example.net".to_owned());
    assert_eq!(seen, vec![expected.clone(), expected]);
}

#[test]
fn a_pac_resolver_with_nothing_attached_asks_what_resolve_with_pac_asks() {
    let resolver = PacResolver::new(PacPolicy::new());
    let target = Url::parse("http://example.net/").unwrap();

    match resolver.resolve_config(&config(SourceRecord::pac(SOURCE, pac_url())), &target, None) {
        Err(Error::PacFetchRequired { url }) => assert_eq!(url, pac_url()),
        other => panic!("unexpected: {other:?}"),
    }
    let error = resolver
        .resolve_config(&config(SourceRecord::auto_detect(SOURCE)), &target, None)
        .unwrap_err();
    assert!(
        matches!(
            error,
            Error::PacNotSupported {
                mode: proxy_watch::AutoConfigMode::Wpad
            }
        ),
        "{error:?}"
    );

    let hostless = Url::parse("mailto:someone@example.net").unwrap();
    for record in [
        SourceRecord::pac(SOURCE, pac_url()),
        SourceRecord::auto_detect(SOURCE),
        SourceRecord::pac_inline(
            SOURCE,
            "function FindProxyForURL(u, h) { return 'PROXY no:1'; }".into(),
        ),
    ] {
        assert_eq!(
            resolver
                .resolve_config(&config(record), &hostless, None)
                .unwrap(),
            [proxy_watch::ProxyStep::Direct]
        );
    }
}

#[test]
fn wpad_is_still_refused_without_a_script() {
    let error = resolve_with_pac(
        &config(SourceRecord::auto_detect(SOURCE)),
        &Url::parse("http://example.net/").unwrap(),
        None,
        &PacPolicy::new(),
    )
    .unwrap_err();
    assert!(
        matches!(
            error,
            Error::PacNotSupported {
                mode: proxy_watch::AutoConfigMode::Wpad
            }
        ),
        "{error:?}"
    );
    assert_eq!(
        requirement(SourceRecord::auto_detect(SOURCE).effective()),
        PacRequirement::Discover
    );
}

#[test]
fn an_inline_script_needs_no_fetch() {
    let script = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
    let record = SourceRecord::pac_inline(SOURCE, script.to_owned());
    assert_eq!(
        requirement(record.effective()),
        PacRequirement::Inline(script)
    );
    assert_eq!(
        PacScript::from_effective(record.effective())
            .as_ref()
            .map(PacScript::source),
        Some(script)
    );
}

#[test]
fn resolve_still_refuses_every_auto_config_mode() {
    let url = Url::parse("http://example.net/").unwrap();
    for (record, expected) in [
        (SourceRecord::pac(SOURCE, pac_url()), "pac"),
        (
            SourceRecord::pac_inline(SOURCE, "x".to_owned()),
            "pac-inline",
        ),
        (SourceRecord::auto_detect(SOURCE), "wpad"),
    ] {
        let error = resolve(&config(record), &url).unwrap_err();
        match error {
            Error::PacNotSupported { mode } => assert_eq!(mode.to_string(), expected),
            other => panic!("unexpected error: {other:?}"),
        }
    }
}

#[test]
fn resolve_with_pac_agrees_with_resolve_on_non_pac_modes() {
    let script = PacScript::new("function FindProxyForURL(u, h) { return 'PROXY never:1'; }");
    let policy = PacPolicy::new();
    let manual = proxy_watch::parse::windows_manual(SOURCE, "http=proxy.corp:8080", "<local>");

    for record in [SourceRecord::direct(SOURCE), manual] {
        let config = config(record);
        for target in [
            "http://example.net/",
            "http://intranet/",
            "https://example.net/",
        ] {
            let url = Url::parse(target).unwrap();
            assert_eq!(
                resolve_with_pac(&config, &url, Some(&script), &policy).unwrap(),
                resolve(&config, &url).unwrap(),
                "{target}"
            );
        }
    }
}

#[cfg(pac_quickjs)]
mod with_engine {
    use super::*;

    use std::time::Duration;

    use proxy_watch::ProxyStep;
    use proxy_watch::pac::{PacEvaluator, evaluate};

    const CORPORATE: &str = "
        function FindProxyForURL(url, host) {
            if (isPlainHostName(host)) { return 'DIRECT'; }
            if (dnsDomainIs(host, '.corp.example')) { return 'DIRECT'; }
            if (shExpMatch(host, '*.cdn.*')) { return 'DIRECT'; }
            return 'PROXY edge.corp.example:8080; DIRECT';
        }";

    fn policy() -> PacPolicy {
        PacPolicy::new().with_timeout(Some(Duration::from_secs(60)))
    }

    fn steps(record: SourceRecord, target: &str) -> Vec<ProxyStep> {
        resolve_with_pac(
            &config(record),
            &Url::parse(target).unwrap(),
            None,
            &policy(),
        )
        .unwrap()
    }

    #[test]
    fn an_inline_script_routes_a_real_request() {
        let record = SourceRecord::pac_inline(SOURCE, CORPORATE.to_owned());
        assert_eq!(
            steps(record.clone(), "http://intranet/"),
            [ProxyStep::Direct]
        );
        assert_eq!(
            steps(record.clone(), "http://wiki.corp.example/"),
            [ProxyStep::Direct]
        );
        assert_eq!(
            steps(record.clone(), "https://images.cdn.example/logo.png"),
            [ProxyStep::Direct]
        );

        let chain = steps(record.clone(), "https://[2001:db8::1]/index.html");
        assert_ne!(chain[0], ProxyStep::Direct, "{chain:?}");
        assert_eq!(
            chain[0].endpoint().unwrap().authority(),
            "edge.corp.example:8080"
        );

        let chain = steps(record, "https://example.net/index.html");
        assert_eq!(chain.len(), 2);
        assert_eq!(
            chain[0].endpoint().unwrap().authority(),
            "edge.corp.example:8080"
        );
        assert_eq!(chain[1], ProxyStep::Direct);
    }

    #[test]
    fn a_fetched_script_answers_a_url_mode() {
        let script = PacScript::new(CORPORATE);
        let chain = resolve_with_pac(
            &config(SourceRecord::pac(SOURCE, pac_url())),
            &Url::parse("https://example.net/").unwrap(),
            Some(&script),
            &policy(),
        )
        .unwrap();
        assert_eq!(
            chain[0].endpoint().unwrap().authority(),
            "edge.corp.example:8080"
        );
    }

    #[test]
    fn a_caller_supplied_script_overrides_an_inline_one() {
        let record = SourceRecord::pac_inline(
            SOURCE,
            "function FindProxyForURL(u, h) { return 'PROXY stale:1'; }".to_owned(),
        );
        let fresh = PacScript::new("function FindProxyForURL(u, h) { return 'PROXY fresh:1'; }");
        let chain = resolve_with_pac(
            &config(record),
            &Url::parse("http://example.net/").unwrap(),
            Some(&fresh),
            &policy(),
        )
        .unwrap();
        assert_eq!(chain[0].endpoint().unwrap().authority(), "fresh:1");
    }

    #[test]
    fn a_pac_resolver_runs_an_inline_script_and_prefers_a_supplied_one() {
        let resolver = PacResolver::new(policy());
        let target = Url::parse("http://example.net/").unwrap();
        let inline = config(SourceRecord::pac_inline(
            SOURCE,
            "function FindProxyForURL(u, h) { return 'PROXY inline:1'; }".to_owned(),
        ));
        let chain = resolver.resolve_config(&inline, &target, None).unwrap();
        assert_eq!(chain[0].endpoint().unwrap().authority(), "inline:1");

        let supplied =
            PacScript::new("function FindProxyForURL(u, h) { return 'PROXY supplied:1'; }");
        for record in [
            inline.sources[0].clone(),
            SourceRecord::pac(SOURCE, pac_url()),
            SourceRecord::auto_detect(SOURCE),
        ] {
            let chain = resolver
                .resolve_config(&config(record), &target, Some(&supplied))
                .unwrap();
            assert_eq!(chain[0].endpoint().unwrap().authority(), "supplied:1");
        }

        assert_eq!(
            resolver
                .resolve_config(
                    &config(SourceRecord::direct(SOURCE)),
                    &target,
                    Some(&supplied)
                )
                .unwrap(),
            [ProxyStep::Direct]
        );
        assert_eq!(
            resolver
                .resolve_config(
                    &config(SourceRecord::pac(SOURCE, pac_url())),
                    &Url::parse("data:text/plain,x").unwrap(),
                    Some(&supplied),
                )
                .unwrap(),
            [ProxyStep::Direct]
        );
    }

    #[test]
    fn a_hostless_url_never_reaches_the_script() {
        let record = SourceRecord::pac_inline(
            SOURCE,
            "function FindProxyForURL(u, h) { return 'PROXY nope:1'; }".to_owned(),
        );
        assert_eq!(steps(record, "data:text/plain,hello"), [ProxyStep::Direct]);
    }

    #[test]
    fn bypass_rules_do_not_apply_to_a_pac_result() {
        let mut record =
            proxy_watch::parse::windows_manual(SOURCE, "http=proxy.corp:8080", "intranet");
        record.settings.pac = Some(proxy_watch::PacSource::Inline(
            "function FindProxyForURL(u, h) { return 'PROXY always:8080'; }".to_owned(),
        ));
        assert!(
            record
                .settings
                .manual
                .as_ref()
                .unwrap()
                .bypass
                .matches_authority("intranet"),
            "the precondition: the manual side bypasses this host"
        );
        let chain = steps(record, "http://intranet/");
        assert_eq!(chain[0].endpoint().unwrap().authority(), "always:8080");
    }

    #[test]
    fn the_default_policy_blocks_dns_and_hides_the_local_address() {
        let script = PacScript::new(
            "function FindProxyForURL(url, host) {
                 var ip = dnsResolve(host);
                 if (ip != null) { return 'PROXY dns-leak:1'; }
                 if (isResolvable(host)) { return 'PROXY resolvable-leak:1'; }
                 if (isInNet(host, '0.0.0.0', '0.0.0.0')) { return 'PROXY innet-leak:1'; }
                 return 'PROXY ' + myIpAddress() + ':1';
             }",
        );
        let chain = evaluate(
            &script,
            &Url::parse("http://localhost/").unwrap(),
            &policy(),
        )
        .unwrap();
        assert_eq!(chain[0].endpoint().unwrap().authority(), "127.0.0.1:1");
    }

    #[test]
    fn a_syntax_error_is_reported_not_panicked() {
        let script = PacScript::new("function FindProxyForURL(url, host) { return 'DIRECT'");
        let error = evaluate(
            &script,
            &Url::parse("http://example.net/").unwrap(),
            &policy(),
        )
        .unwrap_err();
        assert!(matches!(error, Error::PacEvaluation { .. }), "{error:?}");
    }

    #[test]
    fn an_endless_script_is_stopped() {
        let script = PacScript::new("function FindProxyForURL(url, host) { for (;;) {} }");
        let policy = PacPolicy::new().with_timeout(Some(Duration::from_millis(250)));
        let started = std::time::Instant::now();
        let error = evaluate(
            &script,
            &Url::parse("http://example.net/").unwrap(),
            &policy,
        )
        .unwrap_err();
        assert!(matches!(error, Error::PacTimeout { .. }), "{error:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn the_evaluator_trait_is_usable_through_a_trait_object() {
        let evaluators: Vec<Box<dyn PacEvaluator>> =
            vec![Box::new(proxy_watch::pac::QuickJsEvaluator::new(policy()))];
        let script = PacScript::new("function FindProxyForURL(url, host) { return 'DIRECT'; }");
        for evaluator in evaluators {
            let steps = evaluator
                .evaluate(
                    &script,
                    &Url::parse("http://example.net/").unwrap(),
                    "example.net",
                )
                .unwrap();
            assert_eq!(steps, [ProxyStep::Direct]);
        }
    }
}

#[cfg(not(pac_quickjs))]
#[test]
fn without_an_engine_the_error_names_the_missing_feature() {
    let record = SourceRecord::pac_inline(
        SOURCE,
        "function FindProxyForURL(u, h) { return 'DIRECT'; }".to_owned(),
    );
    let error = resolve_with_pac(
        &config(record),
        &Url::parse("http://example.net/").unwrap(),
        None,
        &PacPolicy::new(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::PacEngineUnavailable), "{error:?}");

    let error = PacResolver::new(PacPolicy::new())
        .resolve_config(
            &config(SourceRecord::pac_inline(
                SOURCE,
                "function FindProxyForURL(u, h) { return 'DIRECT'; }".to_owned(),
            )),
            &Url::parse("http://example.net/").unwrap(),
            None,
        )
        .unwrap_err();
    assert!(matches!(error, Error::PacEngineUnavailable), "{error:?}");
}
