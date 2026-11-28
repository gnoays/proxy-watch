use proxy_watch::{
    Error, ProxyConfigSource, ProxyEnv, ProxyScheme, RejectedValue, RejectionKind, RejectionSource,
    Scheme, SourceRecord,
};

fn rejected_texts(values: &[RejectedValue]) -> Vec<&str> {
    values.iter().map(RejectedValue::redacted_input).collect()
}

fn env(vars: &[(&str, &str)]) -> ProxyEnv {
    ProxyEnv::from_vars(vars.iter().copied()).expect("environment should parse")
}

#[test]
fn lowercase_wins_over_uppercase() {
    let cases: &[(&[(&str, &str)], &str)] = &[
        (&[("http_proxy", "lower:80")], "lower:80"),
        (&[("HTTP_PROXY", "upper:80")], "upper:80"),
        (
            &[("http_proxy", "lower:80"), ("HTTP_PROXY", "upper:80")],
            "lower:80",
        ),
    ];
    for (vars, expected) in cases {
        let endpoint = env(vars)
            .entry_for(Scheme::Http)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority();
        assert_eq!(&endpoint, expected, "{vars:?}");
    }
}

#[test]
fn an_empty_lowercase_value_hides_the_uppercase_one() {
    let e = env(&[("http_proxy", ""), ("HTTP_PROXY", "upper:80")]);
    assert_eq!(e.per_scheme().get(&Scheme::Http), None);
    assert!(
        e.entry_for(Scheme::Http)
            .and_then(|entry| entry.endpoint())
            .is_none()
    );
    let e = env(&[
        ("http_proxy", "p:80"),
        ("no_proxy", ""),
        ("NO_PROXY", "a.example"),
    ]);
    assert!(!e.bypass().matches_authority("a.example"));
    let e = env(&[("http_proxy", "p:80"), ("NO_PROXY", "a.example")]);
    assert!(e.bypass().matches_authority("a.example"));
}

#[test]
fn every_scheme_variable_is_read() {
    let e = env(&[
        ("http_proxy", "h:1"),
        ("https_proxy", "h:2"),
        ("ftp_proxy", "h:3"),
        ("all_proxy", "h:4"),
    ]);
    assert_eq!(
        e.entry_for(Scheme::Http)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority(),
        "h:1"
    );
    assert_eq!(
        e.entry_for(Scheme::Https)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority(),
        "h:2"
    );
    assert_eq!(
        e.entry_for(Scheme::Ftp)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority(),
        "h:3"
    );
    assert_eq!(
        e.entry_for(Scheme::All)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority(),
        "h:4"
    );
}

#[test]
fn all_proxy_is_only_a_fallback() {
    let e = env(&[("http_proxy", "specific:1"), ("all_proxy", "fallback:2")]);
    assert_eq!(
        e.entry_for(Scheme::Http)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority(),
        "specific:1"
    );
    assert_eq!(
        e.entry_for(Scheme::Https)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority(),
        "fallback:2"
    );
}

#[test]
fn an_empty_value_leaves_the_scheme_to_all_proxy() {
    let e = env(&[("http_proxy", ""), ("all_proxy", "fallback:2")]);
    assert_eq!(e.per_scheme().get(&Scheme::Http), None);
    assert_eq!(
        e.entry_for(Scheme::Http)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority(),
        "fallback:2"
    );
}

#[test]
fn a_value_that_is_only_whitespace_is_unset_and_not_rejected() {
    let e = env(&[("http_proxy", " \t "), ("all_proxy", "fallback:2")]);
    assert_eq!(e.per_scheme().get(&Scheme::Http), None);
    assert!(e.rejected().is_empty(), "{:?}", e.rejected());
    assert_eq!(
        e.entry_for(Scheme::Http)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority(),
        "fallback:2"
    );
}

#[test]
fn scheme_and_credentials_are_extracted() {
    let e = env(&[("all_proxy", "socks5h://user:p%40ss@[::1]")]);
    let endpoint = e
        .entry_for(Scheme::All)
        .and_then(|entry| entry.endpoint())
        .unwrap();
    assert_eq!(endpoint.scheme, ProxyScheme::Socks5h);
    assert_eq!(endpoint.port, 1080);
    assert_eq!(endpoint.authority(), "[::1]:1080");
    let auth = endpoint.auth.as_ref().unwrap();
    assert_eq!(auth.username(), "user");
    assert_eq!(auth.password(), Some("p@ss"));
}

#[test]
fn a_bare_host_takes_port_80_whatever_the_scheme() {
    let e = env(&[("http_proxy", "plain.corp"), ("https_proxy", "secure.corp")]);
    assert_eq!(
        e.entry_for(Scheme::Http)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority(),
        "plain.corp:80"
    );
    assert_eq!(
        e.entry_for(Scheme::Https)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority(),
        "secure.corp:80"
    );
}

#[test]
fn no_proxy_is_parsed() {
    for name in ["no_proxy", "NO_PROXY"] {
        let e = env(&[("http_proxy", "h:1"), (name, ".example.com,10.0.0.0/8")]);
        assert!(e.bypass().matches_authority("www.example.com"));
        assert!(e.bypass().matches_authority("10.1.2.3:443"));
        assert!(!e.bypass().matches_authority("example.net"));
    }
}

#[test]
fn a_malformed_no_proxy_entry_does_not_break_from_vars() {
    let e = ProxyEnv::from_vars([
        ("http_proxy", "h:1"),
        (
            "no_proxy",
            "good.example,https://bad.example,also-good.example",
        ),
    ])
    .expect("a malformed no_proxy entry must not fail the whole snapshot");

    assert!(e.bypass().matches_authority("good.example"));
    assert!(e.bypass().matches_authority("also-good.example"));
    assert_eq!(
        rejected_texts(&e.bypass().rejected),
        ["https://bad.example"]
    );

    assert_eq!(
        e.entry_for(Scheme::Http)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority(),
        "h:1"
    );
}

#[test]
fn a_dropped_exclusion_and_a_dropped_endpoint_are_recorded_in_different_places() {
    let bad_exclusion_only = env(&[("http_proxy", "h:1"), ("no_proxy", "https://bad")]);
    assert!(
        bad_exclusion_only.rejected().is_empty(),
        "an exclusion is not an endpoint: {:?}",
        rejected_texts(bad_exclusion_only.rejected())
    );
    assert_eq!(
        rejected_texts(&bad_exclusion_only.bypass().rejected),
        ["https://bad"]
    );

    let bad_endpoint_only = env(&[("http_proxy", "h:-1"), ("no_proxy", "good.example")]);
    assert_eq!(rejected_texts(bad_endpoint_only.rejected()), ["h:-1"]);
    assert!(bad_endpoint_only.bypass().rejected.is_empty());

    let record = bad_exclusion_only.to_record();
    assert!(record.rejected().is_empty());
    let manual = record.settings.manual.as_ref().expect("static proxies");
    assert_eq!(rejected_texts(&manual.bypass.rejected), ["https://bad"]);
}

#[test]
fn a_malformed_http_proxy_does_not_break_from_vars() {
    let e = ProxyEnv::from_vars([
        ("http_proxy", "not a host with spaces"),
        ("https_proxy", "h:2"),
        ("no_proxy", ".example.com"),
    ])
    .expect("a malformed http_proxy entry must not fail the whole snapshot");

    assert_eq!(
        e.entry_for(Scheme::Https)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority(),
        "h:2"
    );
    assert!(e.bypass().matches_authority("api.example.com"));
    assert!(
        e.entry_for(Scheme::Http)
            .and_then(|entry| entry.endpoint())
            .is_none()
    );
    assert_eq!(
        rejected_texts(e.rejected()),
        ["not a host with spaces"],
        "the dropped http_proxy value must be recorded on ProxyEnv::rejected"
    );
    assert_eq!(e.rejected()[0].kind(), RejectionKind::InvalidProxyEndpoint);
    assert_eq!(
        e.rejected()[0].source(),
        &RejectionSource::EnvironmentVariable("http_proxy".to_owned())
    );
}

#[test]
fn a_malformed_scheme_value_is_masked_in_rejected() {
    let e = ProxyEnv::from_vars([("http_proxy", "http://alice:hunter2@bad host:8080")])
        .expect("a malformed http_proxy entry must not fail the whole snapshot");

    assert_eq!(
        rejected_texts(e.rejected()),
        ["http://***@bad host:8080"],
        "the userinfo must be masked, never the raw text"
    );
}

#[test]
fn every_scheme_value_malformed_still_records_every_drop() {
    let e = ProxyEnv::from_vars([
        ("http_proxy", "not a host with spaces"),
        ("https_proxy", "also not a host"),
    ])
    .expect("malformed *_proxy values must not fail the whole snapshot");

    assert!(
        e.entry_for(Scheme::Http)
            .and_then(|entry| entry.endpoint())
            .is_none()
    );
    assert!(
        e.entry_for(Scheme::Https)
            .and_then(|entry| entry.endpoint())
            .is_none()
    );
    assert_eq!(
        rejected_texts(e.rejected()),
        ["not a host with spaces", "also not a host"]
    );
    assert!(!e.is_empty());
    let record = e.to_record();
    assert!(!record.effective().is_direct());
    assert_eq!(
        rejected_texts(record.rejected()),
        ["not a host with spaces", "also not a host"]
    );
}

#[test]
fn empty_environment_is_direct() {
    let e = env(&[("PATH", "/usr/bin")]);
    assert!(e.is_empty());
    assert!(e.to_record().effective().is_direct());
    assert!(e.to_config().effective().is_direct());
}

#[test]
fn a_snapshot_converted_to_a_config_is_attributed_to_the_environment() {
    for vars in [&[("PATH", "/usr/bin")][..], &[("http_proxy", "h:1")][..]] {
        let config = env(vars).to_config();
        assert_eq!(
            config
                .source(ProxyConfigSource::Env)
                .map(SourceRecord::effective),
            Some(config.effective()),
            "{vars:?}"
        );
        assert_eq!(config.sources.len(), 1, "{vars:?}");
    }
}

#[test]
fn a_config_carries_the_instant_the_environment_was_read() {
    let e = env(&[("http_proxy", "h:1")]);
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert_eq!(e.to_config().captured_at, e.captured_at());
}

#[test]
fn cgi_environment_refuses_http_proxy_in_any_case() {
    for name in ["HTTP_PROXY", "http_proxy", "Http_Proxy"] {
        let result = ProxyEnv::from_vars([("REQUEST_METHOD", "GET"), (name, "http://evil:8080")]);
        match result {
            Err(Error::CgiHttpProxy { variable }) => assert_eq!(variable, name),
            other => panic!("{name} should have been refused, got {other:?}"),
        }
    }
}

#[test]
fn cgi_environment_still_allows_https_and_no_proxy() {
    let e = env(&[
        ("REQUEST_METHOD", "POST"),
        ("HTTPS_PROXY", "secure:8443"),
        ("NO_PROXY", ".internal"),
    ]);
    assert_eq!(
        e.entry_for(Scheme::Https)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority(),
        "secure:8443"
    );
    assert!(e.bypass().matches_authority("api.internal"));
}

#[test]
fn cgi_environment_refuses_an_empty_http_proxy_too() {
    let result = ProxyEnv::from_vars([
        ("REQUEST_METHOD", "GET"),
        ("http_proxy", ""),
        ("all_proxy", "http://corp-proxy:8080"),
    ]);
    match result {
        Err(Error::CgiHttpProxy { variable }) => assert_eq!(variable, "http_proxy"),
        other => panic!("an empty http_proxy should have been refused, got {other:?}"),
    }
}

#[test]
fn an_empty_request_method_is_not_a_cgi_environment() {
    let e = env(&[("REQUEST_METHOD", ""), ("http_proxy", "http://corp:8080")]);
    assert_eq!(
        e.entry_for(Scheme::Http)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority(),
        "corp:8080"
    );
}

#[test]
fn a_mixed_case_scheme_variable_is_read_on_windows_only() {
    let e = env(&[("Http_Proxy", "http://mixed:8080")]);
    let found = e
        .entry_for(Scheme::Http)
        .and_then(|entry| entry.endpoint())
        .map(|e| e.authority());
    if cfg!(windows) {
        assert_eq!(found.as_deref(), Some("mixed:8080"));
    } else {
        assert_eq!(found, None, "a case-sensitive OS must not fold the two");
    }
}

#[test]
fn the_conventional_spellings_still_come_first() {
    let e = env(&[
        ("Http_Proxy", "http://mixed:8080"),
        ("HTTP_PROXY", "http://upper:8080"),
    ]);
    assert_eq!(
        e.entry_for(Scheme::Http)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority(),
        "upper:8080"
    );

    let e = env(&[
        ("Http_Proxy", "http://mixed:8080"),
        ("HTTP_PROXY", "http://upper:8080"),
        ("http_proxy", "http://lower:8080"),
    ]);
    assert_eq!(
        e.entry_for(Scheme::Http)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .authority(),
        "lower:8080"
    );
}

#[test]
fn the_spelling_that_wins_the_windows_fold_is_deterministic() {
    for _ in 0..8 {
        let e = env(&[
            ("HTTP_Proxy", "http://first:1"),
            ("Http_proxy", "http://second:2"),
        ]);
        let found = e
            .entry_for(Scheme::Http)
            .and_then(|entry| entry.endpoint())
            .map(|e| e.authority());
        if cfg!(windows) {
            assert_eq!(found.as_deref(), Some("first:1"));
        } else {
            assert_eq!(found, None, "a case-sensitive OS must not fold the two");
        }
    }
}

#[test]
fn the_refused_variable_name_is_deterministic() {
    for _ in 0..8 {
        let result = ProxyEnv::from_vars([
            ("REQUEST_METHOD", "GET"),
            ("HTTP_PROXY", "http://a:8080"),
            ("http_proxy", "http://b:8080"),
        ]);
        match result {
            Err(Error::CgiHttpProxy { variable }) => assert_eq!(variable, "HTTP_PROXY"),
            other => panic!("expected a CGI refusal, got {other:?}"),
        }
    }
}

#[test]
fn a_name_given_twice_keeps_its_first_value() {
    let env = env(&[
        ("http_proxy", "http://first.example:1"),
        ("http_proxy", "http://second.example:2"),
    ]);
    assert_eq!(
        env.entry_for(Scheme::Http)
            .and_then(|entry| entry.endpoint())
            .unwrap()
            .host
            .to_string(),
        "first.example"
    );
}

#[test]
fn equality_ignores_the_timestamp() {
    let a = env(&[("http_proxy", "h:1")]);
    std::thread::sleep(std::time::Duration::from_millis(20));
    let b = env(&[("http_proxy", "h:1")]);
    assert_ne!(a.captured_at(), b.captured_at());
    assert_eq!(a, b);
    assert_ne!(env(&[("http_proxy", "h:1")]), env(&[("http_proxy", "h:2")]));
    assert_ne!(
        env(&[("no_proxy", "a.example")]),
        env(&[("no_proxy", "b.example")])
    );
    assert_ne!(
        env(&[("http_proxy", "h:1")]),
        env(&[("http_proxy", "h:1"), ("https_proxy", "http://[bad")])
    );
}

#[test]
fn debug_prints_the_schemes_in_a_fixed_order() {
    for _ in 0..8 {
        let rendered = format!(
            "{:?}",
            env(&[
                ("all_proxy", "e:5"),
                ("ftp_proxy", "c:3"),
                ("https_proxy", "b:2"),
                ("http_proxy", "a:1"),
            ])
        );
        let mut at = 0;
        for scheme in [Scheme::Http, Scheme::Https, Scheme::Ftp, Scheme::All] {
            let name = format!("{scheme:?}:");
            let found = rendered[at..]
                .find(&name)
                .unwrap_or_else(|| panic!("{name} out of order or missing in {rendered}"));
            at += found + name.len();
        }
    }
}

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(any(windows, unix))]
#[test]
fn from_env_survives_a_variable_that_is_not_valid_unicode() {
    const BROKEN_VAR: &str = "PROXY_WATCH_TEST_INVALID_UNICODE";

    let _lock = env_lock();

    // SAFETY: mutating the process environment is only sound while no other thread is
    // concurrently reading or writing it. `ENV_LOCK` is held for the rest of this test and
    // the test in this binary that reads the environment takes it too; no
    // watcher (and hence no backend thread of this crate's that reads process env on
    // Linux) is constructed here at all. `BROKEN_VAR` is a name unique to this test.
    unsafe {
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            std::env::set_var(BROKEN_VAR, std::ffi::OsString::from_wide(&[0xD800]));
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            std::env::set_var(BROKEN_VAR, std::ffi::OsString::from_vec(vec![0xFF]));
        }
    }

    let result = ProxyEnv::from_env();

    // SAFETY: see above.
    unsafe {
        std::env::remove_var(BROKEN_VAR);
    }

    result.expect("a variable that is not valid Unicode must not fail the whole snapshot");
}
