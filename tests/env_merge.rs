use std::collections::HashMap;
use std::time::{Duration, SystemTime};

use proxy_watch::{
    BypassRules, Effective, EnvPrecedence, ManualProxy, ProxyConfig, ProxyConfigSource,
    ProxyEndpoint, ProxyEntry, ProxyEnv, Scheme, SourceRecord, parse,
};

fn env(vars: &[(&str, &str)]) -> ProxyEnv {
    ProxyEnv::from_vars(vars.iter().copied()).expect("environment should parse")
}

fn manual(source: ProxyConfigSource, authority: &str) -> SourceRecord {
    let endpoint = ProxyEndpoint::parse(authority, 80).expect("endpoint should parse");
    let mut per_scheme = HashMap::new();
    per_scheme.insert(Scheme::Http, ProxyEntry::Use(endpoint));
    SourceRecord::manual(source, ManualProxy::new(per_scheme, BypassRules::new()))
}

fn os(authority: &str) -> ProxyConfig {
    ProxyConfig::from_records(vec![manual(ProxyConfigSource::Registry, authority)])
}

fn http_authority(effective: Effective<'_>) -> Option<String> {
    effective
        .manual()?
        .entry_for(Scheme::Http)
        .and_then(|entry| entry.endpoint())
        .map(|endpoint| endpoint.authority())
}

fn is_unusable(config: &ProxyConfig, scheme: Scheme) -> bool {
    matches!(
        config
            .effective()
            .manual()
            .and_then(|manual| manual.entry_for(scheme)),
        Some(ProxyEntry::Unusable(_))
    )
}

fn labels(config: &ProxyConfig) -> Vec<(ProxyConfigSource, Option<String>)> {
    config
        .sources
        .iter()
        .map(|record| (record.source, http_authority(record.effective())))
        .collect()
}

#[test]
fn an_unset_environment_changes_nothing() {
    let mut before = os("os.corp:8080");
    before.captured_at = SystemTime::now() + Duration::from_secs(3600);
    for precedence in [EnvPrecedence::BeforeSystem, EnvPrecedence::AfterSystem] {
        let after = before
            .clone()
            .with_env(&env(&[("PATH", "/usr/bin")]), precedence);
        assert_eq!(after, before, "{precedence:?}");
        assert_eq!(after.sources.len(), 1, "{precedence:?}");
        assert_eq!(after.captured_at, before.captured_at, "{precedence:?}");
    }
}

#[test]
fn precedence_decides_which_side_answers() {
    let os = os("os.corp:8080");
    let env = env(&[("http_proxy", "http://env.corp:3128")]);

    let env_first = os.clone().with_env(&env, EnvPrecedence::BeforeSystem);
    let os_first = os.with_env(&env, EnvPrecedence::AfterSystem);

    assert_eq!(
        http_authority(env_first.effective()).as_deref(),
        Some("env.corp:3128")
    );
    assert_eq!(
        http_authority(os_first.effective()).as_deref(),
        Some("os.corp:8080")
    );
    for merged in [&env_first, &os_first] {
        assert_eq!(merged.sources.len(), 2);
        assert!(merged.source(ProxyConfigSource::Env).is_some());
        assert!(merged.source(ProxyConfigSource::Registry).is_some());
    }
    assert_eq!(env_first.sources[0].source, ProxyConfigSource::Env);
    assert_eq!(os_first.sources[0].source, ProxyConfigSource::Registry);
}

#[test]
fn after_system_still_answers_when_no_os_source_exists() {
    let merged = ProxyConfig::direct().with_env(
        &env(&[("http_proxy", "http://env.corp:3128")]),
        EnvPrecedence::AfterSystem,
    );
    assert_eq!(
        http_authority(merged.effective()).as_deref(),
        Some("env.corp:3128")
    );
}

#[test]
fn a_degraded_read_stays_degraded_through_the_merge() {
    let merged = os("os.corp:8080")
        .with_unreadable(vec![ProxyConfigSource::WinHttpDefault])
        .with_env(
            &env(&[("http_proxy", "http://env.corp:3128")]),
            EnvPrecedence::BeforeSystem,
        );
    assert_eq!(merged.unreadable, vec![ProxyConfigSource::WinHttpDefault]);
}

#[test]
fn the_merged_snapshot_is_as_fresh_as_its_stalest_half() {
    let env = env(&[("http_proxy", "http://env.corp:3128")]);

    let mut stale_os = os("os.corp:8080");
    stale_os.captured_at = SystemTime::UNIX_EPOCH;
    let merged = stale_os.with_env(&env, EnvPrecedence::BeforeSystem);
    assert_eq!(merged.captured_at, SystemTime::UNIX_EPOCH);

    let mut fresh_os = os("os.corp:8080");
    fresh_os.captured_at = SystemTime::now() + Duration::from_secs(3600);
    let merged = fresh_os.with_env(&env, EnvPrecedence::BeforeSystem);
    assert_eq!(merged.captured_at, env.captured_at());
}

#[test]
fn a_kde_environment_source_does_not_stand_in_for_the_process_environment() {
    let kde =
        ProxyConfig::from_records(vec![SourceRecord::direct(ProxyConfigSource::KioslavercEnv)]);
    let merged = kde.with_env(
        &env(&[("http_proxy", "http://env.corp:3128")]),
        EnvPrecedence::BeforeSystem,
    );

    assert_eq!(
        http_authority(merged.effective()).as_deref(),
        Some("env.corp:3128")
    );
    assert!(merged.source(ProxyConfigSource::KioslavercEnv).is_some());
    assert_eq!(
        http_authority(
            merged
                .source(ProxyConfigSource::Env)
                .expect("env source")
                .effective()
        )
        .as_deref(),
        Some("env.corp:3128"),
        "the two sources must be reachable separately: {:?}",
        merged.sources
    );
}

#[test]
fn a_no_proxy_only_environment_is_a_configuration() {
    let e = env(&[("no_proxy", ".corp.example")]);
    assert!(e.is_empty(), "the precondition this control exists for");
    assert!(e.is_configured());

    let merged = os("os.corp:8080").with_env(&e, EnvPrecedence::BeforeSystem);
    assert!(
        merged.effective().is_direct(),
        "the environment answered, and its answer is direct: {:?}",
        merged.effective()
    );
    let record = merged.source(ProxyConfigSource::Env).expect("env source");
    let manual = record
        .settings
        .manual
        .as_ref()
        .unwrap_or_else(|| panic!("the no_proxy rules are in the record: {record:?}"));
    assert!(manual.per_scheme.is_empty());
    assert!(manual.bypass.matches_authority("api.corp.example"));
    assert_eq!(e.to_config().source(ProxyConfigSource::Env), Some(record));
    assert_eq!(
        http_authority(
            merged
                .source(ProxyConfigSource::Registry)
                .expect("os source")
                .effective()
        )
        .as_deref(),
        Some("os.corp:8080")
    );
}

#[test]
fn a_malformed_only_environment_takes_the_rank_a_valid_one_would() {
    let e = env(&[("http_proxy", "not a host with spaces")]);
    assert!(matches!(
        e.per_scheme().get(&Scheme::Http),
        Some(ProxyEntry::Unusable(_))
    ));
    assert_eq!(e.rejected().len(), 1);
    assert!(e.is_configured());

    let mut fresh_os = os("os.corp:8080");
    fresh_os.captured_at = SystemTime::now() + Duration::from_secs(3600);
    let merged = fresh_os.with_env(&e, EnvPrecedence::BeforeSystem);
    assert_eq!(merged.captured_at, e.captured_at());

    let os_off =
        || ProxyConfig::from_records(vec![SourceRecord::direct(ProxyConfigSource::Registry)]);
    for (name, base) in [
        ("no OS source", ProxyConfig::direct()),
        ("OS proxy", os("os.corp:8080")),
        ("OS proxy off", os_off()),
    ] {
        let merged = base.with_env(&e, EnvPrecedence::BeforeSystem);
        assert_eq!(merged.sources[0].source, ProxyConfigSource::Env, "{name}");
        assert!(is_unusable(&merged, Scheme::Http), "{name}: {merged:?}");
        assert!(
            merged
                .effective()
                .manual()
                .and_then(|manual| manual.entry_for(Scheme::Https)?.endpoint())
                .is_none(),
            "{name}: {merged:?}"
        );
        assert_eq!(merged.rejected().len(), 1, "{name}: {merged:?}");
    }

    let merged = ProxyConfig::direct().with_env(&e, EnvPrecedence::AfterSystem);
    assert!(is_unusable(&merged, Scheme::Http), "{merged:?}");

    let merged = os("os.corp:8080").with_env(&e, EnvPrecedence::AfterSystem);
    assert_eq!(
        http_authority(merged.effective()).as_deref(),
        Some("os.corp:8080")
    );
    assert_eq!(merged.rejected().len(), 1, "{merged:?}");

    let merged = os_off().with_env(&e, EnvPrecedence::AfterSystem);
    assert!(merged.effective().is_direct(), "{merged:?}");
    assert_eq!(merged.sources[0].source, ProxyConfigSource::Registry);
}

#[test]
fn a_malformed_scheme_other_than_http_takes_the_rank_and_fails_what_it_covers() {
    for (variable, failing) in [
        ("https_proxy", &[Scheme::Https][..]),
        ("ftp_proxy", &[Scheme::Ftp][..]),
        ("all_proxy", &[Scheme::Http, Scheme::Https, Scheme::Ftp][..]),
    ] {
        let e = env(&[(variable, "not a host with spaces")]);
        assert!(e.is_configured(), "{variable}");
        let merged = os("os.corp:8080").with_env(&e, EnvPrecedence::BeforeSystem);
        assert_eq!(
            merged.sources[0].source,
            ProxyConfigSource::Env,
            "{variable}"
        );
        for scheme in [Scheme::Http, Scheme::Https, Scheme::Ftp] {
            assert_eq!(
                is_unusable(&merged, scheme),
                failing.contains(&scheme),
                "{variable} {scheme:?}: {merged:?}"
            );
        }
        assert!(http_authority(merged.effective()).is_none(), "{variable}");
    }
}

#[test]
fn a_no_proxy_whose_entries_were_all_dropped_takes_the_rank_and_goes_direct() {
    let e = env(&[("no_proxy", "a..b")]);
    assert!(e.bypass().is_empty() && !e.bypass().rejected.is_empty());
    assert!(e.is_configured());

    let merged = os("os.corp:8080").with_env(&e, EnvPrecedence::BeforeSystem);
    assert_eq!(merged.sources[0].source, ProxyConfigSource::Env);
    assert!(merged.effective().is_direct(), "{merged:?}");
    assert_eq!(
        merged.rejected(),
        e.bypass().rejected.iter().collect::<Vec<_>>(),
        "{merged:?}"
    );
    assert_eq!(e.to_config().rejected(), merged.rejected());
    assert_eq!(
        merged.source(ProxyConfigSource::Env),
        e.to_config().source(ProxyConfigSource::Env)
    );

    let merged = os("os.corp:8080").with_env(&e, EnvPrecedence::AfterSystem);
    assert_eq!(
        http_authority(merged.effective()).as_deref(),
        Some("os.corp:8080")
    );
}

#[test]
fn an_empty_no_proxy_alone_changes_nothing() {
    let e = env(&[("no_proxy", "")]);
    assert!(!e.is_configured());
    let merged = os("os.corp:8080").with_env(&e, EnvPrecedence::BeforeSystem);
    assert_eq!(merged, os("os.corp:8080"));
}

#[test]
fn a_no_proxy_with_a_dropped_entry_keeps_the_drop() {
    let e = env(&[("no_proxy", ".corp.example,a..b")]);
    assert!(e.is_configured() && e.bypass().rejected.len() == 1);

    for config in [
        os("os.corp:8080").with_env(&e, EnvPrecedence::BeforeSystem),
        e.to_config(),
    ] {
        assert!(config.effective().is_direct(), "{config:?}");
        assert_eq!(
            config.rejected(),
            e.bypass().rejected.iter().collect::<Vec<_>>(),
            "{config:?}"
        );
    }
}

#[test]
fn a_malformed_only_environment_carries_its_no_proxy_drops_too() {
    let e = env(&[
        ("http_proxy", "not a host with spaces"),
        ("no_proxy", "a..b"),
    ]);
    assert!(e.is_configured());

    let merged = ProxyConfig::direct().with_env(&e, EnvPrecedence::BeforeSystem);
    assert!(is_unusable(&merged, Scheme::Http), "{merged:?}");
    assert_eq!(merged.rejected().len(), 2, "{merged:?}");
}

#[test]
fn after_system_does_not_overwrite_a_resolved_mode_with_no_source_behind_it() {
    let chosen =
        ProxyConfig::from_records(vec![manual(ProxyConfigSource::Caller, "chosen.corp:9090")]);
    let merged = chosen.with_env(
        &env(&[("http_proxy", "http://env.corp:3128")]),
        EnvPrecedence::AfterSystem,
    );

    assert_eq!(
        http_authority(merged.effective()).as_deref(),
        Some("chosen.corp:9090")
    );
    assert!(merged.source(ProxyConfigSource::Env).is_some());
}

#[test]
fn an_os_source_that_answered_direct_still_outranks_the_environment() {
    let off = ProxyConfig::from_records(vec![SourceRecord::direct(ProxyConfigSource::Registry)]);
    let merged = off.with_env(
        &env(&[("http_proxy", "http://env.corp:3128")]),
        EnvPrecedence::AfterSystem,
    );
    assert!(
        merged.effective().is_direct(),
        "the OS answered direct and it outranks: {:?}",
        merged.effective()
    );
    assert_eq!(merged.sources[0].source, ProxyConfigSource::Registry);
    assert!(merged.source(ProxyConfigSource::Env).is_some());

    let merged = ProxyConfig::direct().with_env(
        &env(&[("http_proxy", "http://env.corp:3128")]),
        EnvPrecedence::BeforeSystem,
    );
    assert_eq!(
        http_authority(merged.effective()).as_deref(),
        Some("env.corp:3128")
    );
}

#[test]
fn an_earlier_env_record_does_not_stand_in_for_an_os_source() {
    let first = env(&[("http_proxy", "http://first.corp:3128")]);
    let second = env(&[("http_proxy", "http://second.corp:3128")]);
    for earlier in [EnvPrecedence::BeforeSystem, EnvPrecedence::AfterSystem] {
        let merged = ProxyConfig::direct()
            .with_env(&first, earlier)
            .with_env(&second, EnvPrecedence::AfterSystem);
        assert_eq!(
            labels(&merged),
            [
                (ProxyConfigSource::Env, Some("second.corp:3128".to_owned())),
                (ProxyConfigSource::Env, Some("first.corp:3128".to_owned())),
            ],
            "{earlier:?}"
        );
    }
}

#[test]
fn repeated_folds_rank_the_later_env_first_on_its_own_side_of_the_os() {
    use EnvPrecedence::{AfterSystem as After, BeforeSystem as Before};

    let first = env(&[("http_proxy", "http://first.corp:3128")]);
    let second = env(&[("http_proxy", "http://second.corp:3128")]);
    let registry = (ProxyConfigSource::Registry, Some("os.corp:8080".to_owned()));
    let first_label = (ProxyConfigSource::Env, Some("first.corp:3128".to_owned()));
    let second_label = (ProxyConfigSource::Env, Some("second.corp:3128".to_owned()));

    for (one, two, expected) in [
        (
            Before,
            Before,
            vec![second_label.clone(), first_label.clone(), registry.clone()],
        ),
        (
            Before,
            After,
            vec![first_label.clone(), registry.clone(), second_label.clone()],
        ),
        (
            After,
            Before,
            vec![second_label.clone(), registry.clone(), first_label.clone()],
        ),
        (
            After,
            After,
            vec![registry.clone(), second_label.clone(), first_label.clone()],
        ),
    ] {
        let merged = os("os.corp:8080")
            .with_env(&first, one)
            .with_env(&second, two);
        assert_eq!(labels(&merged), expected, "{one:?} then {two:?}");
    }
}

#[test]
fn the_winning_source_answers_for_every_scheme() {
    let mut per_scheme = HashMap::new();
    per_scheme.insert(
        Scheme::Https,
        ProxyEntry::Use(ProxyEndpoint::parse("os.corp:8443", 80).unwrap()),
    );
    let os = ProxyConfig::from_records(vec![SourceRecord::manual(
        ProxyConfigSource::Registry,
        ManualProxy::new(per_scheme, parse::no_proxy("")),
    )]);

    let merged = os.with_env(
        &env(&[("http_proxy", "http://env.corp:3128")]),
        EnvPrecedence::BeforeSystem,
    );
    assert_eq!(
        http_authority(merged.effective()).as_deref(),
        Some("env.corp:3128")
    );
    assert!(
        merged
            .effective()
            .manual()
            .and_then(|manual| manual.entry_for(Scheme::Https)?.endpoint())
            .is_none(),
        "the OS https entry must not leak into the environment's answer: {:?}",
        merged.effective()
    );
}

#[test]
fn a_bypass_list_beside_a_broken_scheme_value_takes_the_rank_and_carries_the_drop() {
    let e = env(&[
        ("no_proxy", ".corp.example"),
        ("http_proxy", "not a host with spaces"),
    ]);
    assert!(
        matches!(
            e.per_scheme().get(&Scheme::Http),
            Some(ProxyEntry::Unusable(_))
        ),
        "the precondition: nothing usable survived on the scheme side"
    );
    assert_eq!(e.rejected().len(), 1);
    assert!(
        e.is_configured(),
        "the bypass list alone is what makes this a configuration"
    );

    let merged = os("os.corp:8080").with_env(&e, EnvPrecedence::BeforeSystem);
    assert_eq!(
        merged.sources[0].source,
        ProxyConfigSource::Env,
        "it took the rank: {:?}",
        merged.sources
    );
    assert!(
        http_authority(merged.effective()).is_none(),
        "the OS proxy must not answer for a scheme the environment outranked: {:?}",
        merged.effective()
    );
    assert!(
        matches!(
            merged
                .effective()
                .manual()
                .and_then(|manual| manual.entry_for(Scheme::Http)),
            Some(ProxyEntry::Unusable(_))
        ),
        "the drop must be visible where the request resolves, not only in `rejected`: {:?}",
        merged.effective()
    );
}

#[test]
fn an_empty_variable_leaves_the_os_proxy_in_force() {
    let e = env(&[("http_proxy", ""), ("HTTPS_PROXY", " ")]);
    assert!(e.is_empty());
    assert!(!e.is_configured());

    let merged = os("os.corp:8080").with_env(&e, EnvPrecedence::BeforeSystem);
    assert_eq!(merged.sources.len(), 1, "{:?}", merged.sources);
    assert_eq!(
        http_authority(merged.effective()).as_deref(),
        Some("os.corp:8080")
    );
}

#[test]
fn a_scheme_other_than_http_is_a_configuration_too() {
    let e = env(&[("https_proxy", "http://env.corp:3128")]);
    assert!(e.is_configured());

    let merged = os("os.corp:8080").with_env(&e, EnvPrecedence::BeforeSystem);
    assert_eq!(merged.sources[0].source, ProxyConfigSource::Env);
    assert_eq!(
        merged
            .effective()
            .manual()
            .and_then(|manual| manual.entry_for(Scheme::Https)?.endpoint())
            .map(|endpoint| endpoint.authority())
            .as_deref(),
        Some("env.corp:3128"),
        "an environment that named only https still takes the rank: {:?}",
        merged.sources
    );
}

#[test]
fn a_second_configured_fold_takes_the_front_from_the_first() {
    let merged = os("os.corp:8080")
        .with_env(
            &env(&[("http_proxy", "http://first.corp:3128")]),
            EnvPrecedence::BeforeSystem,
        )
        .with_env(
            &env(&[("http_proxy", "http://second.corp:3128")]),
            EnvPrecedence::BeforeSystem,
        );

    assert_eq!(merged.sources.len(), 3, "{:?}", merged.sources);
    assert_eq!(
        http_authority(merged.effective()).as_deref(),
        Some("second.corp:3128")
    );
    assert_eq!(
        http_authority(
            merged
                .source(ProxyConfigSource::Env)
                .expect("env source")
                .effective()
        )
        .as_deref(),
        Some("second.corp:3128"),
        "`source` answers with the entry that is first, which is the fold that took the front"
    );
}
