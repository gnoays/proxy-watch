#![allow(unused_macros)]

#[cfg(feature = "tracing")]
macro_rules! debug {
    ($($arg:tt)*) => { ::tracing::debug!($($arg)*) };
}
#[cfg(not(feature = "tracing"))]
macro_rules! debug {
    ($($arg:tt)*) => {
        ()
    };
}
#[allow(unused_imports)]
pub(crate) use debug;

#[cfg(feature = "tracing")]
macro_rules! info {
    ($($arg:tt)*) => { ::tracing::info!($($arg)*) };
}
#[cfg(not(feature = "tracing"))]
macro_rules! info {
    ($($arg:tt)*) => {
        ()
    };
}
#[allow(unused_imports)]
pub(crate) use info;

#[cfg(feature = "tracing")]
macro_rules! warning {
    ($($arg:tt)*) => { ::tracing::warn!($($arg)*) };
}
#[cfg(not(feature = "tracing"))]
macro_rules! warning {
    ($($arg:tt)*) => {
        ()
    };
}
#[allow(unused_imports)]
pub(crate) use warning;

#[cfg(feature = "tracing")]
macro_rules! error {
    ($($arg:tt)*) => { ::tracing::error!($($arg)*) };
}
#[cfg(not(feature = "tracing"))]
macro_rules! error {
    ($($arg:tt)*) => {
        ()
    };
}
#[allow(unused_imports)]
pub(crate) use error;

use crate::config::ProxyConfig;

#[cfg(feature = "tracing")]
pub(crate) fn changed(previous: &ProxyConfig, current: &ProxyConfig) {
    ::tracing::info!(
        previous = %EffectiveSummary(previous.effective()),
        current = %EffectiveSummary(current.effective()),
        sources = %SourceSummary(&current.sources),
        "the system proxy configuration changed"
    );
}

#[cfg(not(feature = "tracing"))]
pub(crate) fn changed(_previous: &ProxyConfig, _current: &ProxyConfig) {}

#[cfg(feature = "tracing")]
pub(crate) fn initial(config: &ProxyConfig) {
    ::tracing::info!(
        current = %EffectiveSummary(config.effective()),
        sources = %SourceSummary(&config.sources),
        "watching the system proxy configuration"
    );
}

#[cfg(not(feature = "tracing"))]
pub(crate) fn initial(_config: &ProxyConfig) {}

#[cfg(feature = "tracing")]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn fallback(what: &str, error: &crate::error::Error) {
    ::tracing::debug!(error = %SafeError(error), "{what}");
}

#[cfg(not(feature = "tracing"))]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn fallback(_what: &str, _error: &crate::error::Error) {}

#[cfg(feature = "tracing")]
#[cfg_attr(not(feature = "pac"), allow(dead_code))]
pub(crate) fn pac_alert(message: &str) {
    ::tracing::debug!(alert = %self::render::Sanitized(message), "PAC script called alert()");
}

#[cfg(not(feature = "tracing"))]
#[cfg_attr(not(feature = "pac"), allow(dead_code))]
pub(crate) fn pac_alert(_message: &str) {}

#[cfg(feature = "tracing")]
mod render {
    use std::fmt::{self, Write as _};

    use crate::config::ProxyConfig;
    use crate::endpoint::{ProxyEntry, Scheme};
    use crate::error::Error;
    use crate::settings::{Effective, PacSource};
    use crate::util::MaskedUrl;

    pub(crate) struct EffectiveSummary<'a>(pub(crate) Effective<'a>);

    impl fmt::Display for EffectiveSummary<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.0 {
                Effective::Direct => f.write_str("direct"),
                Effective::Manual(manual) => {
                    let (per_scheme, bypass) = (&manual.per_scheme, &manual.bypass);
                    f.write_str("manual(")?;
                    for scheme in Scheme::ALL {
                        let Some(entry) = per_scheme.get(&scheme) else {
                            continue;
                        };
                        match entry {
                            ProxyEntry::Use(endpoint) => {
                                write!(f, "{scheme}={endpoint}")?;
                                if endpoint.auth.is_some() {
                                    f.write_str("+auth")?;
                                }
                            }
                            ProxyEntry::Disabled => write!(f, "{scheme}=disabled")?,
                            ProxyEntry::Unusable(_) => write!(f, "{scheme}=unusable")?,
                        }
                        f.write_str(" ")?;
                    }
                    write!(f, "bypass={})", bypass.patterns.len())
                }
                Effective::Pac(PacSource::Url(url)) => write!(f, "pac({})", MaskedUrl(url)),
                Effective::Pac(PacSource::Inline(script)) => write!(
                    f,
                    "pac-inline(len={} fnv1a={:016x})",
                    script.len(),
                    crate::util::fnv1a(script.as_bytes())
                ),
                Effective::Pac(PacSource::Unusable(_)) => f.write_str("pac(unusable)"),
                Effective::AutoDetect => f.write_str("wpad"),
            }
        }
    }

    pub(crate) struct SourceSummary<'a>(pub(crate) &'a [crate::settings::SourceRecord]);

    impl fmt::Display for SourceSummary<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("[")?;
            for (index, record) in self.0.iter().enumerate() {
                if index > 0 {
                    f.write_str(" ")?;
                }
                write!(
                    f,
                    "{:?}={}",
                    record.source,
                    EffectiveSummary(record.effective())
                )?;
            }
            f.write_str("]")
        }
    }

    pub(crate) struct ConfigSummary<'a>(pub(crate) &'a ProxyConfig);

    impl fmt::Display for ConfigSummary<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                f,
                "{} sources={}",
                EffectiveSummary(self.0.effective()),
                SourceSummary(&self.0.sources)
            )
        }
    }

    pub(crate) struct SafeError<'a>(pub(crate) &'a Error);

    impl fmt::Display for SafeError<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.0 {
                Error::InvalidProxyServer { reason, .. } => {
                    write!(
                        f,
                        "invalid proxy server specification: {}",
                        Sanitized(reason)
                    )
                }
                Error::InvalidBypassPattern { reason, .. } => {
                    write!(f, "invalid bypass pattern: {}", Sanitized(reason))
                }
                Error::UnsupportedProxyScheme(scheme) => {
                    write!(f, "unsupported proxy scheme \"{}\"", Sanitized(scheme))
                }
                Error::CgiHttpProxy { variable } => {
                    write!(
                        f,
                        "refusing to use {} in a CGI environment",
                        Sanitized(variable)
                    )
                }
                Error::Io { context, source } => write!(
                    f,
                    "{}: {}",
                    Sanitized(context),
                    Sanitized(&source.to_string())
                ),
                Error::Sandboxed { sandbox, reason } => {
                    write!(
                        f,
                        "running inside a {} sandbox: {}",
                        Sanitized(sandbox),
                        Sanitized(reason)
                    )
                }
                Error::Unsupported => f.write_str("unsupported platform"),
                Error::PacNotSupported { mode } => write!(f, "routing needs a PAC script ({mode})"),
                Error::ProxyEntryUnusable { scheme, rejected } => write!(
                    f,
                    "the configured {scheme} proxy could not be used ({})",
                    Sanitized(rejected.redacted_input())
                ),
                Error::PacUnusable { rejected } => write!(
                    f,
                    "the configured PAC setting could not be used ({})",
                    Sanitized(rejected.redacted_input())
                ),
                Error::PacFetchRequired { url } => {
                    write!(f, "the PAC script at {} must be fetched", MaskedUrl(url))
                }
                Error::PacEvaluation { reason } => {
                    write!(f, "PAC evaluation failed: {}", Sanitized(reason))
                }
                Error::PacTimeout { timeout } => {
                    write!(f, "PAC evaluation exceeded its {timeout:?} budget")
                }
                Error::PacSaturated { timeout, limit } => write!(
                    f,
                    "no PAC evaluation slot came free within {timeout:?} ({limit} still running)"
                ),
                Error::PacInvalidResult { result } => {
                    write!(f, "PAC returned no usable candidate: {}", Sanitized(result))
                }
                Error::PacEngineUnavailable => f.write_str("no PAC JavaScript engine is enabled"),
            }
        }
    }

    pub(crate) struct Sanitized<'a>(pub(crate) &'a str);

    impl fmt::Display for Sanitized<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            for character in self.0.chars().take(crate::util::MAX_UNTRUSTED) {
                f.write_char(crate::util::sanitized_char(character))?;
            }
            if self.0.chars().nth(crate::util::MAX_UNTRUSTED).is_some() {
                f.write_str("…")?;
            }
            Ok(())
        }
    }
}

#[cfg(feature = "tracing")]
pub(crate) use self::render::{ConfigSummary, EffectiveSummary, SafeError, SourceSummary};

#[cfg(all(test, feature = "tracing"))]
pub(crate) mod record {
    use std::collections::BTreeMap;
    use std::fmt;
    use std::sync::{Arc, Mutex};

    use tracing::field::{Field, Visit};
    use tracing::{Level, Subscriber};
    use tracing_subscriber::layer::{Context, Layer};

    #[derive(Debug)]
    pub(crate) struct Event {
        pub(crate) level: Level,
        pub(crate) fields: BTreeMap<&'static str, String>,
    }

    impl Event {
        pub(crate) fn is(&self, level: Level, names: &[&str]) -> bool {
            self.level == level && names.iter().all(|name| self.fields.contains_key(name))
        }
    }

    #[derive(Clone, Default)]
    pub(crate) struct Recorder(Arc<Mutex<Vec<Event>>>);

    impl Recorder {
        pub(crate) fn events(&self) -> Vec<Event> {
            std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()))
        }
    }

    struct Fields(BTreeMap<&'static str, String>);

    impl Visit for Fields {
        fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
            if field.name() != "message" {
                self.0.insert(field.name(), format!("{value:?}"));
            }
        }
    }

    impl<S: Subscriber> Layer<S> for Recorder {
        fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
            let mut fields = Fields(BTreeMap::new());
            event.record(&mut fields);
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(Event {
                    level: *event.metadata().level(),
                    fields: fields.0,
                });
        }
    }
}

#[cfg(all(test, feature = "tracing"))]
mod tests {
    use std::collections::HashMap;
    use std::io;
    use std::sync::{Arc, Mutex, MutexGuard};

    use tracing_subscriber::fmt::MakeWriter;
    use url::{Host, Url};

    use tracing::Level;

    use super::record::{Event, Recorder};
    use super::render::Sanitized;
    use super::*;
    use crate::auth::ProxyAuth;
    use crate::bypass::BypassRules;
    use crate::config::ProxyConfigSource;
    use crate::endpoint::{ProxyEndpoint, ProxyEntry, Scheme};
    use crate::error::Error;
    use crate::settings::{Effective, ManualProxy, SourceRecord};
    use crate::util::MaskedUrl;
    use crate::watch::Shared;

    const SECRET: &str = "hunter2-s3cr3t-must-never-appear";

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Capture {
        fn text(&self) -> String {
            String::from_utf8(self.lock().clone()).expect("the fmt layer writes UTF-8")
        }

        fn lock(&self) -> MutexGuard<'_, Vec<u8>> {
            self.0.lock().unwrap_or_else(|e| e.into_inner())
        }
    }

    impl io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.lock().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Capture {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn capture(body: impl FnOnce()) -> String {
        capture_events(body).0
    }

    fn capture_events(body: impl FnOnce()) -> (String, Vec<Event>) {
        use tracing_subscriber::layer::SubscriberExt;
        let sink = Capture::default();
        let recorder = Recorder::default();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_subscriber::fmt::layer().with_writer(sink.clone()))
            .with(recorder.clone());
        tracing::subscriber::with_default(subscriber, body);
        (sink.text(), recorder.events())
    }

    fn endpoint_with_password() -> ProxyEndpoint {
        ProxyEndpoint::parse(&format!("http://alice:{SECRET}@proxy.corp:8080"), 80)
            .expect("a userinfo proxy address parses")
    }

    fn config_full_of_secrets() -> ProxyConfig {
        let mut per_scheme = HashMap::new();
        per_scheme.insert(Scheme::Http, ProxyEntry::Use(endpoint_with_password()));
        per_scheme.insert(
            Scheme::Https,
            ProxyEntry::Use(
                ProxyEndpoint::new(Host::Domain("secure.corp".to_owned()), 8443)
                    .with_auth(ProxyAuth::new("bob", Some(SECRET))),
            ),
        );
        per_scheme.insert(Scheme::Ftp, ProxyEntry::Disabled);
        let manual = SourceRecord::manual(
            ProxyConfigSource::GroupPolicy,
            ManualProxy::new(per_scheme, BypassRules::new()),
        );

        let pac = SourceRecord::pac(
            ProxyConfigSource::Registry,
            Url::parse(&format!("https://alice:{SECRET}@wpad.corp/proxy.pac"))
                .expect("a userinfo URL parses"),
        );
        let inline = SourceRecord::pac_inline(
            ProxyConfigSource::SystemConfigurationSetup,
            format!("function FindProxyForURL(u, h) {{ return 'PROXY {SECRET}:8080'; }}"),
        );

        ProxyConfig::from_records(vec![manual, pac, inline])
    }

    #[test]
    fn no_password_survives_any_renderer() {
        let config = config_full_of_secrets();
        let rendered = format!(
            "{} | {} | {}",
            ConfigSummary(&config),
            EffectiveSummary(config.effective()),
            SourceSummary(&config.sources)
        );
        assert!(!rendered.contains(SECRET), "{rendered}");
        assert!(rendered.contains("://***@"), "{rendered}");
        assert!(!rendered.contains("alice"), "{rendered}");

        assert!(
            rendered.contains("http://proxy.corp:8080+auth"),
            "{rendered}"
        );
        assert!(rendered.contains("secure.corp:8443+auth"), "{rendered}");
        assert!(rendered.contains("ftp=disabled"), "{rendered}");
        assert!(rendered.contains("wpad.corp/proxy.pac"), "{rendered}");
        assert!(rendered.contains("***"), "{rendered}");
        assert!(rendered.contains("pac-inline(len="), "{rendered}");
        assert!(rendered.contains("GroupPolicy=manual"), "{rendered}");

        let sources = SourceSummary(&config.sources).to_string();
        assert!(sources.starts_with("[GroupPolicy=manual"), "{sources}");
        assert!(sources.contains(" Registry=pac("), "{sources}");
        assert!(sources.ends_with(")]"), "{sources}");
    }

    #[test]
    fn the_inline_script_body_is_never_rendered() {
        let script = format!("// {SECRET}\nfunction FindProxyForURL(u, h) {{ return 'DIRECT'; }}");
        let inline = crate::PacSource::Inline(script.clone());
        let rendered = EffectiveSummary(Effective::Pac(&inline)).to_string();
        assert!(!rendered.contains(SECRET), "{rendered}");
        assert!(!rendered.contains("FindProxyForURL"), "{rendered}");
        assert!(
            rendered.contains(&format!("len={}", script.len())),
            "{rendered}"
        );

        let other = crate::PacSource::Inline(format!("{script} "));
        assert_ne!(
            rendered,
            EffectiveSummary(Effective::Pac(&other)).to_string()
        );
    }

    #[test]
    fn a_manual_summary_names_its_schemes_in_the_order_scheme_fixes() {
        fn at(host: &str, port: u16) -> ProxyEntry {
            ProxyEntry::Use(ProxyEndpoint::new(Host::Domain(host.to_owned()), port))
        }

        let mut per_scheme = HashMap::new();
        per_scheme.insert(
            Scheme::All,
            ProxyEntry::Unusable(crate::diagnostic::RejectedValue::new(
                crate::diagnostic::RejectionKind::InvalidProxyEndpoint,
                crate::diagnostic::RejectionSource::EnvironmentVariable("all_proxy".to_owned()),
                "pw-probe-should-not-appear",
            )),
        );
        per_scheme.insert(Scheme::Socks, ProxyEntry::Disabled);
        per_scheme.insert(Scheme::Ftp, at("ftp.corp", 2121));
        per_scheme.insert(Scheme::Https, at("secure.corp", 8443));
        per_scheme.insert(Scheme::Http, at("proxy.corp", 8080));

        let manual = ManualProxy::new(per_scheme, crate::parse::no_proxy("example.com,.corp"));
        assert_eq!(
            EffectiveSummary(Effective::Manual(&manual)).to_string(),
            "manual(http=http://proxy.corp:8080 https=http://secure.corp:8443 \
             ftp=http://ftp.corp:2121 \
             socks=disabled all=unusable bypass=2)"
        );
    }

    #[test]
    fn a_watcher_never_logs_a_password() {
        let config = config_full_of_secrets();
        let (text, events) = capture_events(|| {
            let shared = Shared::new(ProxyConfig::direct());
            initial(&shared.current());
            shared.emit(config.clone());
            shared.emit(config.clone());
            shared.fail(Error::proxy_server(
                format!("http://alice:{SECRET}@proxy.corp:99999"),
                "port out of range",
            ));
            shared.fail(Error::PacFetchRequired {
                url: Url::parse(&format!("https://alice:{SECRET}@wpad.corp/x.pac")).unwrap(),
            });
            pac_alert("routing decision taken");
            shared.close();
        });

        assert!(!text.contains(SECRET), "a secret reached the log:\n{text}");
        assert!(
            !text.contains("hunter2"),
            "a secret reached the log:\n{text}"
        );
        let change = events
            .iter()
            .find(|event| event.is(Level::INFO, &["previous", "current", "sources"]))
            .unwrap_or_else(|| panic!("no change event in {events:?}"));
        assert!(
            change.fields["current"].contains("proxy.corp:8080"),
            "{change:?}"
        );
        assert!(
            events
                .iter()
                .any(|event| event.is(Level::INFO, &["current", "sources"])
                    && !event.fields.contains_key("previous")),
            "no initial event in {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|event| event.is(Level::DEBUG, &["alert"])),
            "no alert event in {events:?}"
        );
    }

    #[test]
    fn a_change_is_info_and_an_equal_snapshot_is_a_debug_skip() {
        let (_, events) = capture_events(|| {
            let shared = Shared::new(ProxyConfig::direct());
            shared.emit(ProxyConfig::from_records(vec![
                crate::SourceRecord::auto_detect(ProxyConfigSource::Registry),
            ]));
            shared.emit(ProxyConfig::from_records(vec![
                crate::SourceRecord::auto_detect(ProxyConfigSource::Registry),
            ]));
        });

        let change = events
            .iter()
            .find(|event| event.is(Level::INFO, &["previous", "current", "sources"]))
            .unwrap_or_else(|| panic!("no change event in {events:?}"));
        assert_eq!(change.fields["previous"], "direct");
        assert_eq!(change.fields["current"], "wpad");
        assert!(
            change.fields["sources"].contains("Registry=wpad"),
            "{change:?}"
        );
        assert!(
            events
                .iter()
                .any(|event| event.is(Level::DEBUG, &["config"])),
            "no equality skip in {events:?}"
        );
    }

    #[test]
    fn an_alert_cannot_forge_log_lines_or_flood_them() {
        let text = capture(|| pac_alert("first\nWARN forged second line\r\nthird"));
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(
            text.contains("first.WARN forged second line..third"),
            "{text}"
        );

        let text = capture(|| pac_alert(&"x".repeat(4096)));
        assert!(text.len() < 1024, "an alert must not flood the log: {text}");
        assert!(text.contains('…'), "{text}");
    }

    #[test]
    fn a_url_without_userinfo_is_left_alone() {
        for input in ["http://wpad.corp/proxy.pac?a=b", "file:///etc/proxy.pac"] {
            let url = Url::parse(input).unwrap();
            assert_eq!(MaskedUrl(&url).to_string(), url.as_str());
        }
    }

    #[test]
    fn a_user_name_alone_is_masked_whole() {
        let url = Url::parse("http://alice@wpad.corp/proxy.pac").unwrap();
        assert_eq!(
            MaskedUrl(&url).to_string(),
            "http://***@wpad.corp/proxy.pac"
        );
    }

    #[test]
    fn the_masking_stays_inside_the_authority() {
        for input in [
            "http://alice@wpad.corp:8443/proxy.pac?backup=http://bob:second@other.example/pac",
            "http://wpad.corp:8443/proxy.pac#http://bob:second@other.example/",
            "http://wpad.corp/a:b@c/proxy.pac",
        ] {
            let url = Url::parse(input).unwrap();
            let expected = url.as_str().replacen("alice@", "***@", 1);
            assert_eq!(MaskedUrl(&url).to_string(), expected);
        }
    }

    #[test]
    fn a_percent_encoded_password_is_still_masked() {
        for input in [
            "http://alice%3Ahunter2@wpad.corp/proxy.pac",
            "http://alice%3ahunter2@wpad.corp/proxy.pac",
        ] {
            let url = Url::parse(input).unwrap();
            assert!(url.password().is_none(), "premise of this test: {input}");
            let masked = MaskedUrl(&url).to_string();
            assert!(!masked.contains("hunter2"), "{masked}");
            assert!(masked.contains("***"), "{masked}");
            assert!(masked.contains("wpad.corp"), "{masked}");
        }
    }

    #[test]
    fn the_userinfo_branch_drops_the_userinfo_and_nothing_else() {
        let url = Url::parse("http://alice:hunter2@wpad.corp:8443/proxy.pac?a=b#section").unwrap();
        assert_eq!(
            MaskedUrl(&url).to_string(),
            "http://***@wpad.corp:8443/proxy.pac?a=b#section",
        );
    }

    #[test]
    fn an_emptied_host_is_masked_rather_than_rebuilt() {
        for (input, expected) in [
            (
                "socks5://alice:hunter2@wpad.corp/proxy.pac",
                "socks5://***@/proxy.pac",
            ),
            ("socks5://:hunter2@wpad.corp:8443/p", "socks5://***@:8443/p"),
            ("socks5://alice@wpad.corp:8443/p", "socks5://***@:8443/p"),
            ("socks5://wpad.corp:8443/p", "socks5://:8443/p"),
        ] {
            let mut url = Url::parse(input).unwrap();
            url.set_host(Some(""))
                .expect("a non-special scheme accepts an empty host");
            let masked = MaskedUrl(&url).to_string();
            assert_eq!(masked, expected, "for {input}");
            assert!(!masked.contains("hunter2"), "{masked}");
        }
    }

    #[test]
    fn no_error_variant_echoes_the_input_it_failed_on() {
        let cases = [
            Error::InvalidProxyServer {
                input: SECRET.to_owned(),
                reason: "bad".to_owned(),
            },
            Error::InvalidBypassPattern {
                input: SECRET.to_owned(),
                reason: "bad".to_owned(),
            },
            Error::PacFetchRequired {
                url: Url::parse(&format!("http://a:{SECRET}@wpad/x.pac")).unwrap(),
            },
        ];
        for error in cases {
            let rendered = SafeError(&error).to_string();
            assert!(
                !rendered.contains(SECRET),
                "{error:?} rendered as {rendered}"
            );
        }
    }

    #[test]
    fn safe_error_does_not_leak_credentials_from_real_parsers() {
        struct Case {
            error: Error,
            must_contain: &'static str,
        }

        let cases = [
            Case {
                error: crate::endpoint::ProxyEndpoint::parse(
                    &format!("http://bob:{SECRET}/x@proxy.corp:8080"),
                    80,
                )
                .expect_err("a '/' in the password must strand the '@' and fail to parse"),
                must_contain: "'@' follows",
            },
            Case {
                error: crate::endpoint::ProxyEndpoint::parse(&format!("http://bob:{SECRET}"), 80)
                    .expect_err("a password read as a port must fail to parse"),
                must_contain: "invalid port",
            },
            Case {
                error: crate::bypass::HostPattern::parse(&format!("alice:{SECRET}@proxy.corp"))
                    .expect_err("an '@'-bearing bypass entry must be rejected"),
                must_contain: "proxy.corp",
            },
            Case {
                error: crate::endpoint::ProxyEndpoint::parse(
                    &format!("http://bob:sec:{SECRET}/x"),
                    80,
                )
                .expect_err("a stranded user:password fragment must not parse as a host"),
                must_contain: "invalid host",
            },
            Case {
                error: crate::endpoint::ProxyEndpoint::parse(
                    &format!("http://[bob:{SECRET}]:8080"),
                    80,
                )
                .expect_err("a bracketed non-IPv6 literal must not parse as a host"),
                must_contain: "invalid IPv6 literal",
            },
        ];

        for case in cases {
            let safe = SafeError(&case.error).to_string();
            assert!(!safe.contains(SECRET), "{safe}");
            assert!(
                !format!("{:?}", case.error).contains(SECRET),
                "{:?}",
                case.error
            );
            assert!(safe.contains(case.must_contain), "{safe}");
        }
    }

    #[test]
    fn an_ordinary_invalid_host_is_still_named() {
        let error = crate::endpoint::ProxyEndpoint::parse("http://pro\\xy", 80)
            .expect_err("a backslash is a forbidden host code point");
        let safe = SafeError(&error).to_string();
        assert!(safe.contains("pro"), "{safe}");
    }

    #[test]
    fn rejected_lists_do_not_leak_credentials_from_real_parsers() {
        let env = crate::env::ProxyEnv::from_vars([("http_proxy", format!("http://bob:{SECRET}"))])
            .expect("a malformed value is a rejected entry, not a snapshot failure");
        assert_eq!(env.rejected().len(), 1);
        assert!(!format!("{env:?}").contains(SECRET), "{env:?}");

        let bypass = crate::parse::no_proxy(&format!("[bob:{SECRET}],example.com"));
        assert_eq!(bypass.rejected.len(), 1);
        assert!(!format!("{bypass:?}").contains(SECRET), "{bypass:?}");
    }

    #[test]
    fn untrusted_error_payloads_are_sanitized() {
        let head = |reason: &str| reason.chars().take(16).collect::<String>();
        let error = Error::PacEvaluation {
            reason: format!("Uncaught SyntaxError\n{}", "y".repeat(4096)),
        };
        let rendered = SafeError(&error).to_string();
        assert!(!rendered.contains('\n'), "{rendered}");
        assert!(rendered.len() < 512, "{}", rendered.len());
        assert_eq!(Sanitized("a\tb").to_string(), "a.b");

        let error =
            crate::endpoint::ProxyEndpoint::parse(&format!("pro\\xy{}", "y".repeat(4096)), 80)
                .expect_err("a backslash is a forbidden host code point");
        let rendered = SafeError(&error).to_string();
        assert!(rendered.len() < 512, "{}", rendered.len());
        let Error::InvalidProxyServer { reason, .. } = &error else {
            panic!("{error:?}");
        };
        assert!(rendered.contains(&head(reason)), "{rendered}");

        let error =
            crate::bypass::HostPattern::parse(&format!("a@b\nWARN forged{}", "y".repeat(4096)))
                .expect_err("an `@` is refused");
        let rendered = SafeError(&error).to_string();
        assert!(!rendered.contains('\n'), "{rendered}");
        assert!(rendered.len() < 512, "{}", rendered.len());
        let Error::InvalidBypassPattern { reason, .. } = &error else {
            panic!("{error:?}");
        };
        assert!(rendered.contains(&head(reason)), "{rendered}");

        let error = Error::io(
            "reading the settings",
            std::io::Error::other(format!("thrown\nWARN forged{}", "y".repeat(4096))),
        );
        let rendered = SafeError(&error).to_string();
        assert!(!rendered.contains('\n'), "{rendered}");
        assert!(rendered.len() < 512, "{}", rendered.len());
        assert!(
            rendered.starts_with("reading the settings: thrown"),
            "{rendered}"
        );
        let error = Error::io(
            format!(
                "reading /home/u\nWARN forged{}/kioslaverc",
                "z".repeat(4096)
            ),
            std::io::Error::other("denied"),
        );
        let rendered = SafeError(&error).to_string();
        assert!(!rendered.contains('\n'), "{rendered}");
        assert!(rendered.len() < 1024, "{}", rendered.len());
        assert!(rendered.ends_with(": denied"), "{rendered}");

        let error = Error::CgiHttpProxy {
            variable: format!("HTTP_X\u{1b}[2J{}", "V".repeat(4096)),
        };
        let rendered = SafeError(&error).to_string();
        assert!(!rendered.contains('\u{1b}'), "{rendered}");
        assert!(rendered.len() < 512, "{}", rendered.len());
        assert!(rendered.ends_with(" in a CGI environment"), "{rendered}");
        let error = Error::Sandboxed {
            sandbox: "flatpak\nWARN forged".to_owned(),
            reason: "z".repeat(4096),
        };
        let rendered = SafeError(&error).to_string();
        assert!(!rendered.contains('\n'), "{rendered}");
        assert!(rendered.len() < 1024, "{}", rendered.len());

        use crate::util::MAX_UNTRUSTED;
        let lengths: Vec<usize> = [
            MAX_UNTRUSTED - 1,
            MAX_UNTRUSTED,
            MAX_UNTRUSTED + 1,
            MAX_UNTRUSTED + 100,
        ]
        .into_iter()
        .map(|count| Sanitized(&"y".repeat(count)).to_string().chars().count())
        .collect();
        assert_eq!(
            lengths,
            [
                MAX_UNTRUSTED - 1,
                MAX_UNTRUSTED,
                MAX_UNTRUSTED + 1,
                MAX_UNTRUSTED + 1
            ]
        );
    }

    #[test]
    fn a_dropped_value_cannot_forge_a_log_line_or_run_past_the_bound() {
        let forged = format!("pw-probe\nERROR forged line {}", "y".repeat(4096));
        let env = crate::env::ProxyEnv::from_vars([("http_proxy", forged)])
            .expect("a malformed value is a rejected entry, not a snapshot failure");
        let rejected = env.rejected()[0].clone();
        assert!(rejected.redacted_input().contains('\n'), "{rejected:?}");
        assert!(rejected.redacted_input().len() > 4096, "{rejected:?}");

        let error = Error::ProxyEntryUnusable {
            scheme: Scheme::Http,
            rejected,
        };
        let rendered = SafeError(&error).to_string();
        assert!(!rendered.contains('\n'), "{rendered}");
        assert!(rendered.len() < 512, "{}", rendered.len());
        assert!(rendered.contains("pw-probe"), "{rendered}");
    }
}
