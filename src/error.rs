use thiserror::Error;

use crate::util::redact_offending_token;
use crate::{RejectedValue, Scheme};

/// The auto-config setting an [`Error::PacNotSupported`] needed. [`Display`](std::fmt::Display)
/// writes `pac`, `pac-inline` or `wpad`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AutoConfigMode {
    /// A script at a URL.
    Pac,
    /// A script body held in the setting.
    PacInline,
    /// Proxy auto-discovery.
    Wpad,
}

impl std::fmt::Display for AutoConfigMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Pac => "pac",
            Self::PacInline => "pac-inline",
            Self::Wpad => "wpad",
        })
    }
}

/// Errors from reading OS proxy configuration, and from routing a URL through what was read.
#[derive(Error)]
#[non_exhaustive]
pub enum Error {
    /// A Windows `ProxyServer` style specification could not be parsed.
    #[error("invalid proxy server specification {input:?}: {reason}")]
    InvalidProxyServer { input: String, reason: String },

    /// A single bypass / `no_proxy` / `ProxyOverride` entry could not be parsed.
    #[error("invalid bypass pattern {input:?}: {reason}")]
    InvalidBypassPattern { input: String, reason: String },

    /// The proxy URL carried a scheme this crate does not understand.
    ///
    /// Recognised schemes are listed on [`ProxyScheme`](crate::ProxyScheme).
    #[error("unsupported proxy scheme {0:?}")]
    UnsupportedProxyScheme(String),

    /// `http_proxy` under CGI: with a non-empty `REQUEST_METHOD`, a request's `Proxy:` header
    /// could have set it (httpoxy, CVE-2016-5385). `https_proxy` and `no_proxy` are read.
    ///
    /// With KDE's `ProxyType = 4`, the file names the variable for each setting. There, any
    /// name a request header could set (RFC 3875 §4.1.18's `HTTP_` prefix) is refused,
    /// including the bypass setting. `variable` is that name as written.
    #[error("refusing to use {variable} value in CGI environment")]
    CgiHttpProxy {
        /// Variable name as set in the environment.
        variable: String,
    },

    /// An I/O failure, annotated with the operation that caused it.
    ///
    /// OS error codes are carried as [`std::io::Error`], built by `from_raw_os_error`.
    #[error("{context}")]
    Io {
        /// Operation in progress when the failure occurred.
        context: String,
        #[source]
        source: std::io::Error,
    },

    /// Linux sandbox: desktop settings cannot be read (in Flatpak without dconf, GSettings
    /// returns keyfile defaults). The portal is used when possible; otherwise this error is
    /// returned, not a false Direct.
    #[error("running inside a {sandbox} sandbox: {reason}")]
    Sandboxed { sandbox: String, reason: String },

    /// No store to read: a target with no backend, or on Linux neither desktop store could
    /// be read (both desktop features off, or the schema and `kioslaverc` missing), or the
    /// running GNOME or KDE desktop's store is not in this build. Inside a
    /// sandbox the error is [`Sandboxed`](Self::Sandboxed) instead.
    #[error(
        "no system proxy store to read: this target has no backend, or the store it needs is \
         missing or not compiled in"
    )]
    Unsupported,

    /// `resolve()` needs PAC/WPAD evaluation (`resolve_with_pac` / `pac` feature), and
    /// returns this instead of Direct.
    ///
    /// `resolve_with_pac` also returns it for
    /// [`AutoDetect`](crate::Effective::AutoDetect) with no script body, because this
    /// crate does not run discovery: supply the script, or let the OS discover through
    /// `WinHttpPacResolver` / `CfNetworkPacResolver` built `with_wpad(true)`. `mode` is
    /// [`AutoConfigMode::Wpad`] in that case.
    #[error("resolving this URL requires evaluating a proxy auto-config script ({mode})")]
    PacNotSupported { mode: AutoConfigMode },

    /// The system configured a proxy for this scheme, the value could not be used, and no
    /// other entry covers it.
    ///
    /// Not `ProxyStep::Direct`: the platform may still proxy the request (KDE expands a
    /// `[$e]` value this crate does not). A working catch-all such as `socksProxy` is used
    /// instead of the dropped entry.
    #[error("the configured {scheme} proxy could not be used and nothing else covers this request")]
    ProxyEntryUnusable {
        /// The scheme whose proxy was dropped, as the backend recorded it. Every backend
        /// records a drop under the setting it dropped, so a dropped catch-all reports
        /// [`Scheme::All`] whatever the request was. A caller-built
        /// [`ManualProxy`](crate::ManualProxy) with a mismatched key gets the recorded scheme
        /// back unchanged.
        scheme: Scheme,
        /// First drop for that scheme. The others are in the
        /// [`rejected`](crate::SourceRecord::rejected) list of the record that was resolved.
        /// A resolver may answer from a setting other than `effective` (`WinHttpPacResolver`
        /// uses the static proxy of the store in force, `ProxySettings::manual`, on a WPAD
        /// miss or a PAC script it cannot download).
        rejected: RejectedValue,
    },

    /// The store in force switches on a PAC script whose setting could not be used
    /// ([`PacSource::Unusable`](crate::PacSource::Unusable)), so every request with a host
    /// fails: a static proxy configured beside it is not used in its place.
    #[error("the configured proxy auto-config setting could not be used")]
    PacUnusable {
        /// The value that made the script unusable. Its
        /// [`affected_scheme`](RejectedValue::affected_scheme) is `None`.
        rejected: RejectedValue,
    },

    /// `resolve_with_pac` + a script [`Url`](crate::PacSource::Url) without script body.
    /// Fetch is caller's job.
    #[error(
        "the PAC script at {} must be fetched by the caller before it can be evaluated",
        crate::util::MaskedUrl(.url)
    )]
    PacFetchRequired { url: url::Url },

    /// PAC run failed (syntax, throw, limits).
    #[error("PAC evaluation failed: {reason}")]
    PacEvaluation { reason: String },

    /// Evaluating a PAC script overran `PacPolicy::timeout`.
    #[error("PAC evaluation exceeded its {timeout:?} budget")]
    PacTimeout { timeout: std::time::Duration },

    /// Every PAC evaluation slot stayed taken for the whole of `PacPolicy::timeout`, so the
    /// script did not start. The PAC engines run at most `limit` evaluations per process. A
    /// `pac-quickjs` evaluation still running at its timeout gives its slot back while fewer
    /// than `limit` others are in the same state, and otherwise keeps it until its script
    /// ends. A `pac-subprocess` worker is killed at the deadline; a name lookup it asked for
    /// keeps its slot until it returns.
    ///
    /// A child of `fork` starts with every slot free. If the child evaluates PAC itself, fork
    /// while no evaluation runs: a fork while another thread holds the slot count's lock
    /// leaves the child waiting on that lock indefinitely.
    #[error("no PAC evaluation slot came free within {timeout:?} ({limit} still running)")]
    PacSaturated {
        /// Budget spent waiting.
        timeout: std::time::Duration,
        /// Evaluation threads this process allows at once.
        limit: usize,
    },

    /// `FindProxyForURL` returned nothing usable (malformed candidates skipped first).
    #[error("PAC script returned no usable proxy candidate: {result:?}")]
    PacInvalidResult {
        /// Raw return string, or the JS type of a returned value that is not a string.
        result: String,
    },

    /// `pac` on but no engine (`pac-quickjs` or a custom `pac::PacEvaluator`).
    #[error(
        "no PAC JavaScript engine is enabled; build with `pac-quickjs` (not on Android or iOS), \
         or attach a native resolver through `pac::PacResolver`"
    )]
    PacEngineUnavailable,
}

impl Error {
    pub(crate) fn proxy_server(input: impl AsRef<str>, reason: impl std::fmt::Display) -> Self {
        Error::InvalidProxyServer {
            input: redact_offending_token(input.as_ref()),
            reason: reason.to_string(),
        }
    }

    pub(crate) fn bypass(input: impl AsRef<str>, reason: impl std::fmt::Display) -> Self {
        Error::InvalidBypassPattern {
            input: redact_offending_token(input.as_ref()),
            reason: reason.to_string(),
        }
    }

    pub(crate) fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Error::Io {
            context: context.into(),
            source,
        }
    }

    #[cfg_attr(not(feature = "pac"), allow(dead_code))]
    pub(crate) fn pac_invalid_result(result: impl AsRef<str>) -> Self {
        Error::PacInvalidResult {
            result: crate::util::redact_and_sanitize_untrusted(result.as_ref()),
        }
    }

    #[cfg_attr(
        not(any(
            pac_quickjs,
            feature = "pac-subprocess",
            all(windows, feature = "pac-windows-native")
        )),
        allow(dead_code)
    )]
    pub(crate) fn pac_evaluation(reason: impl AsRef<str>) -> Self {
        Error::PacEvaluation {
            reason: crate::util::redact_and_sanitize_untrusted(reason.as_ref()),
        }
    }
}

impl std::fmt::Debug for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidProxyServer { input, reason } => f
                .debug_struct("InvalidProxyServer")
                .field("input", input)
                .field("reason", reason)
                .finish(),
            Error::InvalidBypassPattern { input, reason } => f
                .debug_struct("InvalidBypassPattern")
                .field("input", input)
                .field("reason", reason)
                .finish(),
            Error::UnsupportedProxyScheme(scheme) => f
                .debug_tuple("UnsupportedProxyScheme")
                .field(scheme)
                .finish(),
            Error::CgiHttpProxy { variable } => f
                .debug_struct("CgiHttpProxy")
                .field("variable", variable)
                .finish(),
            Error::Io { context, source } => f
                .debug_struct("Io")
                .field("context", context)
                .field("source", source)
                .finish(),
            Error::Sandboxed { sandbox, reason } => f
                .debug_struct("Sandboxed")
                .field("sandbox", sandbox)
                .field("reason", reason)
                .finish(),
            Error::Unsupported => write!(f, "Unsupported"),
            Error::PacNotSupported { mode } => f
                .debug_struct("PacNotSupported")
                .field("mode", mode)
                .finish(),
            Error::ProxyEntryUnusable { scheme, rejected } => f
                .debug_struct("ProxyEntryUnusable")
                .field("scheme", scheme)
                .field("rejected", rejected)
                .finish(),
            Error::PacUnusable { rejected } => f
                .debug_struct("PacUnusable")
                .field("rejected", rejected)
                .finish(),
            Error::PacFetchRequired { url } => f
                .debug_struct("PacFetchRequired")
                .field("url", &format_args!("{}", crate::util::MaskedUrl(url)))
                .finish(),
            Error::PacEvaluation { reason } => f
                .debug_struct("PacEvaluation")
                .field("reason", reason)
                .finish(),
            Error::PacTimeout { timeout } => f
                .debug_struct("PacTimeout")
                .field("timeout", timeout)
                .finish(),
            Error::PacSaturated { timeout, limit } => f
                .debug_struct("PacSaturated")
                .field("timeout", timeout)
                .field("limit", limit)
                .finish(),
            Error::PacInvalidResult { result } => f
                .debug_struct("PacInvalidResult")
                .field("result", result)
                .finish(),
            Error::PacEngineUnavailable => write!(f, "PacEngineUnavailable"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "hunter2";

    #[test]
    fn proxy_server_masks_the_password_in_display_and_debug() {
        let input = format!("http://alice:{SECRET}@proxy.corp:99999");
        let error = Error::proxy_server(&input, "port out of range");

        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains(SECRET), "{display}");
        assert!(!debug.contains(SECRET), "{debug}");
        assert!(display.contains("proxy.corp"), "{display}");
        assert!(debug.contains("proxy.corp"), "{debug}");
    }

    #[test]
    fn an_unsupported_scheme_masks_credentials_written_ahead_of_it() {
        let input = format!("alice:{SECRET}@http://proxy.corp:8080");
        let error = crate::ProxyEndpoint::parse(&input, 80).unwrap_err();

        assert!(
            matches!(error, Error::UnsupportedProxyScheme(_)),
            "fixture precondition: expected an unsupported-scheme error, got {error:?}"
        );
        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains(SECRET), "{display}");
        assert!(!debug.contains(SECRET), "{debug}");
        #[cfg(feature = "tracing")]
        {
            let traced = crate::trace::SafeError(&error).to_string();
            assert!(!traced.contains(SECRET), "{traced}");
        }
        assert!(display.contains("\"***@http\""), "{display}");
    }

    #[test]
    fn pac_fetch_required_masks_the_password_in_display_and_debug() {
        let url = url::Url::parse(&format!("https://alice:{SECRET}@wpad.corp/proxy.pac")).unwrap();
        let error = Error::PacFetchRequired { url: url.clone() };

        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains(SECRET), "{display}");
        assert!(!debug.contains(SECRET), "{debug}");
        assert!(display.contains("wpad.corp"), "{display}");
        assert!(debug.contains("wpad.corp"), "{debug}");

        if let Error::PacFetchRequired { url: preserved } = &error {
            assert_eq!(preserved, &url);
            assert_eq!(preserved.password(), Some(SECRET));
        } else {
            unreachable!();
        }
    }

    #[test]
    fn pac_fetch_required_prints_a_url_with_an_at_in_its_query_whole() {
        let url =
            url::Url::parse("http://wpad.corp:8443/proxy.pac?user=alice@corp.example").unwrap();
        let error = Error::PacFetchRequired { url: url.clone() };

        assert!(error.to_string().contains(url.as_str()), "{error}");
        assert!(format!("{error:?}").contains(url.as_str()), "{error:?}");
        let source = format!("{:?}", crate::PacSource::Url(url.clone()));
        assert!(source.contains(url.as_str()), "{source}");
    }

    #[test]
    fn pac_invalid_result_masks_the_password_in_display_and_debug() {
        let error = Error::pac_invalid_result(format!("PROXY alice:{SECRET}@proxy.corp:8080"));

        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains(SECRET), "{display}");
        assert!(!debug.contains(SECRET), "{debug}");
        assert!(display.contains("proxy.corp"), "{display}");
        assert!(debug.contains("proxy.corp"), "{debug}");
    }

    #[test]
    fn pac_invalid_result_strips_control_characters_and_truncates() {
        let error = Error::pac_invalid_result("BOGUS\nWARN a fake second log line\r\nthird");

        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains('\n'), "{display}");
        assert!(!display.contains('\r'), "{display}");
        assert!(!debug.contains('\n'), "{debug}");
        assert!(!debug.contains('\r'), "{debug}");
        assert!(
            display.contains("BOGUS.WARN a fake second log line..third"),
            "{display}"
        );

        let long = Error::pac_invalid_result("y".repeat(4096));
        assert!(long.to_string().len() < 512, "{}", long.to_string().len());
        assert!(long.to_string().contains('…'), "{long}");
    }

    #[test]
    fn proxy_server_reason_does_not_leak_a_password_stranded_past_a_slash() {
        let reason = crate::util::split_host_port(&format!("bob:{SECRET}"))
            .expect_err("a non-numeric \"port\" must fail to parse");
        let error = Error::proxy_server(format!("http://bob:{SECRET}/x@proxy.corp:8080"), reason);

        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains(SECRET), "{display}");
        assert!(!debug.contains(SECRET), "{debug}");
        assert!(display.contains("proxy.corp"), "{display}");
        assert!(debug.contains("proxy.corp"), "{debug}");
    }

    #[test]
    fn bypass_reason_does_not_leak_a_password_before_an_at_sign() {
        let error = crate::bypass::HostPattern::parse(&format!("alice:{SECRET}@proxy.corp"))
            .expect_err("an '@'-bearing entry must be rejected, not silently misparsed");

        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains(SECRET), "{display}");
        assert!(!debug.contains(SECRET), "{debug}");
        assert!(display.contains("proxy.corp"), "{display}");
        assert!(debug.contains("proxy.corp"), "{debug}");
    }

    #[test]
    fn pac_evaluation_masks_the_password_in_display_and_debug() {
        let error = Error::pac_evaluation(format!(
            "the PAC script failed to load: unexpected token in string literal \
             \"http://alice:{SECRET}@proxy.corp/x.pac\""
        ));

        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains(SECRET), "{display}");
        assert!(!debug.contains(SECRET), "{debug}");
        assert!(display.contains("proxy.corp"), "{display}");
        assert!(debug.contains("proxy.corp"), "{debug}");
    }

    #[test]
    fn pac_evaluation_strips_control_characters_in_display_and_debug() {
        let error = Error::pac_evaluation(
            "FindProxyForURL failed: Error: forged\nWARN a fake second log line\r\nthird",
        );

        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains('\n'), "{display}");
        assert!(!display.contains('\r'), "{display}");
        assert!(!debug.contains('\n'), "{debug}");
        assert!(!debug.contains('\r'), "{debug}");
        assert!(
            display.contains("forged.WARN a fake second log line..third"),
            "{display}"
        );
    }

    #[test]
    fn pac_evaluation_truncates_a_long_reason_in_display_and_debug() {
        let error = Error::pac_evaluation(format!("FindProxyForURL failed: {}", "y".repeat(4096)));

        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(display.len() < 512, "{}", display.len());
        assert!(debug.len() < 512, "{}", debug.len());
        assert!(display.contains('…'), "{display}");
        assert!(debug.contains('…'), "{debug}");
    }
}
