use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, JoinHandle, Thread, ThreadId};
use std::time::Duration;

use futures_core::Stream;
use proxy_watch::pac::{PacPolicy, PacScript};
use proxy_watch::{
    BypassRules, CapturedEnv, Effective, EnvPrecedence, Error, Host, ImplicitBypass, ManualProxy,
    PacSource, PasswordState, ProxyAuth, ProxyConfig, ProxyConfigSource, ProxyEntry, ProxyEnv,
    ProxySettings, ProxyStep, ProxyStore, ProxyWatcher, RejectedValue, RejectionKind,
    RejectionSource, Scheme, SourceRecord, Url, WatchEvent, WatchHealth, WatchOptions,
};

#[derive(Debug, PartialEq, Eq)]
pub enum Route {
    /// Try each in order.
    Steps(Vec<ProxyStep>),
    /// The configuration is a PAC script at this URL, left to the caller: no engine
    /// [`RouteOptions`] chose downloads it.
    Pac(String),
    /// The configuration is this PAC script body (the OS's own on macOS and iOS, or a
    /// caller's `autoConfig` script), left to the caller.
    PacInline(String),
    /// The configuration asks for WPAD discovery, left to the caller.
    Wpad,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    /// No PAC ran: the setting in effect is not PAC, the URL has no host, or the route is the
    /// caller's.
    None,
    /// The OS's PAC engine.
    Native,
    /// QuickJS, in this process, under [`RouteOptions`]'s policy.
    QuickJs,
}

impl Engine {
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Native => "native",
            Self::QuickJs => "quickjs",
        }
    }
}

/// A route and the engine that answered it. The OS's engine runs with real DNS and the real
/// local address; QuickJS runs under the policy.
#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    pub route: Route,
    pub engine: Engine,
}

pub struct AnswerFields {
    pub kind: &'static str,
    pub steps: Option<Vec<String>>,
    pub pac_url: Option<String>,
    pub script: Option<String>,
    pub engine: &'static str,
}

impl TryFrom<Answer> for AnswerFields {
    type Error = Failure;

    fn try_from(Answer { route, engine }: Answer) -> Result<Self, Failure> {
        let (kind, steps, pac_url, script) = match route {
            Route::Steps(steps) => (
                "steps",
                Some(steps.iter().map(step_url).collect::<Result<_, _>>()?),
                None,
                None,
            ),
            Route::Pac(url) => ("pac", None, Some(url), None),
            Route::PacInline(script) => ("pac-inline", None, None, Some(script)),
            Route::Wpad => ("wpad", None, None, None),
        };
        Ok(Self {
            kind,
            steps,
            pac_url,
            script,
            engine: engine.name(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureCode {
    ProxyWatch,
    UnsupportedProxyScheme,
    InvalidUrl,
    InvalidProxyServer,
    InvalidBypassPattern,
    CgiHttpProxy,
    Io,
    Sandboxed,
    Unsupported,
    PacNotSupported,
    ProxyEntryUnusable,
    PacFetchRequired,
    PacEvaluation,
    PacTimeout,
    PacSaturated,
    PacInvalidResult,
    PacEngineUnavailable,
    InvalidArgValue,
    WatcherClosed,
    Forked,
}

impl FailureCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProxyWatch => "ERR_PROXY_WATCH",
            Self::UnsupportedProxyScheme => "ERR_UNSUPPORTED_PROXY_SCHEME",
            Self::InvalidUrl => "ERR_INVALID_URL",
            Self::InvalidProxyServer => "ERR_INVALID_PROXY_SERVER",
            Self::InvalidBypassPattern => "ERR_INVALID_BYPASS_PATTERN",
            Self::CgiHttpProxy => "ERR_CGI_HTTP_PROXY",
            Self::Io => "ERR_IO",
            Self::Sandboxed => "ERR_SANDBOXED",
            Self::Unsupported => "ERR_UNSUPPORTED",
            Self::PacNotSupported => "ERR_PAC_NOT_SUPPORTED",
            Self::ProxyEntryUnusable => "ERR_PROXY_ENTRY_UNUSABLE",
            Self::PacFetchRequired => "ERR_PAC_FETCH_REQUIRED",
            Self::PacEvaluation => "ERR_PAC_EVALUATION",
            Self::PacTimeout => "ERR_PAC_TIMEOUT",
            Self::PacSaturated => "ERR_PAC_SATURATED",
            Self::PacInvalidResult => "ERR_PAC_INVALID_RESULT",
            Self::PacEngineUnavailable => "ERR_PAC_ENGINE_UNAVAILABLE",
            Self::InvalidArgValue => "ERR_INVALID_ARG_VALUE",
            Self::WatcherClosed => "ERR_WATCHER_CLOSED",
            Self::Forked => "ERR_FORKED",
        }
    }
}

impl PartialEq<&str> for FailureCode {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Failure {
    pub code: FailureCode,
    pub message: String,
}

impl Failure {
    pub fn new(code: FailureCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl From<&Error> for Failure {
    fn from(error: &Error) -> Self {
        let code = match error {
            Error::InvalidProxyServer { .. } => FailureCode::InvalidProxyServer,
            Error::InvalidBypassPattern { .. } => FailureCode::InvalidBypassPattern,
            Error::UnsupportedProxyScheme(_) => FailureCode::UnsupportedProxyScheme,
            Error::CgiHttpProxy { .. } => FailureCode::CgiHttpProxy,
            Error::Io { .. } => FailureCode::Io,
            Error::Sandboxed { .. } => FailureCode::Sandboxed,
            Error::Unsupported => FailureCode::Unsupported,
            Error::PacNotSupported { .. } => FailureCode::PacNotSupported,
            Error::ProxyEntryUnusable { .. } | Error::PacUnusable { .. } => {
                FailureCode::ProxyEntryUnusable
            }
            Error::PacFetchRequired { .. } => FailureCode::PacFetchRequired,
            Error::PacEvaluation { .. } => FailureCode::PacEvaluation,
            Error::PacTimeout { .. } => FailureCode::PacTimeout,
            Error::PacSaturated { .. } => FailureCode::PacSaturated,
            Error::PacInvalidResult { .. } => FailureCode::PacInvalidResult,
            Error::PacEngineUnavailable => FailureCode::PacEngineUnavailable,
            _ => FailureCode::ProxyWatch,
        };
        Self::new(code, error.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pac {
    /// No engine: the route is [`Route::Pac`], [`Route::PacInline`] or [`Route::Wpad`].
    None,
    /// The OS's PAC engine, which runs with real DNS and the real local address: WinHTTP
    /// on Windows, CFNetwork on macOS and iOS, Android's PAC service. A PAC URL is
    /// downloaded by the OS; a body, the configuration's own or `script`, runs only on
    /// CFNetwork. WPAD runs only with `wpad` on Windows, macOS and iOS. A PAC setting the OS
    /// has no engine for stays the caller's route; a `script` with no engine to run it is
    /// [`Error::PacEngineUnavailable`].
    Native,
    /// QuickJS, in this process, under the policy. Runs a body, the configuration's own
    /// or `script`, and leaves a PAC URL or WPAD without `script` to the caller.
    QuickJs,
    /// [`Native`](Self::Native) where the OS has an engine for the setting in effect, else
    /// [`QuickJs`](Self::QuickJs) where the build carries it, else the caller's route.
    /// Decided before anything runs: an engine's failure is returned, not retried on the
    /// other.
    Auto,
}

/// `"none"` (the default), `"native"`, `"quickjs"` or `"auto"`.
pub fn pac(name: Option<&str>) -> Result<Pac, Failure> {
    match name {
        None | Some("none") => Ok(Pac::None),
        Some("native") => Ok(Pac::Native),
        Some("quickjs") => Ok(Pac::QuickJs),
        Some("auto") => Ok(Pac::Auto),
        Some(other) => Err(Failure::new(
            FailureCode::InvalidArgValue,
            format!("unknown pac {other:?}"),
        )),
    }
}

/// The longest `script` [`RouteOptions::new`] accepts, in bytes.
pub const MAX_SCRIPT_LEN: usize = 1 << 20;

/// The longest QuickJS budget a policy accepts.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(60);

/// Has the C library read `TZ` now, on the thread loading a binding, rather than when
/// QuickJS's `Date` first asks for local time on an evaluation thread. glibc reads `TZ` at
/// the first local-time call and again only at the next `tzset`, so after this no evaluation
/// reads the environment there, and a write to it from the host's thread races none. A
/// binding whose host has not called `tzset` by then calls this once, as it loads (CPython's
/// own start does, through its `time` module). Nothing elsewhere than Unix.
pub fn settle_time_zone() {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn tzset();
        }
        static SETTLED: std::sync::Once = std::sync::Once::new();
        // SAFETY: `tzset` reads `TZ` from the environment, which needs no other thread to
        // write the environment meanwhile. This runs once, as the binding first loads, on
        // the loading thread, before the binding starts any thread; a host that writes the
        // environment from another thread while loading a module breaks this.
        SETTLED.call_once(|| unsafe { tzset() });
    }
}

/// A number from a caller for an error message: as written for most, and in exponent form
/// from 1e21 up and below 1e-6, where the plain form would run to hundreds of digits.
#[must_use]
pub fn shown_number(value: f64) -> String {
    let magnitude = value.abs();
    if value.is_finite() && (magnitude >= 1e21 || (magnitude != 0.0 && magnitude < 1e-6)) {
        format!("{value:e}")
    } else {
        format!("{value}")
    }
}

/// The policy QuickJS runs a script under; `None` keeps [`PacPolicy::new`]'s value. Those
/// defaults answer a script that asks where it runs (`myIpAddress()` is `127.0.0.1`,
/// `dnsResolve` answers `null`, local time is UTC), so a script choosing a proxy by
/// network answers as if off every network.
#[derive(Debug, Default, Clone)]
pub struct PolicyOptions {
    /// What `myIpAddress()` returns.
    pub my_ip_address: Option<String>,
    /// Whether `dnsResolve`, `isResolvable` and `isInNet` query DNS.
    pub resolve_dns: Option<bool>,
    /// Whether DNS answers in internal space (RFC 1918, loopback, …) reach the script.
    pub allow_internal_addresses: Option<bool>,
    /// Seconds east of UTC that the date and time functions take as local.
    pub utc_offset_seconds: Option<i32>,
    /// The budget for one evaluation, 1 ms to [`MAX_TIMEOUT`].
    pub timeout_ms: Option<u64>,
}

pub fn policy(options: &PolicyOptions) -> Result<PacPolicy, Failure> {
    let invalid = |message: String| Failure::new(FailureCode::InvalidArgValue, message);
    let mut policy = PacPolicy::new();
    if let Some(address) = &options.my_ip_address {
        let address = address
            .parse()
            .map_err(|_| invalid(format!("my IP address {address:?} is not an IP address")))?;
        policy = policy.with_my_ip_address(address);
    }
    if let Some(enabled) = options.resolve_dns {
        policy = policy.with_dns_resolution(enabled);
    }
    if let Some(allowed) = options.allow_internal_addresses {
        policy = policy.with_internal_addresses(allowed);
    }
    if let Some(seconds) = options.utc_offset_seconds {
        if seconds.unsigned_abs() >= 86_400 {
            return Err(invalid(format!(
                "a UTC offset of {seconds} s is not within a day"
            )));
        }
        policy = policy.with_local_utc_offset(seconds);
    }
    if let Some(ms) = options.timeout_ms {
        let timeout = Duration::from_millis(ms);
        if timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(invalid(format!(
                "a timeout of {ms} ms is not between 1 ms and {} ms",
                MAX_TIMEOUT.as_millis()
            )));
        }
        policy = policy.with_timeout(Some(timeout));
    }
    Ok(policy)
}

/// How [`route`] treats a PAC configuration, and the destinations the caller sends direct
/// whatever the configuration says.
#[derive(Debug, Clone)]
pub struct RouteOptions {
    pac: Pac,
    script: Option<PacScript>,
    wpad: bool,
    policy: PacPolicy,
    bypass: Option<BypassRules>,
}

impl Default for RouteOptions {
    fn default() -> Self {
        Self {
            pac: Pac::None,
            script: None,
            wpad: false,
            policy: PacPolicy::new(),
            bypass: None,
        }
    }
}

impl RouteOptions {
    /// `script` is a PAC body the caller fetched, for a PAC URL or after its own WPAD
    /// discovery, and runs in place of the configuration's; under a configuration that is not
    /// PAC or WPAD, [`route`] answers from the configuration and does not run it. `wpad`
    /// lets the OS discover a script, which it does on Windows, macOS and iOS. `policy`
    /// applies to QuickJS alone.
    ///
    /// `ERR_INVALID_ARG_VALUE` for a `script` or `wpad` that `pac` gives nothing to run,
    /// and for a `script` over [`MAX_SCRIPT_LEN`].
    pub fn new(
        pac: Pac,
        script: Option<String>,
        wpad: bool,
        policy: PacPolicy,
    ) -> Result<Self, Failure> {
        let invalid = |message: &str| Err(Failure::new(FailureCode::InvalidArgValue, message));
        if pac == Pac::None && script.is_some() {
            return invalid("script needs a pac engine to run it");
        }
        if matches!(pac, Pac::None | Pac::QuickJs) && wpad {
            return invalid("wpad is discovery by the OS, which needs pac \"native\" or \"auto\"");
        }
        if script
            .as_ref()
            .is_some_and(|script| script.len() > MAX_SCRIPT_LEN)
        {
            return invalid("script is longer than 1 MiB");
        }
        Ok(Self {
            pac,
            script: script.map(PacScript::new),
            wpad,
            policy,
            bypass: None,
        })
    }

    /// Sends the destinations `spec` lists direct, before the configuration is consulted:
    /// `no_proxy`'s grammar and matching, with no implicit set of its own, so `localhost`
    /// goes direct only when listed. It adds to the configuration's own exclusions; it
    /// cannot send through a proxy a destination the configuration sends direct. An empty
    /// `spec` adds nothing.
    ///
    /// `ERR_INVALID_ARG_VALUE` for an entry that does not parse, rather than a list that
    /// silently covers less than it says.
    pub fn with_bypass(mut self, spec: &str) -> Result<Self, Failure> {
        let mut rules = proxy_watch::parse::no_proxy(spec);
        if let Some(rejected) = rules.rejected.first() {
            return Err(Failure::new(
                FailureCode::InvalidArgValue,
                format!(
                    "bypass has an entry that does not parse: {}",
                    rejected.redacted_input()
                ),
            ));
        }
        rules.implicit = ImplicitBypass::Empty;
        self.bypass = (!rules.patterns.is_empty()).then_some(rules);
        Ok(self)
    }

    /// No engine: [`Pac::None`].
    pub fn none() -> Self {
        Self::default()
    }
}

const NATIVE_RUNS_URL: bool = cfg!(any(
    windows,
    target_os = "macos",
    target_os = "ios",
    target_os = "android"
));
const NATIVE_RUNS_BODY: bool = cfg!(any(target_os = "macos", target_os = "ios"));
const NATIVE_RUNS_WPAD: bool = cfg!(any(windows, target_os = "macos", target_os = "ios"));

fn body_engine(pac: Pac) -> Engine {
    let native = if NATIVE_RUNS_BODY {
        Engine::Native
    } else {
        Engine::None
    };
    let quickjs = if proxy_watch::pac::QUICKJS_AVAILABLE {
        Engine::QuickJs
    } else {
        Engine::None
    };
    match pac {
        Pac::None => Engine::None,
        Pac::Native => native,
        Pac::QuickJs => quickjs,
        Pac::Auto if native == Engine::None => quickjs,
        Pac::Auto => native,
    }
}

/// The route for `url` under `config`. Unless `options` names an engine that runs it, a PAC
/// setting is answered from the setting itself: `resolve` refuses them without saying where
/// the script is. A URL with no host (`mailto:`, `file:`, `data:`) goes direct whatever the
/// setting, so the engine does not change that answer.
pub fn route(config: &ProxyConfig, url: &str, options: &RouteOptions) -> Result<Answer, Failure> {
    let url = Url::parse(url)
        .map_err(|error| Failure::new(FailureCode::InvalidUrl, error.to_string()))?;
    let hostless = matches!(url.host(), None | Some(Host::Domain("")));
    let answer = |route| {
        Ok(Answer {
            route,
            engine: Engine::None,
        })
    };
    if options
        .bypass
        .as_ref()
        .is_some_and(|rules| rules.matches_url(&url))
    {
        return answer(Route::Steps(vec![ProxyStep::Direct]));
    }
    let effective = config.effective();
    let (inline, caller) = match effective {
        Effective::Pac(PacSource::Url(_) | PacSource::Inline(_)) | Effective::AutoDetect
            if hostless =>
        {
            return answer(Route::Steps(vec![ProxyStep::Direct]));
        }
        Effective::Pac(PacSource::Url(url)) => (false, Route::Pac(url.to_string())),
        Effective::Pac(PacSource::Inline(script)) => (true, Route::PacInline(script.clone())),
        Effective::AutoDetect => (false, Route::Wpad),
        _ => {
            return proxy_watch::resolve(config, &url)
                .map_err(|error| Failure::from(&error))
                .and_then(|steps| answer(Route::Steps(steps)));
        }
    };
    let script = options.script.as_ref();
    let steps = if script.is_some() || inline {
        match body_engine(options.pac) {
            Engine::QuickJs => {
                let steps = proxy_watch::resolve_with_pac(config, &url, script, &options.policy);
                (steps, Engine::QuickJs)
            }
            Engine::Native => (run_body_natively(config, &url, script), Engine::Native),
            Engine::None if script.is_some() || options.pac == Pac::QuickJs => {
                return Err(Failure::from(&Error::PacEngineUnavailable));
            }
            Engine::None => return answer(caller),
        }
    } else {
        let os_runs = match effective {
            Effective::AutoDetect => options.wpad && NATIVE_RUNS_WPAD,
            _ => NATIVE_RUNS_URL,
        };
        if !(os_runs && matches!(options.pac, Pac::Native | Pac::Auto)) {
            return answer(caller);
        }
        match run_natively(config, &url, options.wpad) {
            Err(Error::PacFetchRequired { .. } | Error::PacNotSupported { .. }) => {
                return answer(caller);
            }
            steps => (steps, Engine::Native),
        }
    };
    match steps {
        (Ok(steps), engine) => Ok(Answer {
            route: Route::Steps(steps),
            engine,
        }),
        (Err(error), _) => Err(Failure::from(&error)),
    }
}

#[cfg(any(windows, target_os = "macos", target_os = "ios", target_os = "android"))]
fn run_natively(config: &ProxyConfig, url: &Url, wpad: bool) -> Result<Vec<ProxyStep>, Error> {
    use proxy_watch::pac::NativePacResolver;
    static NATIVE: [OnceLock<NativePacResolver>; 2] = [OnceLock::new(), OnceLock::new()];
    let slot = &NATIVE[usize::from(wpad)];
    let resolver = match slot.get() {
        Some(resolver) => resolver,
        None => {
            let built = open_native(wpad)?;
            slot.get_or_init(|| built)
        }
    };
    resolver.resolve_config(config, url)
}

#[cfg(windows)]
fn open_native(wpad: bool) -> Result<proxy_watch::pac::NativePacResolver, Error> {
    Ok(proxy_watch::pac::NativePacResolver::new()?.with_wpad(wpad))
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn open_native(wpad: bool) -> Result<proxy_watch::pac::NativePacResolver, Error> {
    Ok(proxy_watch::pac::NativePacResolver::new().with_wpad(wpad))
}

#[cfg(target_os = "android")]
fn open_native(_: bool) -> Result<proxy_watch::pac::NativePacResolver, Error> {
    Ok(proxy_watch::pac::NativePacResolver::new())
}

#[cfg(not(any(windows, target_os = "macos", target_os = "ios", target_os = "android")))]
fn run_natively(_: &ProxyConfig, _: &Url, _: bool) -> Result<Vec<ProxyStep>, Error> {
    Err(Error::PacEngineUnavailable)
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn run_body_natively(
    config: &ProxyConfig,
    url: &Url,
    script: Option<&PacScript>,
) -> Result<Vec<ProxyStep>, Error> {
    proxy_watch::pac::PacResolver::new(PacPolicy::new())
        .with_evaluator(proxy_watch::pac::CfNetworkPacEvaluator::new())
        .resolve_config(config, url, script)
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
fn run_body_natively(
    _: &ProxyConfig,
    _: &Url,
    _: Option<&PacScript>,
) -> Result<Vec<ProxyStep>, Error> {
    Err(Error::PacEngineUnavailable)
}

/// Kebab-case name for a source.
pub fn source_label(source: &ProxyConfigSource) -> String {
    source.name().to_owned()
}

/// Kebab-case name for a store whose notification route failed.
pub fn store_label(store: ProxyStore) -> String {
    store.name().to_owned()
}

/// `"direct"`, or the proxy URL with its scheme and credentials.
pub fn step_url(step: &ProxyStep) -> Result<String, Failure> {
    match step {
        ProxyStep::Direct => Ok("direct".to_owned()),
        step => step.to_url().map(String::from).ok_or_else(|| {
            Failure::new(FailureCode::ProxyWatch, format!("{step:?} has no URL form"))
        }),
    }
}

/// The OS settings, or a direct configuration where there are none to read (a Linux
/// server or container without a desktop), with `false` in that case.
///
/// `env` is captured on the thread that writes the process environment, so the read can
/// run on another.
pub fn read_os(env: &CapturedEnv) -> Result<(ProxyConfig, bool), Failure> {
    match proxy_watch::read_in(env) {
        Ok(config) => Ok((config, true)),
        Err(Error::Unsupported) => Ok((ProxyConfig::default(), false)),
        Err(error) => Err(Failure::from(&error)),
    }
}

/// `"before-system"` (the default), `"after-system"`, or `"ignore"` as `None`.
pub fn precedence(name: Option<&str>) -> Result<Option<EnvPrecedence>, Failure> {
    match name {
        None | Some("before-system") => Ok(Some(EnvPrecedence::BeforeSystem)),
        Some("after-system") => Ok(Some(EnvPrecedence::AfterSystem)),
        Some("ignore") => Ok(None),
        Some(other) => Err(Failure::new(
            FailureCode::InvalidArgValue,
            format!("unknown precedence {other:?}"),
        )),
    }
}

/// A PAC configuration the caller supplies under `precedence: "only"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoConfig {
    /// The script at this URL: `http:`, `https:` or `file:`.
    Url(String),
    /// The script itself, up to [`MAX_SCRIPT_LEN`].
    Script(String),
}

/// What a read consults, from its `precedence` and `autoConfig` options.
#[derive(Debug)]
pub enum ReadMode {
    /// The OS settings, with the environment layered at this precedence (`None`: not at all).
    Os(Option<EnvPrecedence>),
    /// `"only"` without `autoConfig`: the environment alone, no OS read.
    Env,
    /// `"only"` with `autoConfig`: that configuration alone, attributed to
    /// [`ProxyConfigSource::Caller`].
    Fixed(Box<ProxyConfig>),
}

impl ReadMode {
    /// `precedence` as [`precedence`] reads it, plus `"only"`. `auto_config` is accepted
    /// with `"only"` alone, and not beside an `env` the caller gave (`env_given`): the
    /// configuration comes from one or the other.
    pub fn new(
        precedence: Option<&str>,
        auto_config: Option<AutoConfig>,
        env_given: bool,
    ) -> Result<Self, Failure> {
        if precedence != Some("only") {
            if auto_config.is_some() {
                return Err(Failure::new(
                    FailureCode::InvalidArgValue,
                    "autoConfig is taken with precedence \"only\" alone",
                ));
            }
            return crate::precedence(precedence).map(Self::Os);
        }
        let Some(auto_config) = auto_config else {
            return Ok(Self::Env);
        };
        if env_given {
            return Err(Failure::new(
                FailureCode::InvalidArgValue,
                "env and autoConfig cannot both be given: the configuration comes from one",
            ));
        }
        let record = match auto_config {
            AutoConfig::Url(text) => {
                let url = Url::parse(&text).map_err(|error| {
                    Failure::new(FailureCode::InvalidUrl, format!("autoConfig.url: {error}"))
                })?;
                if !matches!(url.scheme(), "http" | "https" | "file") {
                    return Err(Failure::new(
                        FailureCode::InvalidArgValue,
                        format!(
                            "autoConfig.url is http:, https: or file:, not {}:",
                            url.scheme()
                        ),
                    ));
                }
                SourceRecord::pac(ProxyConfigSource::Caller, url)
            }
            AutoConfig::Script(script) => {
                if script.len() > MAX_SCRIPT_LEN {
                    return Err(Failure::new(
                        FailureCode::InvalidArgValue,
                        "autoConfig.script is longer than 1 MiB",
                    ));
                }
                SourceRecord::pac_inline(ProxyConfigSource::Caller, script)
            }
        };
        Ok(Self::Fixed(Box::new(ProxyConfig::from_records(vec![
            record,
        ]))))
    }

    /// Whether [`layering`](Self::layering) reads the variables it is handed.
    pub fn needs_env(&self) -> bool {
        !matches!(self, Self::Fixed(_) | Self::Os(None))
    }

    /// Refuses a mode that reads no OS settings, for a watch, which would watch nothing.
    pub fn watchable(&self) -> Result<(), Failure> {
        match self {
            Self::Os(_) => Ok(()),
            Self::Env | Self::Fixed(_) => Err(Failure::new(
                FailureCode::InvalidArgValue,
                "precedence \"only\" reads no OS settings, so there is nothing to watch: read once instead",
            )),
        }
    }

    /// The layering for `vars`, or the process environment when `None`. `vars` is not read
    /// where [`needs_env`](Self::needs_env) is false.
    pub fn layering(self, vars: Option<HashMap<String, String>>) -> Result<Layering, Failure> {
        match self {
            Self::Os(precedence) => Layering::new(vars, precedence),
            Self::Env => env_from(vars).map(|env| Layering(Layer::Only(env.to_config()))),
            Self::Fixed(config) => Ok(Layering(Layer::Only(*config))),
        }
    }
}

fn env_from(vars: Option<HashMap<String, String>>) -> Result<ProxyEnv, Failure> {
    match vars {
        Some(vars) => ProxyEnv::from_vars(vars),
        None => ProxyEnv::from_env(),
    }
    .map_err(|error| Failure::from(&error))
}

/// The environment layered over each OS reading, captured once, or under `"only"` the
/// whole configuration, which no OS reading touches.
#[derive(Debug)]
pub struct Layering(Layer);

#[derive(Debug)]
enum Layer {
    Os,
    Env(ProxyEnv, EnvPrecedence),
    Only(ProxyConfig),
}

impl Layering {
    /// `vars`, or the process environment when `None`; nothing at all when `precedence`
    /// is `None`.
    pub fn new(
        vars: Option<HashMap<String, String>>,
        precedence: Option<EnvPrecedence>,
    ) -> Result<Self, Failure> {
        let Some(precedence) = precedence else {
            return Ok(Self(Layer::Os));
        };
        env_from(vars).map(|env| Self(Layer::Env(env, precedence)))
    }

    /// The configuration an OS reading becomes. Under `"only"` the reading is left out.
    pub fn apply(&self, config: ProxyConfig) -> ProxyConfig {
        match &self.0 {
            Layer::Os => config,
            Layer::Env(env, precedence) => config.with_env(env, *precedence),
            Layer::Only(only) => only.clone(),
        }
    }

    /// The snapshot and whether the OS had settings to read: [`read_os`] layered, or under
    /// `"only"` the configuration alone, with `false`, without reading the OS.
    pub fn read(&self, env: &CapturedEnv) -> Result<(ProxyConfig, bool), Failure> {
        match &self.0 {
            Layer::Only(only) => Ok((only.clone(), false)),
            _ => read_os(env).map(|(config, os_readable)| (self.apply(config), os_readable)),
        }
    }
}

struct Inner {
    closed: AtomicBool,
    watcher: Mutex<Option<ProxyWatcher>>,
    pump: Mutex<Option<JoinHandle<()>>>,
    pump_thread: OnceLock<ThreadId>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Clones share one watch.
#[derive(Clone)]
pub struct Watch {
    inner: Arc<Inner>,
    os_readable: bool,
    poll_interval: Option<Duration>,
}

impl std::fmt::Debug for Watch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Watch")
            .field("closed", &self.inner.closed.load(Ordering::SeqCst))
            .field("os_readable", &self.os_readable)
            .finish_non_exhaustive()
    }
}

impl Watch {
    /// Start watching, handing each change after the first reading to `deliver` on the
    /// pump thread until it returns `false` or the watch closes. Where the OS has nothing
    /// to watch, no thread starts and [`Watch::current`] answers direct. The start and every
    /// re-read take the environment from `env`, as [`read_os`] does.
    pub fn start(
        poll_interval: Option<Duration>,
        env: &CapturedEnv,
        thread_name: &str,
        mut deliver: impl FnMut(Result<ProxyConfig, Failure>) -> bool + Send + 'static,
    ) -> Result<Self, Failure> {
        let options = WatchOptions::new().with_poll_interval(poll_interval);
        let (mut watcher, os_readable) = match ProxyWatcher::with_options_in(options, env) {
            Ok(watcher) => (Some(watcher), true),
            Err(Error::Unsupported) => (None, false),
            Err(error) => return Err(Failure::from(&error)),
        };
        if let Some(watcher) = watcher.as_mut() {
            let _ = Pin::new(&mut *watcher).poll_next(&mut Context::from_waker(Waker::noop()));
        }
        let first = watcher.as_ref().map(ProxyWatcher::current);
        let inner = Arc::new(Inner {
            closed: AtomicBool::new(false),
            watcher: Mutex::new(watcher),
            pump: Mutex::new(None),
            pump_thread: OnceLock::new(),
        });
        if let Some(first) = first {
            let pumped = Arc::clone(&inner);
            let pump = thread::Builder::new()
                .name(thread_name.to_owned())
                .spawn(move || pump(&pumped, first, &mut deliver))
                .map_err(|error| Failure::new(FailureCode::ProxyWatch, error.to_string()))?;
            *lock(&inner.pump) = Some(pump);
        }
        Ok(Self {
            inner,
            os_readable,
            poll_interval,
        })
    }

    /// Whether the OS had settings to watch.
    pub fn os_readable(&self) -> bool {
        self.os_readable
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::SeqCst)
    }

    /// The latest OS configuration, before any layering.
    pub fn current(&self) -> Result<ProxyConfig, Failure> {
        self.observe(ProxyWatcher::current, ProxyConfig::default)
    }

    /// How changes reach the watch, failing as [`Watch::current`] does. Where the OS has
    /// nothing to watch, nothing is degraded and no notification is live.
    pub fn health(&self) -> Result<Health, Failure> {
        self.observe(
            |watcher| Health::new(&watcher.health()),
            || Health {
                degraded: Vec::new(),
                has_live_notifications: false,
                poll_interval: self.poll_interval,
            },
        )
    }

    fn observe<T>(
        &self,
        read: impl FnOnce(&ProxyWatcher) -> T,
        unwatched: impl FnOnce() -> T,
    ) -> Result<T, Failure> {
        let closed = || Failure::new(FailureCode::WatcherClosed, "the watcher is closed");
        if self.is_closed() {
            return Err(closed());
        }
        match lock(&self.inner.watcher).as_ref() {
            Some(watcher) => Ok(read(watcher)),
            None if !self.os_readable => Ok(unwatched()),
            None if self.is_closed() => Err(closed()),
            None => Err(stopped_on_its_own()),
        }
    }

    /// Stop watching and wait for the pump thread. Safe to call more than once and from
    /// several threads, each returning once the pump has stopped; from `deliver` itself it
    /// stops without waiting.
    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::SeqCst);
        if self.inner.pump_thread.get() == Some(&thread::current().id()) {
            return;
        }
        let mut pump = lock(&self.inner.pump);
        if let Some(pump) = pump.take() {
            pump.thread().unpark();
            let _ = pump.join();
        }
        drop(pump);
        release(&self.inner);
    }

    /// Stop watching without waiting: the pump thread drops the watcher when it next wakes.
    pub fn close_in_background(&self) {
        if self.inner.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let pump = match self.inner.pump.try_lock() {
            Ok(pump) => pump,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        match pump.as_ref() {
            Some(pump) => pump.thread().unpark(),
            None => release(&self.inner),
        }
    }
}

/// One value a store held that a snapshot dropped. Every name is kebab case.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Rejected {
    /// Why: `invalid-proxy-endpoint`, `invalid-bypass-pattern`, `unknown-proxy-scheme` or
    /// `unsupported-mapping`.
    pub kind: String,
    /// What it was read as: `proxy-server`, `bypass-list`, `environment-variable`,
    /// `kioslaverc`, `gsettings`, `system-configuration`, `proxy-info` or
    /// `internet-settings`.
    pub source: String,
    /// The variable or key it was read from, for every `source` but `proxy-server` and
    /// `bypass-list`.
    pub key: Option<String>,
    pub value: String,
}

impl Rejected {
    fn new(value: &RejectedValue) -> Self {
        let kind = match value.kind() {
            RejectionKind::InvalidProxyEndpoint => "invalid-proxy-endpoint".to_owned(),
            RejectionKind::InvalidBypassPattern => "invalid-bypass-pattern".to_owned(),
            RejectionKind::UnknownProxyScheme => "unknown-proxy-scheme".to_owned(),
            RejectionKind::UnsupportedMapping => "unsupported-mapping".to_owned(),
            other => format!("{other:?}"),
        };
        let (source, key) = match value.source() {
            RejectionSource::ProxyServer => ("proxy-server".to_owned(), None),
            RejectionSource::BypassList => ("bypass-list".to_owned(), None),
            RejectionSource::EnvironmentVariable(key) => {
                ("environment-variable".to_owned(), Some(key.clone()))
            }
            RejectionSource::Kioslaverc(key) => ("kioslaverc".to_owned(), Some(key.clone())),
            RejectionSource::GSettings(key) => ("gsettings".to_owned(), Some(key.clone())),
            RejectionSource::SystemConfiguration(key) => {
                ("system-configuration".to_owned(), Some(key.clone()))
            }
            RejectionSource::ProxyInfo(key) => ("proxy-info".to_owned(), Some(key.clone())),
            RejectionSource::InternetSettings(key) => {
                ("internet-settings".to_owned(), Some(key.clone()))
            }
            other => (format!("{other:?}"), None),
        };
        Self {
            kind,
            source,
            key,
            value: value.redacted_input().to_owned(),
        }
    }

    /// `"<kind> from <source>: <value>"`, or `"<kind> from <source> <key>: <value>"`.
    pub fn text(&self) -> String {
        match &self.key {
            Some(key) => format!("{} from {} {key}: {}", self.kind, self.source, self.value),
            None => format!("{} from {}: {}", self.kind, self.source, self.value),
        }
    }

    fn describe(self) -> Value {
        map([
            ("kind", self.kind.into()),
            ("source", self.source.into()),
            ("key", self.key.into()),
            ("value", self.value.into()),
        ])
    }
}

/// The values the stores held but `config` dropped (settings that silently stopped
/// applying): every drop [`ProxyConfig::rejected`] lists, not only the effective setting's.
pub fn rejected(config: &ProxyConfig) -> Vec<Rejected> {
    config.rejected().into_iter().map(Rejected::new).collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Health {
    /// The stores whose change notification failed, by [`store_label`].
    pub degraded: Vec<String>,
    /// At least one OS change notification is live. Once `false`, it stays `false`.
    pub has_live_notifications: bool,
    /// The re-read interval as requested, before it is raised to the floor.
    pub poll_interval: Option<Duration>,
}

impl Health {
    fn new(health: &WatchHealth) -> Self {
        Self {
            degraded: health.degraded.iter().copied().map(store_label).collect(),
            has_live_notifications: health.has_live_notifications,
            poll_interval: health.poll_interval,
        }
    }
}

/// A language-neutral tree each binding turns into its own dict or object.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    List(Vec<Value>),
    Map(Vec<(String, Value)>),
}

impl From<&str> for Value {
    fn from(text: &str) -> Self {
        Self::Str(text.to_owned())
    }
}

impl From<String> for Value {
    fn from(text: String) -> Self {
        Self::Str(text)
    }
}

impl From<bool> for Value {
    fn from(flag: bool) -> Self {
        Self::Bool(flag)
    }
}

impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Null, Into::into)
    }
}

fn map<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

fn list<T>(items: impl IntoIterator<Item = T>, each: impl Fn(T) -> Value) -> Value {
    Value::List(items.into_iter().map(each).collect())
}

/// The whole snapshot as data: which setting is in effect (`effective`, a name), every
/// source with the settings it holds, the one of them in effect and the drops it recorded,
/// the sources left out, every drop, and `os_readable`.
/// Enumerations are kebab-case strings, and a later core variant is a new string
/// rather than a failure.
pub fn describe(config: &ProxyConfig, os_readable: bool) -> Value {
    map([
        ("effective", effective_kind(config.effective())),
        (
            "sources",
            list(&config.sources, |record| {
                map([
                    ("source", source_label(&record.source).into()),
                    ("settings", describe_settings(&record.settings)),
                    ("effective", effective_kind(record.effective())),
                    ("rejected", list(record.rejected(), describe_rejected)),
                ])
            }),
        ),
        (
            "unreadable",
            list(&config.unreadable, |source| source_label(source).into()),
        ),
        ("rejected", list(rejected(config), Rejected::describe)),
        ("os_readable", os_readable.into()),
    ])
}

fn effective_kind(slot: Effective<'_>) -> Value {
    match slot {
        Effective::Direct => "direct".into(),
        Effective::Manual(_) => "manual".into(),
        Effective::Pac(_) => "pac".into(),
        Effective::AutoDetect => "auto-detect".into(),
        other => format!("{other:?}").into(),
    }
}

fn describe_settings(settings: &ProxySettings) -> Value {
    let pac = settings.pac.as_ref().map(|pac| match pac {
        PacSource::Url(url) => map([("kind", "url".into()), ("url", url.as_str().into())]),
        PacSource::Inline(script) => map([
            ("kind", "inline".into()),
            ("script", script.as_str().into()),
        ]),
        PacSource::Unusable(cause) => map([
            ("kind", "unusable".into()),
            ("rejected", describe_rejected(cause)),
        ]),
        other => map([("kind", format!("{other:?}").into())]),
    });
    let manual = settings.manual.as_ref().map(|manual| {
        map([
            ("proxies", describe_proxies(manual)),
            ("bypass", describe_bypass(&manual.bypass)),
        ])
    });
    map([
        ("auto_detect", settings.auto_detect.into()),
        ("pac", pac.unwrap_or(Value::Null)),
        ("manual", manual.unwrap_or(Value::Null)),
    ])
}

fn describe_proxies(manual: &ManualProxy) -> Value {
    Value::Map(
        Scheme::ALL
            .iter()
            .filter_map(|scheme| {
                manual
                    .per_scheme
                    .get(scheme)
                    .map(|entry| (scheme.as_str().to_owned(), describe_entry(entry)))
            })
            .collect(),
    )
}

fn describe_entry(entry: &ProxyEntry) -> Value {
    match entry {
        ProxyEntry::Use(endpoint) => {
            let auth = endpoint.auth.as_ref();
            map([
                ("kind", "use".into()),
                ("scheme", endpoint.scheme.as_str().into()),
                ("host", endpoint.host.to_string().into()),
                ("port", Value::Int(endpoint.port.into())),
                ("username", auth.map(ProxyAuth::username).into()),
                ("password", auth.and_then(ProxyAuth::password).into()),
                (
                    "password_state",
                    auth.map(|auth| password_state_name(auth.password_state()))
                        .into(),
                ),
            ])
        }
        ProxyEntry::Disabled => map([("kind", "disabled".into())]),
        ProxyEntry::Unusable(value) => map([
            ("kind", "unusable".into()),
            ("rejected", describe_rejected(value)),
        ]),
        other => map([("kind", format!("{other:?}").into())]),
    }
}

fn password_state_name(state: PasswordState) -> String {
    match state {
        PasswordState::Present => "present".to_owned(),
        PasswordState::Absent => "absent".to_owned(),
        PasswordState::NotRead => "not-read".to_owned(),
        PasswordState::InKeychain => "in-keychain".to_owned(),
        other => format!("{other:?}"),
    }
}

fn implicit_name(implicit: ImplicitBypass) -> String {
    match implicit {
        ImplicitBypass::Broad => "broad".to_owned(),
        ImplicitBypass::WinInet => "wininet".to_owned(),
        ImplicitBypass::CfNetwork => "cfnetwork".to_owned(),
        ImplicitBypass::Empty => "empty".to_owned(),
        other => format!("{other:?}"),
    }
}

fn describe_bypass(bypass: &BypassRules) -> Value {
    map([
        (
            "patterns",
            list(&bypass.patterns, |pattern| pattern.to_string().into()),
        ),
        ("implicit", implicit_name(bypass.implicit).into()),
        (
            "exclude_simple_hostnames",
            bypass.exclude_simple_hostnames.into(),
        ),
        ("reversed_exceptions", bypass.reversed_exceptions.into()),
        ("rejected", list(&bypass.rejected, describe_rejected)),
    ])
}

fn describe_rejected(value: &RejectedValue) -> Value {
    Rejected::new(value).describe()
}

fn stopped_on_its_own() -> Failure {
    Failure::new(
        FailureCode::ProxyWatch,
        "the watch has stopped; open a new one",
    )
}

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

fn pump(
    inner: &Inner,
    mut last: ProxyConfig,
    deliver: &mut dyn FnMut(Result<ProxyConfig, Failure>) -> bool,
) {
    let _ = inner.pump_thread.set(thread::current().id());
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut cx = Context::from_waker(&waker);
    while !inner.closed.load(Ordering::SeqCst) {
        let polled = {
            let mut watcher = lock(&inner.watcher);
            let Some(watcher) = watcher.as_mut() else {
                return;
            };
            Pin::new(watcher).poll_next(&mut cx)
        };
        let event = match polled {
            Poll::Pending => {
                thread::park();
                continue;
            }
            Poll::Ready(None) => return stop_on_its_own(inner, deliver),
            Poll::Ready(Some(event)) => event,
        };
        let value = match event {
            WatchEvent::Snapshot { state, .. } => {
                let stopped = state.health.stopped;
                if state.config != last {
                    last = state.config.clone();
                    if !deliver(Ok(state.config)) {
                        break;
                    }
                }
                if stopped {
                    return stop_on_its_own(inner, deliver);
                }
                continue;
            }
            WatchEvent::Error { error, .. } => Err(Failure::from(&error)),
            _ => continue,
        };
        if !deliver(value) {
            break;
        }
    }
    release(inner);
}

fn stop_on_its_own(inner: &Inner, deliver: &mut dyn FnMut(Result<ProxyConfig, Failure>) -> bool) {
    release(inner);
    if !inner.closed.load(Ordering::SeqCst) {
        deliver(Err(stopped_on_its_own()));
    }
}

fn release(inner: &Inner) {
    let watcher = lock(&inner.watcher).take();
    drop(watcher);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(config: &ProxyConfig, url: &str, pac: Pac) -> Result<Route, Failure> {
        let options = RouteOptions::new(pac, None, false, PacPolicy::new())?;
        super::route(config, url, &options).map(|answer| answer.route)
    }

    fn config(vars: &[(&str, &str)]) -> ProxyConfig {
        let env = ProxyEnv::from_vars(vars.iter().copied()).unwrap();
        ProxyConfig::default().with_env(&env, EnvPrecedence::BeforeSystem)
    }

    fn urls(route: Route) -> Vec<String> {
        let Route::Steps(steps) = route else {
            panic!("{route:?} is not steps");
        };
        steps.iter().map(|step| step_url(step).unwrap()).collect()
    }

    #[test]
    fn steps_carry_proxy_urls_with_their_credentials_and_socks_hints() {
        let config = config(&[
            ("https_proxy", "http://user:pass@proxy.example:3128"),
            ("all_proxy", "socks5h://socks.example:1080"),
            ("no_proxy", "internal.example"),
        ]);
        assert_eq!(
            urls(route(&config, "https://a.example/", Pac::None).unwrap()),
            ["http://user:pass@proxy.example:3128/"]
        );
        assert_eq!(
            urls(route(&config, "ftp://a.example/", Pac::None).unwrap()),
            ["socks5h://socks.example:1080"]
        );
        assert_eq!(
            urls(route(&config, "https://internal.example/", Pac::None).unwrap()),
            ["direct"]
        );
    }

    #[test]
    fn an_answer_shows_its_kind_its_one_field_and_its_engine() {
        let fields = |route, engine| AnswerFields::try_from(Answer { route, engine }).unwrap();

        let steps = fields(Route::Steps(vec![ProxyStep::Direct]), Engine::None);
        assert_eq!(steps.kind, "steps");
        assert_eq!(steps.steps, Some(vec!["direct".to_owned()]));
        assert_eq!(
            (steps.pac_url, steps.script, steps.engine),
            (None, None, "none")
        );

        let pac = fields(
            Route::Pac("http://wpad.test/p.pac".to_owned()),
            Engine::Native,
        );
        assert_eq!(pac.kind, "pac");
        assert_eq!(pac.pac_url.as_deref(), Some("http://wpad.test/p.pac"));
        assert_eq!((pac.steps, pac.script, pac.engine), (None, None, "native"));

        let inline = fields(
            Route::PacInline("function F(){}".to_owned()),
            Engine::QuickJs,
        );
        assert_eq!(inline.kind, "pac-inline");
        assert_eq!(inline.script.as_deref(), Some("function F(){}"));
        assert_eq!(
            (inline.steps, inline.pac_url, inline.engine),
            (None, None, "quickjs")
        );

        let wpad = fields(Route::Wpad, Engine::None);
        assert_eq!(wpad.kind, "wpad");
        assert_eq!((wpad.steps, wpad.pac_url, wpad.script), (None, None, None));

        let sources = [
            ProxyConfigSource::Registry,
            ProxyConfigSource::GroupPolicy,
            ProxyConfigSource::WinHttpDefault,
            ProxyConfigSource::SystemConfigurationSetup,
            ProxyConfigSource::SystemConfigurationState,
            ProxyConfigSource::GSettings,
            ProxyConfigSource::Kioslaverc,
            ProxyConfigSource::KioslavercEnv,
            ProxyConfigSource::Portal,
            ProxyConfigSource::Env,
            ProxyConfigSource::ConnectivityManager,
            ProxyConfigSource::CfNetworkSystemSettings,
            ProxyConfigSource::Caller,
            ProxyConfigSource::RegistryLan,
        ];
        assert_eq!(
            sources.each_ref().map(source_label),
            [
                "registry",
                "group-policy",
                "winhttp-default",
                "system-configuration-setup",
                "system-configuration-state",
                "gsettings",
                "kioslaverc",
                "kioslaverc-env",
                "portal",
                "env",
                "connectivity-manager",
                "cfnetwork-system-settings",
                "caller",
                "registry-lan",
            ]
        );
        let stores = [
            ProxyStore::Registry,
            ProxyStore::GroupPolicy,
            ProxyStore::WinHttpDefault,
            ProxyStore::SystemConfiguration,
            ProxyStore::GSettings,
            ProxyStore::Kioslaverc,
            ProxyStore::Portal,
            ProxyStore::Env,
            ProxyStore::ConnectivityManager,
            ProxyStore::CfNetworkSystemSettings,
            ProxyStore::Caller,
        ];
        assert_eq!(
            stores.map(store_label),
            [
                "registry",
                "group-policy",
                "winhttp-default",
                "system-configuration",
                "gsettings",
                "kioslaverc",
                "portal",
                "env",
                "connectivity-manager",
                "cfnetwork-system-settings",
                "caller",
            ]
        );

        let states = [
            PasswordState::Present,
            PasswordState::Absent,
            PasswordState::NotRead,
            PasswordState::InKeychain,
        ];
        assert_eq!(
            states.map(password_state_name),
            ["present", "absent", "not-read", "in-keychain"]
        );
        let implicit = [
            ImplicitBypass::Broad,
            ImplicitBypass::WinInet,
            ImplicitBypass::CfNetwork,
            ImplicitBypass::Empty,
        ];
        assert_eq!(
            implicit.map(implicit_name),
            ["broad", "wininet", "cfnetwork", "empty"]
        );
    }

    fn route_bypassing(config: &ProxyConfig, url: &str, bypass: &str) -> Result<Route, Failure> {
        let options = RouteOptions::none().with_bypass(bypass)?;
        super::route(config, url, &options).map(|answer| answer.route)
    }

    #[test]
    fn bypass_sends_what_it_lists_direct_and_nothing_else() {
        let config = config(&[("https_proxy", "http://proxy.example:3128")]);
        let via =
            |url: &str| urls(route_bypassing(&config, url, ".corp.example, 10.0.0.0/8").unwrap());
        assert_eq!(via("https://api.corp.example/"), ["direct"]);
        assert_eq!(via("https://10.1.2.3/"), ["direct"]);
        assert_eq!(via("https://a.example/"), ["http://proxy.example:3128/"]);
        let pac = ProxyConfig::from_records(vec![SourceRecord::pac(
            ProxyConfigSource::Caller,
            Url::parse("http://wpad.example/proxy.pac").unwrap(),
        )]);
        assert_eq!(
            route_bypassing(&pac, "http://localhost/", ".corp.example").unwrap(),
            Route::Pac("http://wpad.example/proxy.pac".to_owned())
        );
        assert_eq!(
            urls(route_bypassing(&config, "https://a.example/", "").unwrap()),
            ["http://proxy.example:3128/"]
        );
    }

    #[test]
    fn bypass_answers_before_the_mode() {
        let pac = ProxyConfig::from_records(vec![SourceRecord::pac(
            ProxyConfigSource::Caller,
            Url::parse("http://wpad.example/proxy.pac").unwrap(),
        )]);
        assert_eq!(
            urls(route_bypassing(&pac, "https://api.corp.example/", "corp.example").unwrap()),
            ["direct"]
        );
    }

    #[test]
    fn a_bypass_entry_that_does_not_parse_is_refused() {
        let failure = RouteOptions::none().with_bypass("[::1").unwrap_err();
        assert_eq!(failure.code, "ERR_INVALID_ARG_VALUE");
    }

    #[test]
    fn pac_modes_are_answered_with_where_the_script_is() {
        let pac = ProxyConfig::from_records(vec![SourceRecord::pac(
            ProxyConfigSource::Caller,
            Url::parse("http://wpad.example/proxy.pac").unwrap(),
        )]);
        assert_eq!(
            route(&pac, "https://a.example/", Pac::None).unwrap(),
            Route::Pac("http://wpad.example/proxy.pac".to_owned())
        );
    }

    fn serve_pac(body: &'static str) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let _ = stream.read(&mut [0; 4096]);
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        format!("http://127.0.0.1:{port}/proxy.pac")
    }

    #[test]
    fn native_runs_a_pac_url_where_the_os_has_an_engine_and_names_it_elsewhere() {
        let script = serve_pac("function FindProxyForURL(u, h) { return 'PROXY p.example:8080'; }");
        let config = ProxyConfig::from_records(vec![SourceRecord::pac(
            ProxyConfigSource::Caller,
            Url::parse(&script).unwrap(),
        )]);
        let route = route(&config, "http://a.example/", Pac::Native).unwrap();
        if cfg!(any(windows, target_os = "macos")) {
            assert_eq!(urls(route), ["http://p.example:8080/"]);
        } else {
            assert_eq!(route, Route::Pac(script));
        }
    }

    #[test]
    fn a_url_with_no_host_goes_direct_whoever_would_run_the_script() {
        let pac = Url::parse("http://wpad.example/proxy.pac").unwrap();
        const SOURCE: ProxyConfigSource = ProxyConfigSource::Caller;
        for record in [
            SourceRecord::pac(SOURCE, pac.clone()),
            SourceRecord::pac_inline(
                SOURCE,
                "function FindProxyForURL(u, h) { return 'DIRECT'; }".to_owned(),
            ),
            SourceRecord::auto_detect(SOURCE),
        ] {
            let config = ProxyConfig::from_records(vec![record.clone()]);
            for url in ["mailto:someone@a.example", "file:///etc/hosts", "data:,x"] {
                for pac in [Pac::None, Pac::Native, Pac::QuickJs, Pac::Auto] {
                    assert_eq!(
                        urls(route(&config, url, pac).unwrap()),
                        ["direct"],
                        "{record:?} {url} {pac:?}"
                    );
                }
            }
            assert!(!matches!(
                route(&config, "http://a.example/", Pac::None).unwrap(),
                Route::Steps(_)
            ));
        }
    }

    #[test]
    fn each_error_variant_has_its_own_code() {
        let text = || "x".to_owned();
        let dropped =
            proxy_watch::parse::windows_manual(ProxyConfigSource::Caller, "http=h:99999", "");
        let unusable = proxy_watch::resolve(
            &ProxyConfig::from_records(vec![dropped]),
            &Url::parse("http://a.example/").unwrap(),
        )
        .unwrap_err();
        assert!(
            matches!(unusable, Error::ProxyEntryUnusable { .. }),
            "{unusable:?}"
        );
        let mut script = ProxyConfig::from_records(vec![proxy_watch::parse::windows_manual(
            ProxyConfigSource::Caller,
            "http=h:99999",
            "",
        )]);
        let cause = script.sources[0].rejected()[0].clone();
        script.sources[0].settings.pac = Some(PacSource::Unusable(cause));
        let pac_unusable =
            proxy_watch::resolve(&script, &Url::parse("http://a.example/").unwrap()).unwrap_err();
        assert!(
            matches!(pac_unusable, Error::PacUnusable { .. }),
            "{pac_unusable:?}"
        );
        let cases = [
            (
                Error::InvalidProxyServer {
                    input: text(),
                    reason: text(),
                },
                "ERR_INVALID_PROXY_SERVER",
            ),
            (
                Error::InvalidBypassPattern {
                    input: text(),
                    reason: text(),
                },
                "ERR_INVALID_BYPASS_PATTERN",
            ),
            (
                Error::UnsupportedProxyScheme(text()),
                "ERR_UNSUPPORTED_PROXY_SCHEME",
            ),
            (
                Error::CgiHttpProxy { variable: text() },
                "ERR_CGI_HTTP_PROXY",
            ),
            (
                Error::Io {
                    context: text(),
                    source: std::io::Error::other("x"),
                },
                "ERR_IO",
            ),
            (
                Error::Sandboxed {
                    sandbox: text(),
                    reason: text(),
                },
                "ERR_SANDBOXED",
            ),
            (Error::Unsupported, "ERR_UNSUPPORTED"),
            (
                Error::PacNotSupported {
                    mode: proxy_watch::AutoConfigMode::Wpad,
                },
                "ERR_PAC_NOT_SUPPORTED",
            ),
            (
                Error::PacFetchRequired {
                    url: Url::parse("http://a.example/p.pac").unwrap(),
                },
                "ERR_PAC_FETCH_REQUIRED",
            ),
            (
                Error::PacEvaluation { reason: text() },
                "ERR_PAC_EVALUATION",
            ),
            (
                Error::PacTimeout {
                    timeout: Duration::from_secs(1),
                },
                "ERR_PAC_TIMEOUT",
            ),
            (
                Error::PacSaturated {
                    timeout: Duration::from_secs(1),
                    limit: 1,
                },
                "ERR_PAC_SATURATED",
            ),
            (
                Error::PacInvalidResult { result: text() },
                "ERR_PAC_INVALID_RESULT",
            ),
            (Error::PacEngineUnavailable, "ERR_PAC_ENGINE_UNAVAILABLE"),
            (unusable, "ERR_PROXY_ENTRY_UNUSABLE"),
            (pac_unusable, "ERR_PROXY_ENTRY_UNUSABLE"),
        ];
        for (error, code) in cases {
            assert_eq!(Failure::from(&error).code, code, "{error:?}");
        }
    }

    #[test]
    fn each_pac_name_maps_and_others_are_refused() {
        assert_eq!(pac(None).unwrap(), Pac::None);
        assert_eq!(pac(Some("none")).unwrap(), Pac::None);
        assert_eq!(pac(Some("native")).unwrap(), Pac::Native);
        assert_eq!(pac(Some("quickjs")).unwrap(), Pac::QuickJs);
        assert_eq!(pac(Some("auto")).unwrap(), Pac::Auto);
        assert_eq!(pac(Some("v8")).unwrap_err().code, "ERR_INVALID_ARG_VALUE");
    }

    #[test]
    fn a_script_or_wpad_with_no_engine_to_take_it_is_refused() {
        let refused = |pac, script: Option<&str>, wpad| {
            RouteOptions::new(pac, script.map(str::to_owned), wpad, PacPolicy::new())
                .unwrap_err()
                .code
        };
        assert_eq!(
            refused(Pac::None, Some(DIRECT), false),
            "ERR_INVALID_ARG_VALUE"
        );
        assert_eq!(refused(Pac::None, None, true), "ERR_INVALID_ARG_VALUE");
        assert_eq!(refused(Pac::QuickJs, None, true), "ERR_INVALID_ARG_VALUE");
        let long = " ".repeat(MAX_SCRIPT_LEN + 1);
        assert_eq!(
            refused(Pac::Auto, Some(&long), false),
            "ERR_INVALID_ARG_VALUE"
        );
        for pac in [Pac::Native, Pac::Auto] {
            RouteOptions::new(pac, Some(DIRECT.to_owned()), true, PacPolicy::new()).unwrap();
        }
    }

    #[test]
    fn a_number_in_a_message_is_written_as_javascript_writes_it() {
        for (value, shown) in [
            (0.0, "0"),
            (-0.5, "-0.5"),
            (1e-6, "0.000001"),
            (1e-7, "1e-7"),
            (-1e-300, "-1e-300"),
            (1e20, "100000000000000000000"),
            (1e21, "1e21"),
            (-1e300, "-1e300"),
            (f64::INFINITY, "inf"),
        ] {
            assert_eq!(shown_number(value), shown, "{value:?}");
        }
    }

    #[test]
    fn a_policy_takes_each_field_and_refuses_values_out_of_range() {
        let policy = policy(&PolicyOptions {
            my_ip_address: Some("10.1.2.3".to_owned()),
            resolve_dns: Some(true),
            allow_internal_addresses: Some(true),
            utc_offset_seconds: Some(9 * 3600),
            timeout_ms: Some(250),
        })
        .unwrap();
        assert_eq!(policy.my_ip_address().to_string(), "10.1.2.3");
        assert!(policy.resolve_dns());
        assert!(policy.allow_internal_addresses());
        assert_eq!(policy.local_utc_offset(), 9 * 3600);
        assert_eq!(policy.timeout(), Some(Duration::from_millis(250)));

        let defaults = super::policy(&PolicyOptions::default()).unwrap();
        assert_eq!(defaults.my_ip_address(), PacPolicy::new().my_ip_address());
        assert!(!defaults.resolve_dns());
        assert_eq!(defaults.timeout(), PacPolicy::new().timeout());

        for options in [
            PolicyOptions {
                my_ip_address: Some("corp.example".to_owned()),
                ..PolicyOptions::default()
            },
            PolicyOptions {
                utc_offset_seconds: Some(-86_400),
                ..PolicyOptions::default()
            },
            PolicyOptions {
                timeout_ms: Some(0),
                ..PolicyOptions::default()
            },
            PolicyOptions {
                timeout_ms: Some(60_001),
                ..PolicyOptions::default()
            },
        ] {
            assert_eq!(
                super::policy(&options).unwrap_err().code,
                FailureCode::InvalidArgValue,
                "{options:?}"
            );
        }
    }

    const DIRECT: &str = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
    const BY_NETWORK: &str = "function FindProxyForURL(u, h) { \
        return isInNet(myIpAddress(), '10.0.0.0', '255.0.0.0') ? 'PROXY corp.example:8080' : 'DIRECT'; }";

    fn answer(
        config: &ProxyConfig,
        pac: Pac,
        script: Option<&str>,
        policy: PacPolicy,
    ) -> Result<Answer, Failure> {
        let options = RouteOptions::new(pac, script.map(str::to_owned), false, policy)?;
        super::route(config, "http://a.example/", &options)
    }

    fn steps(answer: Answer) -> (Vec<String>, &'static str) {
        let engine = answer.engine.name();
        (urls(answer.route), engine)
    }

    #[test]
    fn quickjs_is_built_in_wherever_the_manifest_asks_for_it() {
        let asked = cfg!(any(
            all(
                any(target_arch = "x86_64", target_arch = "aarch64"),
                any(windows, target_os = "linux", target_os = "macos")
            ),
            all(target_arch = "arm", target_os = "linux", target_env = "gnu")
        ));
        assert!(!asked || proxy_watch::pac::QUICKJS_AVAILABLE);
    }

    #[test]
    fn quickjs_runs_a_script_under_the_policy_and_says_so() {
        if !proxy_watch::pac::QUICKJS_AVAILABLE {
            return;
        }
        let pac = ProxyConfig::from_records(vec![SourceRecord::pac(
            ProxyConfigSource::Caller,
            Url::parse("http://wpad.example/proxy.pac").unwrap(),
        )]);
        assert_eq!(
            steps(answer(&pac, Pac::QuickJs, Some(BY_NETWORK), PacPolicy::new()).unwrap()),
            (vec!["direct".to_owned()], "quickjs")
        );
        let inside = PacPolicy::new().with_my_ip_address("10.1.2.3".parse().unwrap());
        assert_eq!(
            steps(answer(&pac, Pac::QuickJs, Some(BY_NETWORK), inside).unwrap()),
            (vec!["http://corp.example:8080/".to_owned()], "quickjs")
        );
        let left = answer(&pac, Pac::QuickJs, None, PacPolicy::new()).unwrap();
        assert_eq!(
            left.route,
            Route::Pac("http://wpad.example/proxy.pac".to_owned())
        );
        assert_eq!(left.engine, Engine::None);
        assert_eq!(
            answer(
                &pac,
                Pac::QuickJs,
                Some("this is not javascript"),
                PacPolicy::new()
            )
            .unwrap_err()
            .code,
            "ERR_PAC_EVALUATION"
        );
    }

    #[test]
    fn an_inline_body_runs_on_the_engine_pac_names() {
        let inline = ProxyConfig::from_records(vec![SourceRecord::pac_inline(
            ProxyConfigSource::Caller,
            "function FindProxyForURL(u, h) { return 'PROXY p.example:3128'; }".to_owned(),
        )]);
        let ran = |answer: Answer| {
            assert_eq!(urls(answer.route), ["http://p.example:3128/"]);
            answer.engine
        };
        let native_body = cfg!(any(target_os = "macos", target_os = "ios"));
        let quickjs = proxy_watch::pac::QUICKJS_AVAILABLE;
        match answer(&inline, Pac::Native, None, PacPolicy::new()) {
            Ok(answer) if native_body => assert_eq!(ran(answer), Engine::Native),
            other => assert!(matches!(other.unwrap().route, Route::PacInline(_))),
        }
        match answer(&inline, Pac::QuickJs, None, PacPolicy::new()) {
            Ok(answer) if quickjs => assert_eq!(ran(answer), Engine::QuickJs),
            other => assert_eq!(other.unwrap_err().code, "ERR_PAC_ENGINE_UNAVAILABLE"),
        }
        let auto = answer(&inline, Pac::Auto, None, PacPolicy::new()).unwrap();
        match (native_body, quickjs) {
            (true, _) => assert_eq!(ran(auto), Engine::Native),
            (false, true) => assert_eq!(ran(auto), Engine::QuickJs),
            (false, false) => assert!(matches!(auto.route, Route::PacInline(_))),
        }
    }

    #[test]
    fn native_never_hands_a_script_to_quickjs() {
        let pac = ProxyConfig::from_records(vec![SourceRecord::pac(
            ProxyConfigSource::Caller,
            Url::parse("http://wpad.example/proxy.pac").unwrap(),
        )]);
        let answered = answer(&pac, Pac::Native, Some(DIRECT), PacPolicy::new());
        if cfg!(any(target_os = "macos", target_os = "ios")) {
            assert_eq!(answered.unwrap().engine, Engine::Native);
        } else {
            assert_eq!(answered.unwrap_err().code, "ERR_PAC_ENGINE_UNAVAILABLE");
        }
    }

    #[test]
    fn wpad_without_a_script_or_os_discovery_is_the_callers() {
        let wpad =
            ProxyConfig::from_records(vec![SourceRecord::auto_detect(ProxyConfigSource::Caller)]);
        for pac in [Pac::None, Pac::Native, Pac::QuickJs, Pac::Auto] {
            let answered = answer(&wpad, pac, None, PacPolicy::new()).unwrap();
            assert_eq!(
                answered,
                Answer {
                    route: Route::Wpad,
                    engine: Engine::None
                },
                "{pac:?}"
            );
        }
    }

    #[test]
    fn a_setting_that_is_not_pac_runs_no_engine_and_ignores_the_script() {
        let manual = config(&[("http_proxy", "http://p.example:1")]);
        for pac in [Pac::Native, Pac::QuickJs, Pac::Auto] {
            let answered = answer(&manual, pac, Some(DIRECT), PacPolicy::new()).unwrap();
            assert_eq!(
                steps(answered),
                (vec!["http://p.example:1/".to_owned()], "none")
            );
        }
    }

    #[test]
    fn an_unusable_pac_setting_fails_every_engine_and_runs_no_script() {
        let mut record = proxy_watch::parse::windows_manual(
            ProxyConfigSource::Registry,
            "http=ok:8080;https=h:-1",
            "",
        );
        let cause = record.rejected().first().expect("a drop").clone();
        record.settings.pac = Some(PacSource::Unusable(cause));
        let unusable = ProxyConfig::from_records(vec![record]);
        let cases = [Pac::Native, Pac::QuickJs, Pac::Auto]
            .into_iter()
            .flat_map(|pac| [(pac, None), (pac, Some(DIRECT))])
            .chain([(Pac::None, None)]);
        for (pac, script) in cases {
            let failure = answer(&unusable, pac, script, PacPolicy::new()).unwrap_err();
            assert_eq!(
                failure.code, "ERR_PROXY_ENTRY_UNUSABLE",
                "{pac:?} {script:?}"
            );
        }
    }

    #[test]
    fn current_refuses_rather_than_answering_direct_once_the_watch_has_stopped() {
        let watch = |os_readable| Watch {
            inner: Arc::new(Inner {
                closed: AtomicBool::new(false),
                watcher: Mutex::new(None),
                pump: Mutex::new(None),
                pump_thread: OnceLock::new(),
            }),
            os_readable,
            poll_interval: Some(Duration::from_secs(5)),
        };
        assert_eq!(watch(true).current().unwrap_err().code, "ERR_PROXY_WATCH");
        assert_eq!(watch(true).health().unwrap_err().code, "ERR_PROXY_WATCH");
        assert_eq!(watch(false).current().unwrap(), ProxyConfig::default());
        assert_eq!(
            watch(false).health().unwrap(),
            Health {
                degraded: Vec::new(),
                has_live_notifications: false,
                poll_interval: Some(Duration::from_secs(5)),
            }
        );

        for os_readable in [true, false] {
            let closed = watch(os_readable);
            closed.close();
            assert_eq!(closed.current().unwrap_err().code, "ERR_WATCHER_CLOSED");
            assert_eq!(closed.health().unwrap_err().code, "ERR_WATCHER_CLOSED");
        }
    }

    #[test]
    fn a_second_close_waits_for_the_pump_as_the_first_does() {
        let (watch, stopped) = slow_pump();
        let first = {
            let watch = watch.clone();
            thread::spawn(move || watch.close())
        };
        while !watch.is_closed() {
            thread::yield_now();
        }
        watch.close();
        assert!(stopped.load(Ordering::SeqCst));
        first.join().unwrap();
    }

    #[test]
    fn a_close_after_a_background_close_waits_for_the_pump() {
        let (watch, stopped) = slow_pump();
        watch.clone().close_in_background();
        watch.close();
        assert!(stopped.load(Ordering::SeqCst));
    }

    fn slow_pump() -> (Watch, Arc<AtomicBool>) {
        let inner = Arc::new(Inner {
            closed: AtomicBool::new(false),
            watcher: Mutex::new(None),
            pump: Mutex::new(None),
            pump_thread: OnceLock::new(),
        });
        let stopped = Arc::new(AtomicBool::new(false));
        let pump = {
            let (inner, stopped) = (Arc::clone(&inner), Arc::clone(&stopped));
            thread::spawn(move || {
                while !inner.closed.load(Ordering::SeqCst) {
                    thread::park();
                }
                thread::sleep(Duration::from_millis(200));
                stopped.store(true, Ordering::SeqCst);
            })
        };
        *lock(&inner.pump) = Some(pump);
        let watch = Watch {
            inner,
            os_readable: true,
            poll_interval: None,
        };
        (watch, stopped)
    }

    #[test]
    fn a_url_that_does_not_parse_is_an_invalid_url() {
        let error = route(&ProxyConfig::default(), "not a url", Pac::None).unwrap_err();
        assert_eq!(error.code, "ERR_INVALID_URL");
    }

    #[test]
    fn each_precedence_name_maps_ignore_layers_nothing_and_others_are_refused() {
        assert_eq!(precedence(Some("ignore")).unwrap(), None);
        assert_eq!(
            precedence(Some("after-system")).unwrap(),
            Some(EnvPrecedence::AfterSystem)
        );
        assert_eq!(
            precedence(None).unwrap(),
            precedence(Some("before-system")).unwrap()
        );
        assert_eq!(
            precedence(Some("sideways")).unwrap_err().code,
            "ERR_INVALID_ARG_VALUE"
        );
        let vars = HashMap::from([("https_proxy".to_owned(), "http://p.example:1".to_owned())]);
        let ignored = Layering::new(Some(vars), None).unwrap();
        assert_eq!(
            urls(
                route(
                    &ignored.apply(ProxyConfig::default()),
                    "https://a.example/",
                    Pac::None
                )
                .unwrap()
            ),
            ["direct"]
        );
    }

    fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn only_reads_the_variables_alone_and_reports_no_os() {
        let layering = ReadMode::new(Some("only"), None, true)
            .unwrap()
            .layering(Some(vars(&[
                ("https_proxy", "http://p.example:3128"),
                ("no_proxy", "<local>,.corp.example"),
            ])))
            .unwrap();
        let (config, os_readable) = layering.read(&CapturedEnv::capture()).unwrap();
        assert!(!os_readable);
        assert_eq!(
            config
                .sources
                .iter()
                .map(|record| record.source)
                .collect::<Vec<_>>(),
            [ProxyConfigSource::Env]
        );
        assert_eq!(
            urls(route(&config, "https://a.example/", Pac::None).unwrap()),
            ["http://p.example:3128/"]
        );
        for direct in [
            "https://intranet/",
            "https://x.corp.example/",
            "https://localhost/",
        ] {
            assert_eq!(
                urls(route(&config, direct, Pac::None).unwrap()),
                ["direct"],
                "{direct}"
            );
        }
        let os = ProxyConfig::from_records(vec![SourceRecord::direct(ProxyConfigSource::Registry)]);
        assert_eq!(layering.apply(os), config);
    }

    #[test]
    fn only_with_a_proxy_that_does_not_parse_fails_that_scheme_rather_than_going_direct() {
        let (config, _) = ReadMode::new(Some("only"), None, true)
            .unwrap()
            .layering(Some(vars(&[("https_proxy", "http://[bad")])))
            .unwrap()
            .read(&CapturedEnv::capture())
            .unwrap();
        assert_eq!(
            route(&config, "https://a.example/", Pac::None)
                .unwrap_err()
                .code,
            "ERR_PROXY_ENTRY_UNUSABLE"
        );
    }

    #[test]
    fn auto_config_is_the_callers_pac_configuration_and_reads_no_variables() {
        let script = "function FindProxyForURL(u, h) { return \"DIRECT\"; }";
        let mode = ReadMode::new(
            Some("only"),
            Some(AutoConfig::Script(script.to_owned())),
            false,
        )
        .unwrap();
        assert!(!mode.needs_env());
        let (config, os_readable) = mode
            .layering(None)
            .unwrap()
            .read(&CapturedEnv::capture())
            .unwrap();
        assert!(!os_readable);
        assert_eq!(config.sources[0].source, ProxyConfigSource::Caller);
        assert_eq!(
            route(&config, "https://a.example/", Pac::None).unwrap(),
            Route::PacInline(script.to_owned())
        );

        let (config, _) = ReadMode::new(
            Some("only"),
            Some(AutoConfig::Url("http://wpad.example/proxy.pac".to_owned())),
            false,
        )
        .unwrap()
        .layering(None)
        .unwrap()
        .read(&CapturedEnv::capture())
        .unwrap();
        assert_eq!(
            route(&config, "https://a.example/", Pac::None).unwrap(),
            Route::Pac("http://wpad.example/proxy.pac".to_owned())
        );
    }

    #[test]
    fn auto_config_is_refused_outside_only_beside_env_and_when_malformed() {
        let url = |text: &str| Some(AutoConfig::Url(text.to_owned()));
        let code = |result: Result<ReadMode, Failure>| result.unwrap_err().code;
        assert_eq!(
            code(ReadMode::new(None, url("http://w.example/p"), false)),
            "ERR_INVALID_ARG_VALUE"
        );
        assert_eq!(
            code(ReadMode::new(
                Some("ignore"),
                url("http://w.example/p"),
                false
            )),
            "ERR_INVALID_ARG_VALUE"
        );
        assert_eq!(
            code(ReadMode::new(Some("only"), url("http://w.example/p"), true)),
            "ERR_INVALID_ARG_VALUE"
        );
        assert_eq!(
            code(ReadMode::new(Some("only"), url("not a url"), false)),
            "ERR_INVALID_URL"
        );
        assert_eq!(
            code(ReadMode::new(Some("only"), url("ftp://w.example/p"), false)),
            "ERR_INVALID_ARG_VALUE"
        );
        let long = Some(AutoConfig::Script(" ".repeat(MAX_SCRIPT_LEN + 1)));
        assert_eq!(
            code(ReadMode::new(Some("only"), long, false)),
            "ERR_INVALID_ARG_VALUE"
        );
        assert!(ReadMode::new(Some("only"), url("file:///etc/proxy.pac"), false).is_ok());
    }

    #[test]
    fn only_cannot_be_watched_and_the_os_modes_can() {
        assert_eq!(
            ReadMode::new(Some("only"), None, false)
                .unwrap()
                .watchable()
                .unwrap_err()
                .code,
            "ERR_INVALID_ARG_VALUE"
        );
        for name in [
            None,
            Some("before-system"),
            Some("after-system"),
            Some("ignore"),
        ] {
            assert!(
                ReadMode::new(name, None, false)
                    .unwrap()
                    .watchable()
                    .is_ok(),
                "{name:?}"
            );
        }
        assert!(
            !ReadMode::new(Some("ignore"), None, false)
                .unwrap()
                .needs_env()
        );
    }

    fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
        let Value::Map(entries) = value else {
            panic!("{value:?} is not a map");
        };
        entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
            .unwrap_or_else(|| panic!("no {key} in {value:?}"))
    }

    fn first_source(config: &ProxyConfig) -> Value {
        let Value::List(sources) = field(&describe(config, true), "sources").clone() else {
            panic!("sources is not a list");
        };
        sources.into_iter().next().expect("one source")
    }

    #[test]
    fn describe_lists_every_setting_a_source_holds() {
        let url = Url::parse("http://wpad.example/proxy.pac").unwrap();
        let mut record = proxy_watch::parse::windows_manual(
            ProxyConfigSource::Caller,
            "proxy.corp:8080",
            "<local>",
        );
        record.settings.auto_detect = true;
        record.settings.pac = Some(PacSource::Url(url));
        let config = ProxyConfig::from_records(vec![record]);
        assert_eq!(
            field(&describe(&config, true), "effective"),
            &Value::from("auto-detect")
        );
        let source = first_source(&config);
        assert_eq!(field(&source, "effective"), &Value::from("auto-detect"));
        let settings = field(&source, "settings");
        assert_eq!(field(settings, "auto_detect"), &Value::Bool(true));
        assert_eq!(
            field(settings, "pac"),
            &map([
                ("kind", "url".into()),
                ("url", "http://wpad.example/proxy.pac".into())
            ])
        );
        let manual = field(settings, "manual");
        let Value::Map(proxies) = field(manual, "proxies") else {
            panic!("proxies is not a map");
        };
        let all = &proxies
            .iter()
            .find(|(scheme, _)| scheme == "all")
            .unwrap()
            .1;
        assert_eq!(field(all, "host"), &Value::from("proxy.corp"));
        assert_eq!(field(all, "port"), &Value::Int(8080));
        assert_eq!(
            field(field(manual, "bypass"), "patterns"),
            &Value::List(vec!["<local>".into()])
        );

        let script = "function FindProxyForURL(u, h) { return \"DIRECT\"; }".to_owned();
        let mut record = SourceRecord::new(ProxyConfigSource::Caller, Default::default());
        record.settings.auto_detect = true;
        record.settings.pac = Some(PacSource::Inline(script.clone()));
        let settings = field(
            &first_source(&ProxyConfig::from_records(vec![record])),
            "settings",
        )
        .clone();
        assert_eq!(
            field(&settings, "pac"),
            &map([("kind", "inline".into()), ("script", script.into())])
        );
        assert_eq!(field(&settings, "manual"), &Value::Null);
    }

    #[test]
    fn an_unusable_script_is_in_effect_and_named_in_the_pac_slot() {
        let mut record = proxy_watch::parse::windows_manual(
            ProxyConfigSource::Registry,
            "http=h:-1;https=ok:8080",
            "",
        );
        let cause = record.rejected().first().expect("a drop").clone();
        record.settings.pac = Some(PacSource::Unusable(cause.clone()));
        let expected = list(record.rejected(), describe_rejected);
        let source = first_source(&ProxyConfig::from_records(vec![record]));
        assert_eq!(field(&source, "effective"), &Value::from("pac"));
        let settings = field(&source, "settings");
        assert_eq!(
            field(settings, "pac"),
            &map([
                ("kind", "unusable".into()),
                ("rejected", describe_rejected(&cause))
            ])
        );
        let proxies = field(field(settings, "manual"), "proxies");
        assert_eq!(
            field(proxies, "http"),
            &map([
                ("kind", "unusable".into()),
                ("rejected", describe_rejected(&cause))
            ])
        );
        assert_eq!(field(&source, "rejected"), &expected);
    }

    #[test]
    fn a_snapshot_holds_each_setting_once() {
        let mut record = proxy_watch::parse::windows_manual(
            ProxyConfigSource::Registry,
            "http=h:-1;https=ok:8080",
            "<local>",
        );
        record.settings.pac = Some(PacSource::Url(
            Url::parse("http://wpad.example/proxy.pac").unwrap(),
        ));
        let config = ProxyConfig::from_records(vec![record]);
        let keys = |value: &Value| {
            let Value::Map(entries) = value else {
                panic!("{value:?} is not a map");
            };
            entries
                .iter()
                .map(|(key, _)| key.clone())
                .collect::<Vec<_>>()
        };
        let snapshot = describe(&config, true);
        assert_eq!(
            keys(&snapshot),
            [
                "effective",
                "sources",
                "unreadable",
                "rejected",
                "os_readable"
            ]
        );
        assert_eq!(field(&snapshot, "effective"), &Value::from("pac"));
        assert_eq!(
            keys(&first_source(&config)),
            ["source", "settings", "effective", "rejected"]
        );

        let empty = describe(&ProxyConfig::default(), false);
        assert_eq!(field(&empty, "effective"), &Value::from("direct"));
        assert_eq!(field(&empty, "sources"), &Value::List(Vec::new()));
    }

    #[test]
    fn manual_proxies_are_in_effect_when_no_script_or_detection_is_on() {
        let config = ProxyConfig::from_records(vec![proxy_watch::parse::windows_manual(
            ProxyConfigSource::Registry,
            "proxy.corp:8080",
            "",
        )]);
        assert_eq!(
            field(&describe(&config, true), "effective"),
            &Value::from("manual")
        );
        assert_eq!(
            field(&first_source(&config), "effective"),
            &Value::from("manual")
        );
    }

    #[test]
    fn rejected_includes_a_drop_held_beside_the_effective_setting() {
        let mut record = proxy_watch::parse::windows_manual(
            ProxyConfigSource::Registry,
            "http=h:-1;https=ok:8080",
            "",
        );
        record.settings.auto_detect = true;
        let config = ProxyConfig::from_records(vec![record]);
        let values = rejected(&config);
        assert_eq!(values.len(), 1, "{values:?}");
        assert_eq!(
            values[0],
            Rejected {
                kind: "invalid-proxy-endpoint".to_owned(),
                source: "proxy-server".to_owned(),
                key: None,
                value: "http=h:-1".to_owned(),
            }
        );
        assert_eq!(
            values[0].text(),
            "invalid-proxy-endpoint from proxy-server: http=h:-1"
        );
    }
}
