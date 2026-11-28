use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fmt;
use std::net::Ipv6Addr;
use std::ptr;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use url::{Host, Url};

use windows::Win32::Foundation::{ERROR_IO_PENDING, ERROR_SUCCESS, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::Networking::WinHttp::{
    ERROR_WINHTTP_AUTODETECTION_FAILED, ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT,
    ERROR_WINHTTP_INTERNAL_ERROR, ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT,
    WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_ASYNC_RESULT, WINHTTP_AUTO_DETECT_TYPE_DHCP,
    WINHTTP_AUTO_DETECT_TYPE_DNS_A, WINHTTP_AUTOPROXY_AUTO_DETECT, WINHTTP_AUTOPROXY_CONFIG_URL,
    WINHTTP_AUTOPROXY_OPTIONS, WINHTTP_CALLBACK_FLAG_GETPROXYFORURL_COMPLETE,
    WINHTTP_CALLBACK_FLAG_REQUEST_ERROR, WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE,
    WINHTTP_CALLBACK_STATUS_REQUEST_ERROR, WINHTTP_FLAG_ASYNC, WINHTTP_INTERNET_SCHEME_HTTP,
    WINHTTP_INTERNET_SCHEME_HTTPS, WINHTTP_INTERNET_SCHEME_SOCKS, WINHTTP_PROXY_RESULT,
    WINHTTP_PROXY_RESULT_ENTRY, WINHTTP_RESET_ALL, WINHTTP_RESET_OUT_OF_PROC, WinHttpCloseHandle,
    WinHttpCreateProxyResolver, WinHttpFreeProxyResult, WinHttpGetProxyForUrlEx,
    WinHttpGetProxyResult, WinHttpOpen, WinHttpResetAutoProxy, WinHttpSetStatusCallback,
    WinHttpSetTimeouts,
};
use windows::Win32::System::Threading::{SetEvent, WaitForSingleObject};
use windows::core::PCWSTR;

use crate::config::ProxyConfig;
use crate::endpoint::{ProxyEndpoint, ProxyScheme};
use crate::error::Error;
use crate::resolve::ProxyStep;
use crate::settings::{Effective, ManualProxy, PacSource};
use crate::sys::win::ffi::{Event, wide, wide_ptr_to_string};

use super::result::Chain;

/// Default native resolution budget (5 s), covering WPAD discovery and script download as
/// well as evaluation.
pub const DEFAULT_WINHTTP_PAC_TIMEOUT: Duration = Duration::from_secs(5);

const USER_AGENT: &str = "proxy-watch";

/// Where WinHTTP looks for the PAC script (`WINHTTP_AUTOPROXY_OPTIONS`).
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WinHttpPacSource {
    /// WPAD: DHCP option 252, then `wpad.<domain>`. Finding nothing is not an error
    /// ([`WinHttpPacResolver::resolve`]). Needs [`WinHttpPacResolver::with_wpad`].
    AutoDetect,
    Url(Url),
    /// WPAD first, then URL: Windows "auto-detect + script" both ticked. Needs
    /// [`WinHttpPacResolver::with_wpad`].
    /// [`WinHttpPacResolver::resolve_config`] builds this for
    /// a store with auto-detect on and a PAC URL beside it.
    AutoDetectThenUrl(Url),
}

impl fmt::Debug for WinHttpPacSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AutoDetect => f.write_str("AutoDetect"),
            Self::Url(url) => f
                .debug_tuple("Url")
                .field(&format_args!("{}", crate::util::MaskedUrl(url)))
                .finish(),
            Self::AutoDetectThenUrl(url) => f
                .debug_tuple("AutoDetectThenUrl")
                .field(&format_args!("{}", crate::util::MaskedUrl(url)))
                .finish(),
        }
    }
}

impl WinHttpPacSource {
    /// [`PacSource::Url`] → [`Url`](Self::Url), [`Effective::AutoDetect`] →
    /// [`AutoDetect`](Self::AutoDetect); anything else, an
    /// [`Inline`](PacSource::Inline) script included, → `None`.
    ///
    /// ```
    /// # #[cfg(all(windows, feature = "pac-windows-native"))] {
    /// use proxy_watch::pac::WinHttpPacSource;
    /// use proxy_watch::{Effective, ProxyConfigSource, SourceRecord, Url};
    ///
    /// let url = Url::parse("http://wpad.corp/proxy.pac").unwrap();
    /// let record = SourceRecord::pac(ProxyConfigSource::Caller, url);
    /// assert!(matches!(
    ///     WinHttpPacSource::from_effective(record.effective()),
    ///     Some(WinHttpPacSource::Url(_))
    /// ));
    /// assert_eq!(
    ///     WinHttpPacSource::from_effective(Effective::AutoDetect),
    ///     Some(WinHttpPacSource::AutoDetect)
    /// );
    /// assert_eq!(WinHttpPacSource::from_effective(Effective::Direct), None);
    /// # }
    /// ```
    #[must_use]
    pub fn from_effective(effective: Effective<'_>) -> Option<Self> {
        match effective {
            Effective::Pac(PacSource::Url(url)) => Some(Self::Url(url.clone())),
            Effective::AutoDetect => Some(Self::AutoDetect),
            _ => None,
        }
    }

    fn flags(&self) -> u32 {
        match self {
            Self::AutoDetect => WINHTTP_AUTOPROXY_AUTO_DETECT,
            Self::Url(_) => WINHTTP_AUTOPROXY_CONFIG_URL,
            Self::AutoDetectThenUrl(_) => {
                WINHTTP_AUTOPROXY_AUTO_DETECT | WINHTTP_AUTOPROXY_CONFIG_URL
            }
        }
    }

    fn url(&self) -> Option<&Url> {
        match self {
            Self::AutoDetect => None,
            Self::Url(url) | Self::AutoDetectThenUrl(url) => Some(url),
        }
    }
}

fn is_wpad_miss(flags: u32, status: u32) -> bool {
    status == ERROR_WINHTTP_AUTODETECTION_FAILED && flags & WINHTTP_AUTOPROXY_AUTO_DETECT != 0
}

fn wait_millis(timeout: Duration) -> u32 {
    u32::try_from(timeout.as_millis())
        .unwrap_or(u32::MAX)
        .clamp(1, u32::MAX - 1)
}

fn session_timeout_millis(timeout: Duration) -> i32 {
    i32::try_from(timeout.as_millis())
        .unwrap_or(i32::MAX)
        .max(1)
}

/// PAC and WPAD through `WinHttpGetProxyForUrlEx`. Reuse one resolver.
///
/// WPAD needs [`with_wpad(true)`](Self::with_wpad). [`PacPolicy`](super::PacPolicy) does
/// not apply: the script sees real DNS and the real local address.
#[derive(Debug)]
pub struct WinHttpPacResolver {
    session: Session,
    timeout: Duration,
    wpad: bool,
}

impl WinHttpPacResolver {
    /// Open a session with the [`DEFAULT_WINHTTP_PAC_TIMEOUT`] budget.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when WinHTTP cannot open or configure the session.
    pub fn new() -> Result<Self, Error> {
        Self::with_timeout(DEFAULT_WINHTTP_PAC_TIMEOUT)
    }

    /// Open a session with a per-resolution budget.
    ///
    /// # Errors
    ///
    /// [`Error::PacTimeout`] when `timeout` is zero (it does not mean unlimited), or
    /// [`Error::Io`] as for [`new`](Self::new).
    pub fn with_timeout(timeout: Duration) -> Result<Self, Error> {
        if timeout.is_zero() {
            return Err(Error::PacTimeout { timeout });
        }
        let session = Session::open(timeout)?;
        Ok(Self {
            session,
            timeout,
            wpad: false,
        })
    }

    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Allow WPAD discovery. Off by default: whoever answers for `wpad` or DHCP option 252
    /// on the local network chooses the proxy. While off, a WPAD source is
    /// [`Error::PacNotSupported`].
    #[must_use]
    pub fn with_wpad(mut self, wpad: bool) -> Self {
        self.wpad = wpad;
        self
    }

    #[must_use]
    pub fn wpad(&self) -> bool {
        self.wpad
    }

    /// Flush the WinHTTP autoproxy service's cache (scripts and WPAD misses) so the next
    /// resolution discovers and downloads afresh; call it after a network change. The cache
    /// is the service's, so this is machine-wide. Windows 8 or later.
    ///
    /// The service ignores a reset within 30 s of the last one, so such a call is not made
    /// and returns [`AutoProxyReset::TooSoon`]. Only this process's resets are counted, and
    /// one that fails counts too: a service that refuses a reset is not asked again at once.
    ///
    /// A reset does not wait for resolutions and they do not wait for it. One already running,
    /// or started on another thread before this returns, can answer from the cache as it was
    /// before the reset. A resolution started after this returns comes after the reset.
    ///
    /// When the service has stopped answering, this call waits on the service and can take
    /// far longer than any resolution budget; it has no timeout of its own.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when WinHTTP cannot open a session for the reset, or when
    /// `WinHttpResetAutoProxy` fails.
    pub fn reset_auto_proxy(&self) -> Result<AutoProxyReset, Error> {
        {
            let mut last = LAST_RESET.lock().unwrap_or_else(PoisonError::into_inner);
            let now = Instant::now();
            if let Some(retry_after) = reset_wait(*last, now) {
                return Ok(AutoProxyReset::TooSoon { retry_after });
            }
            *last = Some(now);
        }
        let session = ResetSession::open()?;
        // SAFETY: `session.0` is a live session handle, closed when `session` drops.
        let status = unsafe {
            WinHttpResetAutoProxy(session.0, WINHTTP_RESET_ALL | WINHTTP_RESET_OUT_OF_PROC)
        };
        if status != ERROR_SUCCESS.0 {
            return Err(winhttp_error("WinHttpResetAutoProxy", status));
        }
        Ok(AutoProxyReset::Requested)
    }

    /// Resolve `url` via `source` and return the full `FindProxyForURL` chain as
    /// [`ProxyStep`]s. HTTP, HTTPS and SOCKS**4** entries become proxies, `fProxy == FALSE`
    /// becomes Direct, and FTP entries are skipped. Repeats collapse, as in
    /// [`parse_find_proxy_result`](super::parse_find_proxy_result), so the chain can be
    /// shorter than the entry count WinHTTP reported.
    ///
    /// WinHTTP splits the script's result itself, and its answers differ from
    /// [`parse_find_proxy_result`](super::parse_find_proxy_result)'s wherever the result is
    /// spaced or split unusually. Among them: `PROXY\u{a0}a:1` is `a:1` here (a no-break space
    /// ends the keyword), `PROXY a:1\r\nPROXY b:2` is `a:1` here and an error there, and
    /// nothing past the first `DIRECT` arrives, so
    /// `PROXY a:1; DIRECT; PROXY b:2` has no `b:2` either.
    ///
    /// `ERROR_WINHTTP_AUTODETECTION_FAILED` → `[Direct]`, but only from a `source` that
    /// asked for auto-detect. Download / script failure (and that same code from a
    /// URL-only source, where there was nothing to discover) stays an error.
    ///
    /// A hostless URL (`mailto:`, `data:`) is passed to `FindProxyForURL` with an empty
    /// host, as in [`pac::evaluate`](super::evaluate).
    /// [`resolve_config`](Self::resolve_config) returns Direct for hostless URLs without
    /// evaluation.
    ///
    /// A second resolution can reuse what the first one cached. WinHTTP caches the autoproxy
    /// URL and the script. A repeat resolution re-runs the cached script without fetching it,
    /// and a WPAD miss stays cached for as long as the session lives. Dropping the resolver
    /// does not flush the cache. The cached URL and script are shared machine-wide, typically
    /// until the machine's IP address changes. [`reset_auto_proxy`](Self::reset_auto_proxy) flushes it, machine-wide. Unlike
    /// [`ProxyConfig`], the result carries no capture time to say which fetch it came from.
    ///
    /// A [`PacTimeout`](Error::PacTimeout) closes the resolver handle, but the
    /// PAC download keeps running in WinHTTP's AutoProxy service, which serves the whole
    /// machine. Resolutions of the same PAC URL share that download, so a retry issued at once
    /// waits behind it and can spend its own budget there.
    ///
    /// # Errors
    ///
    /// [`Error::PacNotSupported`] for an auto-detect `source` without
    /// [`with_wpad(true)`](Self::with_wpad), [`Error::PacTimeout`], [`Error::PacEvaluation`]
    /// (`ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT`), [`Error::PacInvalidResult`],
    /// [`Error::Io`] (incl. undownloadable PAC URL).
    pub fn resolve(&self, url: &Url, source: &WinHttpPacSource) -> Result<Vec<ProxyStep>, Error> {
        match self.resolve_raw(url, source)? {
            WpadOutcome::Resolved(steps) => Ok(steps),
            WpadOutcome::AutoDetectionFailed => Ok(vec![ProxyStep::Direct]),
        }
    }

    fn resolve_raw(&self, url: &Url, source: &WinHttpPacSource) -> Result<WpadOutcome, Error> {
        if !self.wpad && source.flags() & WINHTTP_AUTOPROXY_AUTO_DETECT != 0 {
            return Err(Error::PacNotSupported {
                mode: crate::AutoConfigMode::Wpad,
            });
        }
        let resolver = Resolver::create(&self.session)?;
        let flags = source.flags();

        let pending = Arc::new(Pending::new(url, source)?);
        let context = register(&pending);

        // SAFETY: `resolver` is open. The URL is NUL-terminated and the options are fully
        // initialised by `Pending::new`; both belong to `pending`, which `IN_FLIGHT` holds
        // until the terminal callback, so they outlive this function's return on a timeout.
        // `context` is a key into `IN_FLIGHT`, never dereferenced.
        let status = unsafe {
            WinHttpGetProxyForUrlEx(
                resolver.0,
                PCWSTR(pending.url.as_ptr()),
                &raw const pending.options,
                Some(context),
            )
        };

        if status != ERROR_IO_PENDING.0 {
            drop(take(context));
            if is_wpad_miss(flags, status) {
                return Ok(WpadOutcome::AutoDetectionFailed);
            }
            if status != ERROR_SUCCESS.0 {
                return Err(winhttp_error("WinHttpGetProxyForUrlEx", status));
            }
        } else {
            // SAFETY: `pending.done` is a live event handle.
            let waited =
                unsafe { WaitForSingleObject(pending.done.raw(), wait_millis(self.timeout)) };
            if waited != WAIT_OBJECT_0 {
                let failed = (waited != WAIT_TIMEOUT).then(std::io::Error::last_os_error);
                return Err(match failed {
                    Some(error) => Error::io("waiting for WinHTTP's proxy answer", error),
                    None => Error::PacTimeout {
                        timeout: self.timeout,
                    },
                });
            }
            let code = pending.status.load(Ordering::Acquire);
            if is_wpad_miss(flags, code) {
                return Ok(WpadOutcome::AutoDetectionFailed);
            }
            if code != ERROR_SUCCESS.0 {
                return Err(winhttp_error("resolving the proxy for a URL", code));
            }
        }

        let mut raw = WINHTTP_PROXY_RESULT::default();
        // SAFETY: `resolver` is open, and `raw` is a valid out-pointer freed by `ProxyResult`.
        let status = unsafe { WinHttpGetProxyResult(resolver.0, &raw mut raw) };
        if status != ERROR_SUCCESS.0 {
            return Err(winhttp_error("WinHttpGetProxyResult", status));
        }
        ProxyResult(raw).to_steps().map(WpadOutcome::Resolved)
    }

    /// [`resolve_with_pac`](crate::resolve_with_pac) with WinHTTP fetching the script.
    /// Direct and Manual go to [`resolve`](crate::resolve()); a hostless URL is Direct.
    ///
    /// The settings after the first come from the store in force
    /// ([`ProxyConfig::primary`]), so the answer depends on `config` and the network alone.
    /// Auto-detect with a PAC URL beside it asks WinHTTP for WPAD, then that URL
    /// ([`WinHttpPacSource::AutoDetectThenUrl`]). A WPAD miss answers with the static proxy
    /// of the same store, or Direct without one.
    ///
    /// A PAC script that cannot be downloaded (`ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT`)
    /// falls back to that static proxy. With no static proxy, the download failure is the
    /// answer. A script that ran and failed, and a timeout, do not fall back.
    ///
    /// # Errors
    ///
    /// [`Error::PacNotSupported`] for an [`Inline`](PacSource::Inline) script, with or without a
    /// host, and beside discovery for a URL with a host; and for WPAD with a host unless [`with_wpad(true)`](Self::with_wpad); otherwise
    /// [`resolve`](Self::resolve)'s errors, or [`resolve`](crate::resolve())'s for Direct,
    /// static proxies and an [`Unusable`](PacSource::Unusable) script. An undownloadable script with a static proxy beside it returns that
    /// proxy's [`resolve`](crate::resolve()) answer instead of the [`Error::Io`].
    pub fn resolve_config(&self, config: &ProxyConfig, url: &Url) -> Result<Vec<ProxyStep>, Error> {
        let effective = config.effective();
        let has_host = crate::endpoint::has_request_host(url);
        match effective {
            Effective::Direct | Effective::Manual(_) | Effective::Pac(PacSource::Unusable(_)) => {
                crate::resolve::resolve_effective(effective, url)
            }
            Effective::Pac(PacSource::Inline(_)) => Err(Error::PacNotSupported {
                mode: crate::AutoConfigMode::PacInline,
            }),
            Effective::AutoDetect if !has_host => Ok(vec![ProxyStep::Direct]),
            Effective::AutoDetect if !self.wpad => Err(Error::PacNotSupported {
                mode: crate::AutoConfigMode::Wpad,
            }),
            Effective::AutoDetect => self.resolve_wpad_with_fallback(config, url),
            Effective::Pac(PacSource::Url(_)) if !has_host => Ok(vec![ProxyStep::Direct]),
            Effective::Pac(PacSource::Url(pac_url)) => fall_back_when_undownloadable(
                self.resolve(url, &WinHttpPacSource::Url(pac_url.clone())),
                static_proxy(config),
                url,
            ),
        }
    }

    fn resolve_wpad_with_fallback(
        &self,
        config: &ProxyConfig,
        url: &Url,
    ) -> Result<Vec<ProxyStep>, Error> {
        let pac = config
            .primary()
            .and_then(|record| record.settings.pac.as_ref());
        if let Some(PacSource::Inline(_)) = pac {
            return Err(Error::PacNotSupported {
                mode: crate::AutoConfigMode::PacInline,
            });
        }
        let pac_url = match pac {
            Some(PacSource::Url(url)) => Some(url),
            _ => None,
        };
        let source = match pac_url {
            Some(pac_url) => WinHttpPacSource::AutoDetectThenUrl(pac_url.clone()),
            None => WinHttpPacSource::AutoDetect,
        };
        let manual = static_proxy(config);

        match self.resolve_raw(url, &source) {
            Ok(WpadOutcome::Resolved(steps)) => Ok(steps),
            Ok(WpadOutcome::AutoDetectionFailed) => match manual {
                Some(manual) => resolve_static(manual, url),
                None => Ok(vec![ProxyStep::Direct]),
            },
            Err(error) => fall_back_when_undownloadable(Err(error), manual, url),
        }
    }
}

fn fall_back_when_undownloadable(
    result: Result<Vec<ProxyStep>, Error>,
    manual: Option<&ManualProxy>,
    url: &Url,
) -> Result<Vec<ProxyStep>, Error> {
    match (result, manual) {
        (Err(error), Some(manual)) if is_undownloadable(&error) => resolve_static(manual, url),
        (result, _) => result,
    }
}

fn is_undownloadable(error: &Error) -> bool {
    matches!(
        error,
        Error::Io { source, .. }
            if source.raw_os_error() == Some(ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT as i32)
    )
}

fn static_proxy(config: &ProxyConfig) -> Option<&ManualProxy> {
    config
        .primary()?
        .settings
        .manual
        .as_ref()
        .filter(|manual| manual.names_a_proxy())
}

fn resolve_static(manual: &ManualProxy, url: &Url) -> Result<Vec<ProxyStep>, Error> {
    crate::resolve::resolve_effective(Effective::Manual(manual), url)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AutoProxyReset {
    /// The reset was handed to the autoproxy service.
    Requested,
    /// The last reset from this process was under 30 s ago; no call was made.
    TooSoon {
        /// How long until a reset is accepted again.
        retry_after: Duration,
    },
}

const RESET_SPACING: Duration = Duration::from_secs(30);

static LAST_RESET: Mutex<Option<Instant>> = Mutex::new(None);

fn reset_wait(last: Option<Instant>, now: Instant) -> Option<Duration> {
    let elapsed = now.saturating_duration_since(last?);
    RESET_SPACING
        .checked_sub(elapsed)
        .filter(|wait| !wait.is_zero())
}

#[derive(Debug)]
enum WpadOutcome {
    Resolved(Vec<ProxyStep>),
    AutoDetectionFailed,
}

fn winhttp_error(context: &str, code: u32) -> Error {
    if code == ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT {
        return Error::pac_evaluation(format!(
            "{context}: the PAC script could not be executed by WinHTTP"
        ));
    }
    Error::io(
        format!("{context} (WinHTTP status {code:#010x})"),
        std::io::Error::from_raw_os_error(code as i32),
    )
}

struct Pending {
    done: Event,
    status: AtomicU32,
    url: Vec<u16>,
    _config_url: Option<Vec<u16>>,
    options: WINHTTP_AUTOPROXY_OPTIONS,
}

// SAFETY: the pointer in `options` is into `_config_url`'s heap buffer, which this struct
// owns and does not change, and an event handle is usable from any thread.
unsafe impl Send for Pending {}
// SAFETY: `SetEvent` and `WaitForSingleObject` are safe to call concurrently on the same event
// handle without mutating `Pending`, and the buffers are only read.
unsafe impl Sync for Pending {}

impl Pending {
    fn new(url: &Url, source: &WinHttpPacSource) -> Result<Self, Error> {
        let config_url = source.url().map(|url| wide(url.as_str()));
        let options = WINHTTP_AUTOPROXY_OPTIONS {
            dwFlags: source.flags(),
            dwAutoDetectFlags: if source.flags() & WINHTTP_AUTOPROXY_AUTO_DETECT == 0 {
                0
            } else {
                WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A
            },
            lpszAutoConfigUrl: PCWSTR(config_url.as_ref().map_or(ptr::null(), Vec::as_ptr)),
            lpvReserved: ptr::null_mut(),
            dwReserved: 0,
            fAutoLogonIfChallenged: false.into(),
        };
        Ok(Self {
            done: Event::new(true, "creating the PAC resolution completion event")?,
            status: AtomicU32::new(ERROR_SUCCESS.0),
            url: wide(&query_url(url)),
            _config_url: config_url,
            options,
        })
    }

    fn finish(&self, code: u32) {
        self.status.store(code, Ordering::Release);
        // SAFETY: `self.done` owns a live handle and caller holds a strong reference to `self`.
        unsafe {
            let _ = SetEvent(self.done.raw());
        }
    }
}

static IN_FLIGHT: Mutex<BTreeMap<usize, Arc<Pending>>> = Mutex::new(BTreeMap::new());

static NEXT_CONTEXT: AtomicUsize = AtomicUsize::new(1);

fn register(pending: &Arc<Pending>) -> usize {
    let context = NEXT_CONTEXT.fetch_add(1, Ordering::Relaxed);
    IN_FLIGHT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(context, Arc::clone(pending));
    context
}

fn take(context: usize) -> Option<Arc<Pending>> {
    IN_FLIGHT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&context)
}

unsafe extern "system" fn status_callback(
    _handle: *mut c_void,
    context: usize,
    status: u32,
    info: *mut c_void,
    info_len: u32,
) {
    let code = match status {
        WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE => ERROR_SUCCESS.0,
        // SAFETY: WinHTTP passes `info_len` readable bytes at `info`, or null.
        WINHTTP_CALLBACK_STATUS_REQUEST_ERROR => unsafe { async_error(info, info_len) },
        _ => return,
    };
    if let Some(pending) = take(context) {
        pending.finish(code);
    }
}

unsafe fn async_error(info: *const c_void, info_len: u32) -> u32 {
    if info.is_null() || (info_len as usize) < size_of::<WINHTTP_ASYNC_RESULT>() {
        return ERROR_WINHTTP_INTERNAL_ERROR;
    }
    // SAFETY: `info` is non-null and at least one `WINHTTP_ASYNC_RESULT` long.
    unsafe { info.cast::<WINHTTP_ASYNC_RESULT>().read_unaligned() }.dwError
}

#[derive(Debug)]
struct Session(*mut c_void, Mutex<()>);

// SAFETY: the handle is closed only in `drop`, which cannot race a call borrowing `&self`.
// That is the one rule "HINTERNET Handles in WinHTTP" states. Microsoft Learn says nothing
// either way about calling one session from several threads at once, so `shared` makes those
// calls one at a time. The resolutions themselves run on per-call resolver handles and are
// not serialised.
unsafe impl Send for Session {}
// SAFETY: As above.
unsafe impl Sync for Session {}

impl Session {
    fn open(timeout: Duration) -> Result<Self, Error> {
        let agent = wide(USER_AGENT);
        // SAFETY: `agent` is a valid NUL-terminated string that outlives the call.
        let handle = unsafe {
            WinHttpOpen(
                PCWSTR(agent.as_ptr()),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                WINHTTP_FLAG_ASYNC,
            )
        };
        if handle.is_null() {
            return Err(last_error("WinHttpOpen"));
        }
        let session = Self(handle, Mutex::new(()));

        let millis = session_timeout_millis(timeout);
        // SAFETY: `session` owns a live handle. `WinHttpSetTimeouts` failure indicates an unusable
        // session.
        unsafe { WinHttpSetTimeouts(session.0, millis, millis, millis, millis) }
            .map_err(|e| crate::sys::win::ffi::hresult_error("WinHttpSetTimeouts", e))?;

        // SAFETY: `session` owns a live handle and `status_callback` matches the WinHTTP signature.
        let previous = unsafe {
            WinHttpSetStatusCallback(
                session.0,
                Some(status_callback),
                WINHTTP_CALLBACK_FLAG_GETPROXYFORURL_COMPLETE | WINHTTP_CALLBACK_FLAG_REQUEST_ERROR,
                0,
            )
        };
        if previous.is_some_and(|callback| callback as usize == usize::MAX) {
            return Err(last_error("WinHttpSetStatusCallback"));
        }
        Ok(session)
    }

    fn shared<R>(&self, call: impl FnOnce(*mut c_void) -> R) -> R {
        let _turn = self.1.lock().unwrap_or_else(PoisonError::into_inner);
        call(self.0)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an owned session handle closed only after derived resolvers drop.
        unsafe {
            let _ = WinHttpCloseHandle(self.0);
        }
    }
}

struct ResetSession(*mut c_void);

impl ResetSession {
    fn open() -> Result<Self, Error> {
        let agent = wide(USER_AGENT);
        // SAFETY: `agent` is a valid NUL-terminated string that outlives the call.
        let handle = unsafe {
            WinHttpOpen(
                PCWSTR(agent.as_ptr()),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                WINHTTP_FLAG_ASYNC,
            )
        };
        if handle.is_null() {
            return Err(last_error("WinHttpOpen"));
        }
        Ok(Self(handle))
    }
}

impl Drop for ResetSession {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an owned session handle with no derived handles, closed once.
        unsafe {
            let _ = WinHttpCloseHandle(self.0);
        }
    }
}

#[derive(Debug)]
struct Resolver(*mut c_void);

impl Resolver {
    fn create(session: &Session) -> Result<Self, Error> {
        let mut handle: *mut c_void = ptr::null_mut();
        let status = session.shared(|session| {
            // SAFETY: `session` is the live session handle and `handle` is a valid out-pointer.
            unsafe { WinHttpCreateProxyResolver(session, &raw mut handle) }
        });
        if status != ERROR_SUCCESS.0 {
            return Err(winhttp_error("WinHttpCreateProxyResolver", status));
        }
        if handle.is_null() {
            return Err(winhttp_error(
                "WinHttpCreateProxyResolver returned no handle",
                ERROR_WINHTTP_INTERNAL_ERROR,
            ));
        }
        Ok(Self(handle))
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an owned handle, closed once. A callback for it can still
        // arrive after this returns (`WinHttpCloseHandle`: "the application must still be
        // prepared to receive callbacks for the closed handle"); `status_callback` reads
        // only `IN_FLIGHT`, which outlives every handle.
        unsafe {
            let _ = WinHttpCloseHandle(self.0);
        }
    }
}

struct ProxyResult(WINHTTP_PROXY_RESULT);

impl ProxyResult {
    fn to_steps(&self) -> Result<Vec<ProxyStep>, Error> {
        let count = self.0.cEntries as usize;
        let entries = if count == 0 || self.0.pEntries.is_null() {
            &[][..]
        } else {
            // SAFETY: `pEntries` points to `cEntries` valid entries owned by `self`.
            unsafe { std::slice::from_raw_parts(self.0.pEntries.cast_const(), count) }
        };

        let mut chain = Chain::new();
        for entry in entries {
            // SAFETY: `entry` is within bounds, and `pwszProxy` is null or the NUL-terminated
            // `LPWSTR` WinHTTP keeps until `self` frees the result.
            if let Some(step) = unsafe { entry_to_step(entry) } {
                chain.push(step);
                if chain.is_full() {
                    break;
                }
            }
        }
        chain.finish().ok_or_else(|| {
            Error::pac_invalid_result(format!(
                "WinHTTP returned {count} proxy entries, none of them usable"
            ))
        })
    }
}

impl Drop for ProxyResult {
    fn drop(&mut self) {
        // SAFETY: `self.0` holds an allocated result entry array released exactly once.
        unsafe {
            WinHttpFreeProxyResult(&raw mut self.0);
        }
    }
}

unsafe fn entry_to_step(entry: &WINHTTP_PROXY_RESULT_ENTRY) -> Option<ProxyStep> {
    if !entry.fProxy.as_bool() {
        return Some(ProxyStep::Direct);
    }

    let scheme = match entry.ProxyScheme.0 {
        s if s == WINHTTP_INTERNET_SCHEME_HTTP.0 => ProxyScheme::Http,
        s if s == WINHTTP_INTERNET_SCHEME_HTTPS.0 => ProxyScheme::Https,
        s if s == WINHTTP_INTERNET_SCHEME_SOCKS.0 => ProxyScheme::Socks4,
        _ => return None,
    };

    // SAFETY: Forwarded from `entry_to_step` caller invariants.
    let host_text = unsafe { wide_ptr_to_string(entry.pwszProxy.0) }?;
    let host = parse_proxy_host(host_text.trim())?;
    let port = if entry.ProxyPort == 0 {
        scheme.default_port()
    } else {
        entry.ProxyPort
    };
    Some(ProxyStep::Proxy(
        ProxyEndpoint::new(host, port).with_scheme(scheme),
    ))
}

fn query_url(url: &Url) -> String {
    let sanitized = crate::pac::sanitize_url(url);
    match url.scheme() {
        "ws" | "wss" => format!("http{}", &sanitized.as_str()[2..]),
        _ => sanitized.into(),
    }
}

fn parse_proxy_host(text: &str) -> Option<Host> {
    if text.is_empty() {
        return None;
    }
    if let Ok(address) = text.parse::<Ipv6Addr>() {
        return Some(Host::Ipv6(address));
    }
    Host::parse(text).ok()
}

fn last_error(context: &str) -> Error {
    Error::io(context.to_owned(), std::io::Error::last_os_error())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProxyConfigSource;
    use windows::Win32::Networking::WinHttp::WINHTTP_INTERNET_SCHEME;

    fn undownloadable() -> Error {
        winhttp_error(
            "resolving the proxy for a URL",
            ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT,
        )
    }

    fn target() -> Url {
        Url::parse("http://example.com/").unwrap()
    }

    fn manual() -> ManualProxy {
        let record =
            crate::parse::windows_manual(ProxyConfigSource::Caller, "static.example:8080", "");
        record.settings.manual.expect("a static proxy")
    }

    #[test]
    fn an_undownloadable_script_falls_back_to_the_static_proxy_beside_it() {
        let steps =
            fall_back_when_undownloadable(Err(undownloadable()), Some(&manual()), &target())
                .expect("the static proxy beside the PAC URL answers");
        assert_eq!(
            steps[0].endpoint().unwrap().authority(),
            "static.example:8080"
        );
    }

    #[test]
    fn an_undownloadable_script_with_no_static_proxy_beside_it_stays_an_error() {
        let error = fall_back_when_undownloadable(Err(undownloadable()), None, &target())
            .expect_err("nothing beside the PAC URL to fall back to");
        assert!(is_undownloadable(&error), "{error:?}");
    }

    #[test]
    fn an_inline_script_beside_discovery_is_not_answered_from_discovery_alone() {
        let settings = crate::ProxySettings {
            auto_detect: true,
            pac: Some(PacSource::Inline(
                "function FindProxyForURL(u, h) { return 'PROXY p:1'; }".to_owned(),
            )),
            ..crate::ProxySettings::default()
        };
        let config = ProxyConfig::from_records(vec![crate::SourceRecord::new(
            ProxyConfigSource::Caller,
            settings,
        )]);
        let error = WinHttpPacResolver::new()
            .unwrap()
            .with_wpad(true)
            .resolve_config(&config, &target())
            .unwrap_err();
        assert!(
            matches!(
                error,
                Error::PacNotSupported {
                    mode: crate::AutoConfigMode::PacInline
                }
            ),
            "{error:?}"
        );
    }

    #[test]
    fn a_static_slot_that_names_no_proxy_is_no_static_proxy() {
        let record =
            crate::parse::windows_manual(ProxyConfigSource::Caller, "gopher=static.example:70", "");
        assert!(record.settings.manual.is_some());
        let config = ProxyConfig::from_records(vec![record]);
        assert!(static_proxy(&config).is_none());
    }

    #[test]
    fn only_an_undownloadable_script_falls_back() {
        let manual = manual();
        for error in [
            winhttp_error("x", ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT),
            winhttp_error("x", ERROR_WINHTTP_INTERNAL_ERROR),
            Error::PacTimeout {
                timeout: Duration::from_secs(1),
            },
        ] {
            let result = fall_back_when_undownloadable(Err(error), Some(&manual), &target());
            assert!(result.is_err(), "{result:?}");
        }
        let direct =
            fall_back_when_undownloadable(Ok(vec![ProxyStep::Direct]), Some(&manual), &target());
        assert_eq!(direct.unwrap(), vec![ProxyStep::Direct]);
    }

    #[test]
    fn the_static_proxy_carries_its_record_s_drops() {
        let dropped = crate::RejectedValue::new(
            crate::diagnostic::RejectionKind::InvalidProxyEndpoint,
            crate::diagnostic::RejectionSource::InternetSettings("ProxyServer".to_owned()),
            "http=[bad",
        )
        .for_scheme(Some(crate::Scheme::Http));
        let settings = crate::ProxySettings {
            manual: Some(crate::ManualProxy::new(
                std::collections::HashMap::new(),
                crate::BypassRules::new(),
            )),
            ..crate::ProxySettings::default()
        };
        let record = crate::SourceRecord::new(ProxyConfigSource::Caller, settings)
            .with_rejected(vec![dropped]);
        let mut beside_discovery = record.clone();
        beside_discovery.settings.auto_detect = true;
        let config = ProxyConfig::from_records(vec![beside_discovery]);
        let error = resolve_static(static_proxy(&config).unwrap(), &target()).unwrap_err();
        assert!(
            matches!(error, Error::ProxyEntryUnusable { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn a_reset_inside_thirty_seconds_waits_out_the_rest() {
        let start = Instant::now();
        assert_eq!(reset_wait(None, start), None);
        assert_eq!(
            reset_wait(Some(start), start + Duration::from_secs(10)),
            Some(Duration::from_secs(20))
        );
        assert_eq!(reset_wait(Some(start), start + RESET_SPACING), None);
        assert_eq!(
            reset_wait(Some(start), start + Duration::from_secs(31)),
            None
        );
        assert_eq!(
            reset_wait(Some(start + Duration::from_secs(5)), start),
            Some(RESET_SPACING)
        );
    }

    #[test]
    #[ignore = "flushes the machine-wide WinHTTP autoproxy cache"]
    fn a_real_reset_is_accepted_and_a_second_one_waits() {
        let resolver = WinHttpPacResolver::new().unwrap();
        assert_eq!(
            resolver.reset_auto_proxy().unwrap(),
            AutoProxyReset::Requested
        );
        match resolver.reset_auto_proxy().unwrap() {
            AutoProxyReset::TooSoon { retry_after } => assert!(retry_after <= RESET_SPACING),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_overlong_timeout_is_clamped_below_infinite() {
        use windows::Win32::System::Threading::INFINITE;

        for timeout in [
            Duration::MAX,
            Duration::from_millis(u64::from(u32::MAX)),
            Duration::from_millis(u64::from(u32::MAX) + 1),
        ] {
            let millis = wait_millis(timeout);
            assert_eq!(millis, u32::MAX - 1, "{timeout:?}");
            assert!(millis < INFINITE, "{timeout:?}");
        }
    }

    #[test]
    fn an_ordinary_timeout_converts_to_milliseconds() {
        assert_eq!(wait_millis(Duration::from_millis(250)), 250);
        assert_eq!(wait_millis(Duration::from_micros(500)), 1);
        assert_eq!(wait_millis(Duration::from_nanos(1)), 1);
    }

    #[test]
    fn a_sub_millisecond_budget_never_reaches_winhttp_as_infinite() {
        assert_eq!(session_timeout_millis(Duration::from_micros(500)), 1);
        assert_eq!(session_timeout_millis(Duration::from_nanos(1)), 1);
    }

    #[test]
    fn an_ordinary_budget_reaches_winhttp_unchanged() {
        assert_eq!(session_timeout_millis(Duration::from_millis(250)), 250_i32);
        assert_eq!(session_timeout_millis(Duration::MAX), i32::MAX);
    }

    #[test]
    fn sources_come_from_auto_config_only() {
        use crate::SourceRecord;
        const SOURCE: ProxyConfigSource = ProxyConfigSource::Caller;
        let url = Url::parse("http://wpad.corp/proxy.pac").unwrap();
        let fetched = SourceRecord::pac(SOURCE, url.clone());
        assert_eq!(
            WinHttpPacSource::from_effective(fetched.effective()),
            Some(WinHttpPacSource::Url(url))
        );
        assert_eq!(
            WinHttpPacSource::from_effective(Effective::AutoDetect),
            Some(WinHttpPacSource::AutoDetect)
        );
        assert_eq!(WinHttpPacSource::from_effective(Effective::Direct), None);
        let inline = SourceRecord::pac_inline(SOURCE, "body".to_owned());
        assert_eq!(WinHttpPacSource::from_effective(inline.effective()), None);
        let manual = SourceRecord::manual(SOURCE, manual());
        assert_eq!(WinHttpPacSource::from_effective(manual.effective()), None);
    }

    #[test]
    fn autoproxy_flags_match_the_variant() {
        let url = Url::parse("http://wpad.corp/proxy.pac").unwrap();
        assert_eq!(
            WinHttpPacSource::AutoDetect.flags(),
            WINHTTP_AUTOPROXY_AUTO_DETECT
        );
        assert_eq!(
            WinHttpPacSource::Url(url.clone()).flags(),
            WINHTTP_AUTOPROXY_CONFIG_URL
        );
        assert_eq!(
            WinHttpPacSource::AutoDetectThenUrl(url.clone()).flags(),
            WINHTTP_AUTOPROXY_AUTO_DETECT | WINHTTP_AUTOPROXY_CONFIG_URL
        );
        assert_eq!(WinHttpPacSource::AutoDetect.url(), None);
        assert_eq!(
            WinHttpPacSource::AutoDetectThenUrl(url.clone()).url(),
            Some(&url)
        );
    }

    #[test]
    fn only_a_request_that_asked_for_auto_detect_can_report_a_wpad_miss() {
        let url = Url::parse("http://wpad.corp/proxy.pac").unwrap();
        for source in [
            WinHttpPacSource::AutoDetect,
            WinHttpPacSource::AutoDetectThenUrl(url.clone()),
        ] {
            assert!(
                is_wpad_miss(source.flags(), ERROR_WINHTTP_AUTODETECTION_FAILED),
                "{source:?}"
            );
        }
        assert!(!is_wpad_miss(
            WinHttpPacSource::Url(url).flags(),
            ERROR_WINHTTP_AUTODETECTION_FAILED
        ));
        assert!(!is_wpad_miss(
            WINHTTP_AUTOPROXY_AUTO_DETECT,
            ERROR_SUCCESS.0
        ));
    }

    #[test]
    fn a_websocket_destination_reaches_winhttp_as_the_scheme_it_understands() {
        let cases = [
            ("ws://chat.corp/room?id=1#f", "http://chat.corp/room?id=1"),
            ("wss://chat.corp/room?id=1", "https://chat.corp/"),
            ("http://alice:pw@a.corp/x?q=1#f", "http://a.corp/x?q=1"),
            ("https://a.corp/x?q=1", "https://a.corp/"),
            ("wsx://a.corp/x", "wsx://a.corp/x"),
        ];
        for (input, expected) in cases {
            assert_eq!(query_url(&Url::parse(input).unwrap()), expected, "{input}");
        }
    }

    #[test]
    fn proxy_hosts_parse_in_every_shape_winhttp_produces() {
        assert_eq!(
            parse_proxy_host("proxy.corp"),
            Some(Host::Domain("proxy.corp".to_owned()))
        );
        assert_eq!(
            parse_proxy_host("10.0.0.1"),
            Some(Host::Ipv4("10.0.0.1".parse().unwrap()))
        );
        assert_eq!(
            parse_proxy_host("::1"),
            Some(Host::Ipv6("::1".parse().unwrap()))
        );
        assert_eq!(
            parse_proxy_host("[2001:db8::1]"),
            Some(Host::Ipv6("2001:db8::1".parse().unwrap()))
        );
        assert_eq!(parse_proxy_host(""), None);
    }

    #[test]
    fn a_proxy_entry_without_a_port_takes_its_scheme_default() {
        use windows::core::PWSTR;

        for (native, scheme, port, expected) in [
            (WINHTTP_INTERNET_SCHEME_HTTP, ProxyScheme::Http, 0u16, 80u16),
            (WINHTTP_INTERNET_SCHEME_HTTPS, ProxyScheme::Https, 0, 443),
            (WINHTTP_INTERNET_SCHEME_SOCKS, ProxyScheme::Socks4, 0, 1080),
            (WINHTTP_INTERNET_SCHEME_HTTP, ProxyScheme::Http, 8080, 8080),
        ] {
            let mut host = wide("proxy.corp");
            let entry = WINHTTP_PROXY_RESULT_ENTRY {
                fProxy: true.into(),
                fBypass: false.into(),
                ProxyScheme: native,
                pwszProxy: PWSTR(host.as_mut_ptr()),
                ProxyPort: port,
            };
            // SAFETY: `host` is a valid NUL-terminated UTF-16 buffer outliving the call.
            let step = unsafe { entry_to_step(&entry) };
            assert_eq!(
                step,
                Some(ProxyStep::Proxy(
                    ProxyEndpoint::new(Host::Domain("proxy.corp".to_owned()), expected)
                        .with_scheme(scheme)
                )),
                "{native:?} port {port}"
            );
        }
    }

    fn proxy_entry(
        scheme: WINHTTP_INTERNET_SCHEME,
        host: &mut [u16],
        port: u16,
    ) -> WINHTTP_PROXY_RESULT_ENTRY {
        WINHTTP_PROXY_RESULT_ENTRY {
            fProxy: true.into(),
            fBypass: false.into(),
            ProxyScheme: scheme,
            pwszProxy: windows::core::PWSTR(host.as_mut_ptr()),
            ProxyPort: port,
        }
    }

    fn steps_of(
        count: u32,
        entries: *mut WINHTTP_PROXY_RESULT_ENTRY,
    ) -> Result<Vec<ProxyStep>, Error> {
        let result = std::mem::ManuallyDrop::new(ProxyResult(WINHTTP_PROXY_RESULT {
            cEntries: count,
            pEntries: entries,
        }));
        result.to_steps()
    }

    fn endpoint_step(host: &str, port: u16, scheme: ProxyScheme) -> ProxyStep {
        ProxyStep::Proxy(
            ProxyEndpoint::new(Host::Domain(host.to_owned()), port).with_scheme(scheme),
        )
    }

    #[test]
    fn a_mixed_chain_keeps_the_usable_candidates_in_order() {
        use windows::Win32::Networking::WinHttp::WINHTTP_INTERNET_SCHEME_FTP;

        let mut good = wide("proxy.corp");
        let mut secure = wide("secure.corp");
        let mut files = wide("files.corp");
        let mut malformed = wide("proxy corp");
        let mut entries = [
            proxy_entry(WINHTTP_INTERNET_SCHEME_FTP, &mut files, 21),
            proxy_entry(WINHTTP_INTERNET_SCHEME_HTTP, &mut good, 3128),
            WINHTTP_PROXY_RESULT_ENTRY {
                pwszProxy: windows::core::PWSTR(ptr::null_mut()),
                ..proxy_entry(WINHTTP_INTERNET_SCHEME_HTTP, &mut good, 8080)
            },
            proxy_entry(WINHTTP_INTERNET_SCHEME_HTTP, &mut malformed, 8080),
            proxy_entry(WINHTTP_INTERNET_SCHEME_HTTP, &mut good, 3128),
            WINHTTP_PROXY_RESULT_ENTRY {
                fProxy: false.into(),
                ..proxy_entry(WINHTTP_INTERNET_SCHEME_HTTP, &mut good, 0)
            },
            proxy_entry(WINHTTP_INTERNET_SCHEME_HTTPS, &mut secure, 8443),
        ];

        let count = entries.len() as u32;
        assert_eq!(
            steps_of(count, entries.as_mut_ptr()).expect("the candidates were usable"),
            vec![
                endpoint_step("proxy.corp", 3128, ProxyScheme::Http),
                ProxyStep::Direct,
                endpoint_step("secure.corp", 8443, ProxyScheme::Https),
            ]
        );
    }

    #[test]
    fn the_chain_keeps_its_first_steps_and_drops_the_rest() {
        use crate::pac::result::MAX_CHAIN;

        let mut host = wide("proxy.corp");
        let mut entries = (1..=MAX_CHAIN as u16 + 1)
            .map(|port| proxy_entry(WINHTTP_INTERNET_SCHEME_HTTP, &mut host, port))
            .collect::<Vec<_>>();
        entries.push(WINHTTP_PROXY_RESULT_ENTRY {
            fProxy: false.into(),
            ..proxy_entry(WINHTTP_INTERNET_SCHEME_HTTP, &mut host, 0)
        });

        let count = entries.len() as u32;
        let steps = steps_of(count, entries.as_mut_ptr()).expect("every candidate is usable");
        assert_eq!(steps.len(), MAX_CHAIN);
        assert_eq!(
            steps[MAX_CHAIN - 1],
            endpoint_step("proxy.corp", MAX_CHAIN as u16, ProxyScheme::Http)
        );
        assert!(!steps.contains(&ProxyStep::Direct));
    }

    #[test]
    fn a_chain_with_nothing_usable_in_it_is_an_error_rather_than_a_direct_connection() {
        use windows::Win32::Networking::WinHttp::WINHTTP_INTERNET_SCHEME_FTP;

        let mut files = wide("files.corp");
        let mut malformed = wide("proxy corp");
        let mut entries = [
            proxy_entry(WINHTTP_INTERNET_SCHEME_FTP, &mut files, 21),
            proxy_entry(WINHTTP_INTERNET_SCHEME_HTTP, &mut malformed, 8080),
        ];

        let count = entries.len() as u32;
        let error = steps_of(count, entries.as_mut_ptr()).unwrap_err();
        assert!(matches!(error, Error::PacInvalidResult { .. }), "{error:?}");
        assert!(error.to_string().contains('2'), "{error}");
    }

    #[test]
    fn an_entry_count_with_no_array_behind_it_is_not_believed() {
        let error = steps_of(u32::MAX, ptr::null_mut()).unwrap_err();
        assert!(matches!(error, Error::PacInvalidResult { .. }), "{error:?}");
    }

    fn pending_call() -> (Arc<Pending>, usize) {
        let pending = Arc::new(
            Pending::new(
                &Url::parse("http://example.com/").unwrap(),
                &WinHttpPacSource::Url(Url::parse("http://wpad.corp/proxy.pac").unwrap()),
            )
            .unwrap(),
        );
        let context = register(&pending);
        (pending, context)
    }

    fn request_error(context: usize, code: u32, info_len: u32) {
        let mut result = WINHTTP_ASYNC_RESULT {
            dwResult: 0,
            dwError: code,
        };
        // SAFETY: `result` is a live `WINHTTP_ASYNC_RESULT`, and no `info_len` passed here
        // is longer than it.
        unsafe {
            status_callback(
                ptr::null_mut(),
                context,
                WINHTTP_CALLBACK_STATUS_REQUEST_ERROR,
                (&raw mut result).cast(),
                info_len,
            );
        }
    }

    const ASYNC_RESULT_LEN: u32 = size_of::<WINHTTP_ASYNC_RESULT>() as u32;

    #[test]
    fn a_terminal_callback_delivered_twice_finishes_the_call_once() {
        let (pending, context) = pending_call();
        assert_eq!(Arc::strong_count(&pending), 2);

        request_error(
            context,
            ERROR_WINHTTP_AUTODETECTION_FAILED,
            ASYNC_RESULT_LEN,
        );
        assert_eq!(
            pending.status.load(Ordering::Acquire),
            ERROR_WINHTTP_AUTODETECTION_FAILED
        );
        assert_eq!(Arc::strong_count(&pending), 1);

        // SAFETY: `GETPROXYFORURL_COMPLETE` reads no information.
        unsafe {
            status_callback(
                ptr::null_mut(),
                context,
                WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE,
                ptr::null_mut(),
                0,
            );
        }
        assert_eq!(
            pending.status.load(Ordering::Acquire),
            ERROR_WINHTTP_AUTODETECTION_FAILED
        );
        assert_eq!(Arc::strong_count(&pending), 1);
    }

    #[test]
    fn a_status_that_ends_nothing_leaves_the_call_in_flight() {
        use windows::Win32::Networking::WinHttp::WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING;

        let (pending, context) = pending_call();
        // SAFETY: the callback reads no information for this status.
        unsafe {
            status_callback(
                ptr::null_mut(),
                context,
                WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING,
                ptr::null_mut(),
                0,
            );
        }
        assert_eq!(Arc::strong_count(&pending), 2);
        request_error(0, ERROR_WINHTTP_AUTODETECTION_FAILED, ASYNC_RESULT_LEN);
        assert_eq!(Arc::strong_count(&pending), 2);
        assert_eq!(pending.status.load(Ordering::Acquire), ERROR_SUCCESS.0);

        assert!(take(context).is_some());
    }

    #[test]
    fn an_error_callback_with_too_little_behind_it_is_a_failure_and_not_a_read() {
        for info_len in [0, ASYNC_RESULT_LEN - 1] {
            let (pending, context) = pending_call();
            request_error(context, ERROR_WINHTTP_AUTODETECTION_FAILED, info_len);
            assert_eq!(
                pending.status.load(Ordering::Acquire),
                ERROR_WINHTTP_INTERNAL_ERROR,
                "{info_len}"
            );
        }
        assert_eq!(
            // SAFETY: `async_error` reads nothing through a null pointer.
            unsafe { async_error(ptr::null(), ASYNC_RESULT_LEN) },
            ERROR_WINHTTP_INTERNAL_ERROR
        );
    }

    #[test]
    fn a_call_owns_the_strings_winhttp_was_pointed_at() {
        let (pending, context) = pending_call();
        let config_url = pending._config_url.as_ref().expect("a URL source");
        assert_eq!(pending.options.lpszAutoConfigUrl.0, config_url.as_ptr());
        assert_eq!(*config_url, wide("http://wpad.corp/proxy.pac"));
        assert_eq!(pending.url, wide("http://example.com/"));

        let options = &raw const pending.options;
        drop(pending);
        let held = take(context).expect("the call is still in flight");
        assert_eq!(&raw const held.options, options);

        let auto = Pending::new(
            &Url::parse("http://example.com/").unwrap(),
            &WinHttpPacSource::AutoDetect,
        )
        .unwrap();
        assert!(auto.options.lpszAutoConfigUrl.is_null());
    }

    #[test]
    fn a_zero_timeout_is_refused_rather_than_meaning_forever() {
        let error = WinHttpPacResolver::with_timeout(Duration::ZERO).unwrap_err();
        assert!(matches!(error, Error::PacTimeout { .. }), "{error:?}");
    }

    #[test]
    fn a_script_error_masks_its_context_even_when_that_context_carries_credentials() {
        let error = winhttp_error(
            "fetching http://alice:hunter2@wpad.corp/proxy.pac",
            ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT,
        );
        assert!(matches!(error, Error::PacEvaluation { .. }), "{error:?}");
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains("hunter2"), "{rendered}");
        assert!(rendered.contains("http://***@wpad.corp"), "{rendered}");
    }
}
