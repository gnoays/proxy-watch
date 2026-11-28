use std::collections::VecDeque;
use std::ffi::OsString;
use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use futures_core::Stream;

use crate::config::{ProxyConfig, ProxyConfigSource, ProxyStore};
use crate::error::Error;
use crate::sys;

/// The default debounce window (200 ms).
pub const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(200);

pub(crate) const MIN_POLL_INTERVAL: Duration = DEFAULT_DEBOUNCE;

pub(crate) const MAX_DEBOUNCE: Duration = Duration::from_secs(24 * 60 * 60);

const MAX_QUEUED_CHANGES: usize = 1024;

#[cfg_attr(
    not(any(windows, target_os = "macos", target_os = "linux")),
    allow(dead_code)
)]
pub(crate) fn effective_poll_interval(requested: Duration) -> Duration {
    if requested < MIN_POLL_INTERVAL {
        crate::trace::warning!(
            requested = ?requested,
            floor = ?MIN_POLL_INTERVAL,
            "poll_interval is below the minimum that avoids a busy loop; using the floor instead"
        );
        MIN_POLL_INTERVAL
    } else {
        requested
    }
}

pub(crate) const MAX_POLL_WAIT: Duration = Duration::from_secs(24 * 60 * 60);

#[cfg_attr(
    not(any(target_os = "linux", target_os = "android", target_os = "ios")),
    allow(dead_code)
)]
pub(crate) fn poll_wait(requested: Duration) -> Duration {
    effective_poll_interval(requested).min(MAX_POLL_WAIT)
}

#[cfg_attr(
    not(any(windows, target_os = "macos", target_os = "linux")),
    allow(dead_code)
)]
pub(crate) fn effective_debounce(requested: Duration) -> Duration {
    if requested > MAX_DEBOUNCE {
        crate::trace::warning!(
            requested = ?requested,
            ceiling = ?MAX_DEBOUNCE,
            "debounce is above the maximum that keeps the window's deadline representable; \
             using the ceiling instead"
        );
        MAX_DEBOUNCE
    } else {
        requested
    }
}

/// Tuning knobs for [`ProxyWatcher::with_options`] (`#[non_exhaustive]`: use
/// [`WatchOptions::new`] / `with_*`).
///
/// ```
/// use proxy_watch::WatchOptions;
/// use std::time::Duration;
///
/// let opts = WatchOptions::new()
///     .with_debounce(Duration::from_millis(50))
///     .with_group_policy(false);
/// assert_eq!(opts.debounce, Duration::from_millis(50));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WatchOptions {
    /// Debounce before re-read (default [`DEFAULT_DEBOUNCE`]); anything over 24 h is
    /// lowered to it. A fixed window from the first change, so a storm of changes does not
    /// push the re-read back.
    pub debounce: Duration,

    /// Also read and watch per-machine group policy (default `true`; Windows only).
    ///
    /// A failure of this source does not fail a read. The machine's WinHTTP default is the
    /// other source that behaves this way. A failure here (an HKLM key this process cannot
    /// read) leaves no policy entry, and [`ProxyConfig::unreadable`] lists `GroupPolicy`. A
    /// policy `AutoConfigURL` that does not parse is read: its record holds
    /// [`PacSource::Unusable`](crate::PacSource::Unusable). A
    /// [`ProxyConfigSource::GroupPolicy`] entry is not [`effective`](ProxyConfig::effective).
    /// A value stored with a registry type other than the documented one is not a failure: a `ProxyEnable` written as `REG_SZ` instead of the documented
    /// `REG_DWORD` is read as unset, and the policy is reported as absent.
    ///
    /// A change under this key can change the effective configuration (`ProxySettingsPerUser`
    /// changes what `WinHttpGetIEProxyConfigForCurrentUser` returns). With this off, such a
    /// change is picked up only by
    /// [`poll_interval`](Self::poll_interval) or [`ProxyWatcher::poll_now`].
    pub watch_group_policy: bool,

    /// Timer re-read in addition to notifications. Anything under 200 ms is raised to
    /// 200 ms. A long interval is capped, and the cap differs per
    /// platform: 24 h on Linux, Android and iOS, an hour on macOS, and on Windows the longest
    /// wait the OS call accepts, `u32::MAX - 1` ms (about 49 days).
    ///
    /// It also decides what happens when a notification route cannot start. With no interval
    /// set, a failure of the platform's primary route is fatal:
    /// [`ProxyWatcher::with_options`] returns [`Error::Io`], which names this option as the
    /// fix. With an interval set, the same failure is only reported in
    /// [`WatchHealth::degraded`], and the watcher starts. A failure of any other route is
    /// reported in `degraded` in both cases, and so are a GNOME process that cannot reach
    /// the session bus and a missing per-user Windows `Internet Settings` key: the watcher
    /// starts without an interval too.
    pub poll_interval: Option<Duration>,
}

impl Default for WatchOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl WatchOptions {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            debounce: DEFAULT_DEBOUNCE,
            watch_group_policy: true,
            poll_interval: None,
        }
    }

    #[must_use]
    pub const fn with_debounce(mut self, debounce: Duration) -> Self {
        self.debounce = debounce;
        self
    }

    #[must_use]
    pub const fn with_group_policy(mut self, watch: bool) -> Self {
        self.watch_group_policy = watch;
        self
    }

    /// ```
    /// use proxy_watch::WatchOptions;
    /// use std::time::Duration;
    ///
    /// let opts = WatchOptions::new().with_poll_interval(Some(Duration::from_secs(30)));
    /// assert_eq!(opts.poll_interval, Some(Duration::from_secs(30)));
    /// ```
    #[must_use]
    pub const fn with_poll_interval(mut self, interval: Option<Duration>) -> Self {
        self.poll_interval = interval;
        self
    }
}

#[cfg_attr(
    not(any(
        windows,
        target_os = "macos",
        target_os = "android",
        all(
            target_os = "linux",
            any(feature = "linux-gnome", feature = "linux-kde")
        )
    )),
    allow(dead_code)
)]
pub(crate) enum WatchFailSoft<T> {
    Live(T),
    Degraded(Error),
    Fatal(Error),
}

#[cfg_attr(
    not(any(
        windows,
        target_os = "macos",
        target_os = "android",
        all(
            target_os = "linux",
            any(feature = "linux-gnome", feature = "linux-kde")
        )
    )),
    allow(dead_code)
)]
pub(crate) fn watch_fail_soft<T>(
    leading: bool,
    poll_interval: Option<Duration>,
    established: Result<T, Error>,
) -> WatchFailSoft<T> {
    match established {
        Ok(value) => WatchFailSoft::Live(value),
        Err(error) if leading && poll_interval.is_none() => WatchFailSoft::Fatal(error),
        Err(error) => WatchFailSoft::Degraded(error),
    }
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn watch_fail_soft_reachable<T>(
    reachable: impl FnOnce() -> Result<(), Error>,
    leading: bool,
    poll_interval: Option<Duration>,
    establish: impl FnOnce() -> Result<T, Error>,
) -> Result<WatchFailSoft<T>, Error> {
    reachable()?;
    Ok(watch_fail_soft(leading, poll_interval, establish()))
}

#[cfg_attr(
    not(any(
        windows,
        target_os = "macos",
        target_os = "ios",
        target_os = "android",
        all(
            target_os = "linux",
            any(feature = "linux-gnome", feature = "linux-kde")
        )
    )),
    allow(dead_code)
)]
pub(crate) fn fatal_watch_error(what: &str, why_no_fallback: &str, source: Error) -> Error {
    Error::io(
        format!(
            "{what} failed ({source}), and {why_no_fallback}; set WatchOptions::poll_interval \
             to fall back to polling and continue anyway"
        ),
        std::io::Error::other(source),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BackendHealth {
    pub(crate) degraded: Vec<ProxyStore>,
    pub(crate) has_live_notifications: bool,
}

/// Liveness of change-notification routes ([`ProxyWatcher::health`]).
///
/// **`degraded`:** route is not delivering; set [`WatchOptions::poll_interval`]. A
/// [`GSettings`](crate::ProxyStore::GSettings) entry from a process with no session
/// bus is the exception: polling there sees a change only while the process's
/// `XDG_RUNTIME_DIR` is the desktop session's, and re-reads its first values otherwise.
/// **`is_frozen`:** nothing arrives on its own (no route and no poll, or a stopped
/// thread). [`ProxyWatcher::poll_now`] still delivers until the thread stops.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchHealth {
    /// Stores whose notification route could not be established or was lost. Entries are
    /// added, not removed, and a store need not appear in
    /// [`ProxyConfig::sources`](crate::ProxyConfig::sources). An unconfigured store is not
    /// listed, except where a location created later is not watched: a missing per-user
    /// Windows `Internet Settings` key, listed as [`Registry`](crate::ProxyStore::Registry),
    /// and a missing first XDG configuration directory beside a later one, listed as
    /// [`Kioslaverc`](crate::ProxyStore::Kioslaverc).
    /// [`Portal`](crate::ProxyStore::Portal), [`Env`](crate::ProxyStore::Env),
    /// [`CfNetworkSystemSettings`](crate::ProxyStore::CfNetworkSystemSettings) and
    /// [`Caller`](crate::ProxyStore::Caller) have no route and are not listed. Compare a
    /// record with [`is_degraded`](Self::is_degraded).
    pub degraded: Vec<ProxyStore>,
    /// At least one native notification route is live. Once `false`, it stays `false`; a
    /// stopped thread is reported by [`stopped`](Self::stopped) instead.
    pub has_live_notifications: bool,
    /// [`WatchOptions::poll_interval`] as requested, before it is raised to the floor.
    pub poll_interval: Option<Duration>,
    /// The backend thread has stopped, so the `poll_interval` timer has stopped too. The
    /// stream ends with `None` once drained.
    pub stopped: bool,
}

impl WatchHealth {
    /// Whether the route of the store `source` reads is in [`degraded`](Self::degraded).
    #[must_use]
    pub fn is_degraded(&self, source: ProxyConfigSource) -> bool {
        self.degraded.contains(&source.store())
    }

    /// Nothing degraded, a live native notification, and a running thread.
    #[must_use]
    pub fn is_fully_live(&self) -> bool {
        !self.stopped && self.degraded.is_empty() && self.has_live_notifications
    }

    /// No live native notification and no [`WatchOptions::poll_interval`], or a
    /// [`stopped`](Self::stopped) thread.
    #[must_use]
    pub fn is_frozen(&self) -> bool {
        self.stopped || (!self.has_live_notifications && self.poll_interval.is_none())
    }
}

/// Configuration and health from one observation of a watcher ([`ProxyWatcher::state`]).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchState {
    pub config: ProxyConfig,
    /// Route and backend-thread liveness at the same observation point.
    pub health: WatchHealth,
}

/// Stream item of [`ProxyWatcher`]: a state snapshot or a failed re-read.
#[non_exhaustive]
#[derive(Debug)]
pub enum WatchEvent {
    /// The configuration, the liveness of the routes, or both moved.
    ///
    /// Consecutive undelivered snapshots fold into the newest one: a subscriber that stops
    /// polling loses history but not the current answer.
    #[non_exhaustive]
    Snapshot {
        /// Configuration and liveness at delivery.
        state: WatchState,
    },
    /// Re-reading the OS settings failed. This does not end the subscription, except when
    /// the backend thread panicked or, on Windows, could not wait on its registry
    /// notifications or lost its HKCU notification with no
    /// [`poll_interval`](WatchOptions::poll_interval): that error is followed by a snapshot
    /// reporting [`WatchHealth::stopped`], then `None`.
    ///
    /// A failure replaces an undelivered failure at the end of the queue. A newer snapshot
    /// moves to the end, so two failures read with a snapshot between them can arrive back
    /// to back.
    ///
    /// No event reports recovery: a later read that finds nothing changed publishes nothing,
    /// and [`ProxyWatcher::state`] keeps what it held before the failure.
    #[non_exhaustive]
    Error {
        error: Error,
        /// Liveness at delivery, and the last configuration that did read cleanly.
        state: WatchState,
    },
}

impl WatchEvent {
    /// The state stamped on this event, whichever variant it is.
    #[must_use]
    pub fn state(&self) -> &WatchState {
        match self {
            Self::Snapshot { state } | Self::Error { state, .. } => state,
        }
    }
}

fn merge_runtime_health(
    construction: &WatchHealth,
    runtime_degraded: Vec<ProxyStore>,
    runtime_no_live_notifications: bool,
    stopped: bool,
) -> WatchHealth {
    let mut degraded = construction.degraded.clone();
    for source in runtime_degraded {
        if !degraded.contains(&source) {
            degraded.push(source);
        }
    }
    WatchHealth {
        degraded,
        has_live_notifications: construction.has_live_notifications
            && !runtime_no_live_notifications,
        poll_interval: construction.poll_interval,
        stopped,
    }
}

/// Read the OS proxy configuration once, without starting a watcher. Works where
/// [`ProxyWatcher::new`] fails because no notification route is available.
///
/// Blocking: on macOS a `configd` that is still starting is retried for five seconds, and
/// in a Linux sandbox each portal `Lookup` times out after five seconds. Do not call it on a
/// request path.
///
/// On Linux, `XDG_CURRENT_DESKTOP` selects the primary desktop store. An error from the
/// other desktop store is read as "absent" while the primary store is configured;
/// otherwise it is returned.
///
/// ```no_run
/// let config = proxy_watch::read()?;
/// println!("effective: {:?}", config.effective());
/// # Ok::<(), proxy_watch::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::Unsupported`], [`Error::Io`], [`Error::Sandboxed`] (Linux, in a sandbox with
/// no dconf), [`Error::CgiHttpProxy`] (KDE with `ProxyType = 4`, in a CGI environment),
/// or a parse error from malformed OS settings.
pub fn read() -> Result<ProxyConfig, Error> {
    read_with_options(&WatchOptions::default())
}

/// [`read`], honouring [`WatchOptions::watch_group_policy`]; the other options are ignored.
///
/// # Errors
///
/// Same as [`read`].
pub fn read_with_options(options: &WatchOptions) -> Result<ProxyConfig, Error> {
    read_logged(options, &sys::Env::capture())
}

/// A snapshot of process environment variables for [`read_in`] and
/// [`ProxyWatcher::with_options_in`].
///
/// A host that writes its environment from one thread can capture it there and read on a
/// worker thread, so the worker does not race a `setenv`. Holds nothing outside Linux.
/// Hidden and outside semver: the language bindings use it.
#[doc(hidden)]
#[derive(Clone)]
pub struct CapturedEnv(sys::Env);

impl CapturedEnv {
    /// Copy the environment of this process, on the calling thread.
    #[must_use]
    pub fn capture() -> Self {
        Self(sys::Env::capture())
    }

    /// The variables a host hands over, read in place of the process environment: a host
    /// whose runtime keeps its own copy (Python's `os.environb`) reads that rather than the
    /// C library's, which a write from another thread can change under the read. A name
    /// given twice keeps its first value, as [`capture`](Self::capture) does.
    #[must_use]
    pub fn from_vars(vars: impl IntoIterator<Item = (OsString, OsString)>) -> Self {
        Self(sys::Env::from_vars(vars))
    }
}

impl fmt::Debug for CapturedEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedEnv").finish_non_exhaustive()
    }
}

/// [`read`], with the environment taken from `env` instead of copied on this thread.
///
/// ```no_run
/// let env = proxy_watch::CapturedEnv::capture();
/// let config = std::thread::spawn(move || proxy_watch::read_in(&env)).join().unwrap()?;
/// println!("effective: {:?}", config.effective());
/// # Ok::<(), proxy_watch::Error>(())
/// ```
///
/// # Errors
///
/// Same as [`read`].
#[doc(hidden)]
pub fn read_in(env: &CapturedEnv) -> Result<ProxyConfig, Error> {
    read_logged(&WatchOptions::default(), &env.0)
}

fn read_logged(options: &WatchOptions, env: &sys::Env) -> Result<ProxyConfig, Error> {
    crate::trace::debug!(
        group_policy = options.watch_group_policy,
        "reading the system proxy configuration once"
    );
    let config = sys::read_config_in(options, env)?;
    crate::trace::debug!(
        config = %crate::trace::ConfigSummary(&config),
        "read the system proxy configuration"
    );
    Ok(config)
}

/// OS proxy watcher: an initial snapshot, then debounced changes, as a [`Stream`] of
/// [`WatchEvent`]. Windows, macOS, Linux, Android and iOS; elsewhere
/// [`Error::Unsupported`]. Owns its OS threads; `Drop` joins them.
///
/// Level-triggered: a subscriber that keeps polling receives a snapshot equal to
/// [`state`](Self::state), an error, or `None`. `None` comes only after a snapshot reporting
/// [`WatchHealth::stopped`]. A failure replaces an undelivered failure at the end of the
/// queue, and the undelivered queue is trimmed to 1024 items on each change by discarding
/// the oldest failures.
///
/// One subscriber: only the latest waker is kept. To serve several consumers, poll in one
/// place and forward. The waker runs on the backend thread that `Drop` joins, so do not drop
/// the last owner inside it.
///
/// [`Send`] but not [`Sync`] on every platform: move it into the task that polls it, and
/// republish [`current`](Self::current) to other threads (`watch_channel` under `tokio`).
///
/// On Linux the environment is copied once at construction; set variables before that.
///
/// ```no_run
/// use std::future::poll_fn;
/// use std::pin::Pin;
///
/// use futures_core::Stream;
/// use proxy_watch::{ProxyWatcher, WatchEvent};
///
/// let mut watcher = ProxyWatcher::new()?;
/// println!("current: {:?}", watcher.current().effective());
///
/// let next = futures_executor::block_on(poll_fn(|cx| Pin::new(&mut watcher).poll_next(cx)));
/// match next {
///     Some(WatchEvent::Snapshot { state, .. }) => {
///         println!("now: {:?} (live: {})", state.config.effective(), state.health.is_fully_live());
///     }
///     Some(WatchEvent::Error { error, .. }) => eprintln!("re-read failed: {error}"),
///     _ => {}
/// }
/// # Ok::<(), proxy_watch::Error>(())
/// ```
pub struct ProxyWatcher {
    watch: sys::Watch,
    shared: Arc<Shared>,
}

impl fmt::Debug for ProxyWatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state();
        f.debug_struct("ProxyWatcher")
            .field("current", &state.config.effective())
            .field("health", &state.health)
            .finish_non_exhaustive()
    }
}

impl ProxyWatcher {
    /// Start watching with [`WatchOptions::default`].
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`], [`Error::Io`], [`Error::Sandboxed`] (Linux, in a sandbox
    /// with no dconf), [`Error::CgiHttpProxy`] (KDE with `ProxyType = 4`, in a CGI
    /// environment), or a parse error from malformed OS settings.
    pub fn new() -> Result<Self, Error> {
        Self::with_options(WatchOptions::default())
    }

    /// Starts watching with explicit [`WatchOptions`].
    ///
    /// Blocks like [`read`], for up to twice as long: the route is armed before the read so
    /// no change between them is lost.
    ///
    /// # Errors
    ///
    /// Same as [`ProxyWatcher::new`].
    pub fn with_options(options: WatchOptions) -> Result<Self, Error> {
        Self::start(options, &sys::Env::capture())
    }

    /// [`ProxyWatcher::with_options`] with the environment taken from `env`; every re-read
    /// uses that copy.
    ///
    /// # Errors
    ///
    /// Same as [`ProxyWatcher::new`].
    #[doc(hidden)]
    pub fn with_options_in(options: WatchOptions, env: &CapturedEnv) -> Result<Self, Error> {
        Self::start(options, &env.0)
    }

    fn start(options: WatchOptions, env: &sys::Env) -> Result<Self, Error> {
        crate::trace::debug!(
            debounce = ?options.debounce,
            group_policy = options.watch_group_policy,
            poll_interval = ?options.poll_interval,
            "starting a proxy watcher"
        );
        let mut watch = sys::armed_in(&options, env)?;
        let initial = sys::read_config_in(&options, env)?;
        crate::trace::initial(&initial);
        let shared = Arc::new(Shared::new(initial));
        watch.spawn(&options, Arc::clone(&shared))?;
        let backend_health = watch.health();
        shared.set_construction_health(WatchHealth {
            degraded: backend_health.degraded,
            has_live_notifications: backend_health.has_live_notifications,
            poll_interval: options.poll_interval,
            stopped: false,
        });
        Ok(Self { watch, shared })
    }

    /// Does no OS I/O.
    #[must_use]
    pub fn current(&self) -> ProxyConfig {
        self.shared.current()
    }

    /// [`current`](Self::current) without copying: the snapshot itself, shared. A later
    /// change leaves the returned one as it was.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), proxy_watch::Error> {
    /// let watcher = proxy_watch::ProxyWatcher::new()?;
    /// let snapshot = watcher.current_shared();
    /// assert_eq!(*snapshot, watcher.current());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn current_shared(&self) -> Arc<ProxyConfig> {
        self.shared.current_shared()
    }

    /// Does no OS I/O.
    #[must_use]
    pub fn health(&self) -> WatchHealth {
        self.shared.health()
    }

    /// Configuration and health from one observation; prefer it over separate
    /// [`current`](Self::current) and [`health`](Self::health) calls.
    #[must_use]
    pub fn state(&self) -> WatchState {
        self.shared.state()
    }

    /// Request a re-read, for a signal this crate cannot see (a failed connection, a network
    /// change). Returns at once. The re-read waits out [`WatchOptions::debounce`] as an OS
    /// notification does; one that finds nothing changed publishes no [`WatchEvent`].
    pub fn poll_now(&self) {
        self.watch.poll_now();
    }
}

impl Stream for ProxyWatcher {
    type Item = WatchEvent;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.shared.poll_next(cx)
    }
}

#[derive(Debug)]
pub(crate) struct Shared {
    state: Mutex<State>,
    construction: OnceLock<WatchHealth>,
}

#[derive(Debug)]
enum Queued {
    Snapshot,
    Error(Error),
}

#[derive(Debug)]
struct State {
    current: Arc<ProxyConfig>,
    queue: VecDeque<Queued>,
    dropped: u64,
    waker: Option<Waker>,
    closed: bool,
    dirty: bool,
    runtime_degraded: Vec<ProxyStore>,
    runtime_no_live_notifications: bool,
}

impl State {
    fn trim_to_capacity(&mut self) -> Option<u64> {
        if self.queue.len() <= MAX_QUEUED_CHANGES {
            return None;
        }
        while self.queue.len() > MAX_QUEUED_CHANGES {
            let at = usize::from(matches!(self.queue.front(), Some(Queued::Snapshot)));
            self.queue.remove(at);
            self.dropped += 1;
        }
        Some(self.dropped)
    }
}

#[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
fn report_discarded(discarded: Option<u64>) {
    match discarded {
        None => {}
        Some(1) => crate::trace::warning!(
            capacity = MAX_QUEUED_CHANGES,
            "change queue is full; discarding the oldest undelivered error"
        ),
        Some(total) => crate::trace::debug!(
            discarded = total,
            capacity = MAX_QUEUED_CHANGES,
            "the change queue is still full; discarding the oldest undelivered failure"
        ),
    }
}

impl Shared {
    pub(crate) fn new(initial: ProxyConfig) -> Self {
        let mut queue = VecDeque::new();
        queue.push_back(Queued::Snapshot);
        Self {
            state: Mutex::new(State {
                current: Arc::new(initial),
                queue,
                dropped: 0,
                waker: None,
                closed: false,
                dirty: false,
                runtime_degraded: Vec::new(),
                runtime_no_live_notifications: false,
            }),
            construction: OnceLock::new(),
        }
    }

    pub(crate) fn set_construction_health(&self, health: WatchHealth) {
        let already_set = self.construction.set(health).is_err();
        debug_assert!(!already_set, "the constructor writes this exactly once");
    }

    fn construction(&self) -> &WatchHealth {
        static NOT_ESTABLISHED: WatchHealth = WatchHealth {
            degraded: Vec::new(),
            has_live_notifications: false,
            poll_interval: None,
            stopped: false,
        };
        self.construction.get().unwrap_or(&NOT_ESTABLISHED)
    }

    #[cfg_attr(
        not(any(windows, all(target_os = "linux", feature = "linux-kde"))),
        allow(dead_code)
    )]
    pub(crate) fn degrade(&self, source: ProxyStore) {
        let mut state = self.lock();
        if state.runtime_degraded.contains(&source)
            || self
                .construction
                .get()
                .is_some_and(|health| health.degraded.contains(&source))
        {
            return;
        }
        state.runtime_degraded.push(source);
        state.dirty = true;
        let waker = state.waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn mark_no_live_notifications(&self) {
        let mut state = self.lock();
        if state.runtime_no_live_notifications
            || self
                .construction
                .get()
                .is_some_and(|health| !health.has_live_notifications)
        {
            return;
        }
        state.runtime_no_live_notifications = true;
        state.dirty = true;
        let waker = state.waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn health(&self) -> WatchHealth {
        let state = self.lock();
        self.merged_health(&state)
    }

    pub(crate) fn state(&self) -> WatchState {
        let state = self.lock();
        self.stamp(&state)
    }

    fn merged_health(&self, state: &State) -> WatchHealth {
        merge_runtime_health(
            self.construction(),
            state.runtime_degraded.clone(),
            state.runtime_no_live_notifications,
            state.closed,
        )
    }

    fn stamp(&self, state: &State) -> WatchState {
        WatchState {
            config: ProxyConfig::clone(&state.current),
            health: self.merged_health(state),
        }
    }

    pub(crate) fn current(&self) -> ProxyConfig {
        ProxyConfig::clone(&self.current_shared())
    }

    pub(crate) fn current_shared(&self) -> Arc<ProxyConfig> {
        Arc::clone(&self.lock().current)
    }

    #[cfg_attr(
        all(
            not(any(
                windows,
                target_os = "macos",
                target_os = "linux",
                target_os = "android",
                target_os = "ios"
            )),
            not(test)
        ),
        expect(dead_code)
    )]
    pub(crate) fn emit(&self, config: ProxyConfig) {
        let mut state = self.lock();
        if *state.current == config {
            drop(state);
            crate::trace::debug!(
                config = %crate::trace::ConfigSummary(&config),
                "an unchanged snapshot was skipped (equality skip)"
            );
            return;
        }
        let config = Arc::new(config);
        let previous = std::mem::replace(&mut state.current, Arc::clone(&config));
        let last = state
            .queue
            .iter()
            .rposition(|i| matches!(i, Queued::Snapshot));
        let folded = match last {
            Some(at) if at + 1 == state.queue.len() => true,
            Some(at) if at > 0 => {
                state.queue.remove(at);
                state.queue.push_back(Queued::Snapshot);
                true
            }
            _ => {
                state.queue.push_back(Queued::Snapshot);
                false
            }
        };
        state.dirty = false;
        let discarded = state.trim_to_capacity();
        let waker = state.waker.take();
        drop(state);
        crate::trace::changed(&previous, &config);
        if folded {
            crate::trace::debug!(
                "a newer snapshot replaced one the subscriber had not taken yet; \
                 what it will read is the current configuration, not the intermediate one"
            );
        }
        report_discarded(discarded);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn fail(&self, error: Error) {
        crate::trace::warning!(
            error = %crate::trace::SafeError(&error),
            "reading the proxy configuration failed; the subscriber receives the newest undelivered error"
        );
        let mut state = self.lock();
        if !state.queue.is_empty() {
            debug_assert!(
                state.waker.is_none(),
                "a waker must not be registered while the queue is non-empty"
            );
        }
        if let Some(Queued::Error(last)) = state.queue.back_mut() {
            *last = error;
            return;
        }
        state.queue.push_back(Queued::Error(error));
        let waker = state.waker.take();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn close(&self) {
        let mut state = self.lock();
        if state.closed {
            return;
        }
        state.closed = true;
        state.dirty = true;
        let waker = state.waker.take();
        drop(state);
        crate::trace::debug!("the watcher thread finished; the stream will end");
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn poll_next(&self, cx: &mut Context<'_>) -> Poll<Option<WatchEvent>> {
        let waker = cx.waker().clone();
        let mut state = self.lock();
        if let Some(item) = state.queue.pop_front() {
            if state.queue.is_empty() {
                state.dropped = 0;
            }
            let event = match item {
                Queued::Snapshot => {
                    if !state.closed || state.queue.is_empty() {
                        state.dirty = false;
                    }
                    WatchEvent::Snapshot {
                        state: self.stamp(&state),
                    }
                }
                Queued::Error(error) => WatchEvent::Error {
                    error,
                    state: self.stamp(&state),
                },
            };
            return Poll::Ready(Some(event));
        }
        if state.dirty {
            state.dirty = false;
            return Poll::Ready(Some(WatchEvent::Snapshot {
                state: self.stamp(&state),
            }));
        }
        if state.closed {
            return Poll::Ready(None);
        }
        let previous = state.waker.replace(waker);
        drop(state);
        drop(previous);
        Poll::Pending
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub(crate) struct ThreadGuard {
    shared: Arc<Shared>,
}

#[cfg_attr(
    not(any(windows, target_os = "macos", target_os = "linux")),
    allow(dead_code)
)]
impl ThreadGuard {
    pub(crate) fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }
}

impl Drop for ThreadGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            crate::trace::error!("the proxy-watch backend thread panicked; closing the stream");
            self.shared.mark_no_live_notifications();
            self.shared.fail(Error::io(
                "running the proxy-watch backend thread",
                std::io::Error::other("the watcher thread panicked"),
            ));
        }
        self.shared.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Wake;

    const _: fn() = || {
        fn assert_send<T: Send>() {}
        assert_send::<ProxyWatcher>();
        assert_send::<WatchOptions>();
    };

    const _: fn() = || {
        trait AmbiguousIfSync<A> {
            fn item() {}
        }
        impl<T: ?Sized> AmbiguousIfSync<()> for T {}
        impl<T: ?Sized + Sync> AmbiguousIfSync<u8> for T {}
        let _ = <ProxyWatcher as AmbiguousIfSync<_>>::item;
    };

    const _: fn(&ProxyWatcher) = |watcher| watcher.poll_now();
    const _: fn(&ProxyWatcher) -> WatchState = ProxyWatcher::state;

    #[test]
    fn the_initial_value_is_queued_once_and_equality_skips_repeats() {
        let initial = ProxyConfig::direct();
        let shared = Shared::new(initial.clone());

        assert_eq!(shared.lock().queue.len(), 1);

        shared.emit(ProxyConfig::direct());
        assert_eq!(shared.lock().queue.len(), 1);
        assert!(!shared.lock().dirty, "an equal read changes nothing");
        shared.emit(ProxyConfig::from_records(vec![
            crate::SourceRecord::auto_detect(crate::config::ProxyConfigSource::Registry),
        ]));
        assert_eq!(shared.lock().queue.len(), 1);
        assert_eq!(shared.current().effective(), crate::Effective::AutoDetect);
    }

    #[test]
    fn a_shared_snapshot_is_not_rewritten_by_a_later_change() {
        let shared = Shared::new(ProxyConfig::direct());
        let before = shared.current_shared();

        shared.emit(ProxyConfig::direct());
        assert!(Arc::ptr_eq(&before, &shared.current_shared()));

        shared.emit(ProxyConfig::from_records(vec![
            crate::SourceRecord::auto_detect(crate::config::ProxyConfigSource::Registry),
        ]));
        assert_eq!(before.effective(), crate::Effective::Direct);
        assert_eq!(
            shared.current_shared().effective(),
            crate::Effective::AutoDetect
        );
        assert_eq!(*shared.current_shared(), shared.current());
    }

    #[test]
    fn a_snapshot_that_differs_only_in_unreadable_is_published_rather_than_skipped() {
        let complete = ProxyConfig::from_records(vec![crate::SourceRecord::direct(
            crate::config::ProxyConfigSource::Registry,
        )]);
        let degraded = complete
            .clone()
            .with_unreadable(vec![crate::config::ProxyConfigSource::GroupPolicy]);
        let shared = Shared::new(complete.clone());

        shared.emit(degraded);
        assert_eq!(
            shared.current().unreadable,
            [crate::config::ProxyConfigSource::GroupPolicy],
            "a read that lost a source is not the snapshot that never had one"
        );

        shared.emit(complete);
        assert!(
            shared.current().unreadable.is_empty(),
            "and the recovery is a change too"
        );
    }

    #[test]
    fn a_failure_before_the_first_poll_stays_behind_the_subscription_snapshot() {
        let shared = Shared::new(ProxyConfig::direct());
        shared.fail(Error::io(
            "reading the proxy configuration",
            std::io::Error::other("a read that failed before the first poll"),
        ));
        shared.emit(ProxyConfig::from_records(vec![
            crate::SourceRecord::auto_detect(ProxyConfigSource::Registry),
        ]));

        let mut cx = Context::from_waker(Waker::noop());
        match shared.poll_next(&mut cx) {
            Poll::Ready(Some(WatchEvent::Snapshot { state })) => {
                assert_eq!(state.config.effective(), crate::Effective::AutoDetect);
            }
            other => panic!("the first item must be the subscription snapshot, got {other:?}"),
        }
        assert!(matches!(
            shared.poll_next(&mut cx),
            Poll::Ready(Some(WatchEvent::Error { .. }))
        ));
        assert!(matches!(
            shared.poll_next(&mut cx),
            Poll::Ready(Some(WatchEvent::Snapshot { .. }))
        ));
        assert!(shared.poll_next(&mut cx).is_pending());
    }

    #[test]
    fn a_change_after_a_queued_failure_gets_a_snapshot_behind_it() {
        let shared = Shared::new(ProxyConfig::direct());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            shared.poll_next(&mut cx),
            Poll::Ready(Some(WatchEvent::Snapshot { .. }))
        ));
        let changed = |record| ProxyConfig::from_records(vec![record]);
        let source = ProxyConfigSource::Registry;
        shared.emit(changed(crate::SourceRecord::auto_detect(source)));
        shared.fail(sandboxed_error("between"));
        shared.emit(changed(crate::SourceRecord::direct(source)));
        shared.emit(changed(crate::SourceRecord::auto_detect(source)));

        let kinds: Vec<&str> = std::iter::from_fn(|| match shared.poll_next(&mut cx) {
            Poll::Ready(Some(WatchEvent::Snapshot { .. })) => Some("snapshot"),
            Poll::Ready(Some(WatchEvent::Error { .. })) => Some("error"),
            _ => None,
        })
        .collect();
        assert_eq!(kinds, ["snapshot", "error", "snapshot"]);
    }

    fn live_construction_health() -> WatchHealth {
        WatchHealth {
            degraded: Vec::new(),
            has_live_notifications: true,
            poll_interval: None,
            stopped: false,
        }
    }

    #[test]
    fn one_shared_state_read_contains_config_and_runtime_health() {
        let shared = Shared::new(ProxyConfig::direct());
        shared.set_construction_health(live_construction_health());
        shared.emit(ProxyConfig::from_records(vec![
            crate::SourceRecord::auto_detect(ProxyConfigSource::Registry),
        ]));
        shared.degrade(ProxyStore::Registry);
        shared.mark_no_live_notifications();
        shared.close();

        let state = shared.state();
        assert_eq!(state.config.effective(), crate::Effective::AutoDetect);
        assert_eq!(state.health.degraded, vec![ProxyStore::Registry]);
        assert!(!state.health.has_live_notifications);
        assert!(state.health.stopped);
    }

    #[test]
    fn an_unwritten_construction_health_claims_no_route() {
        let shared = Shared::new(ProxyConfig::direct());
        let health = shared.health();
        assert!(!health.has_live_notifications);
        assert!(health.degraded.is_empty());
        assert_eq!(health.poll_interval, None);
        assert!(!health.stopped);
        assert!(!health.is_fully_live());
    }

    fn two_distinct_configs() -> (ProxyConfig, ProxyConfig) {
        (
            ProxyConfig::direct(),
            ProxyConfig::from_records(vec![crate::SourceRecord::auto_detect(
                crate::config::ProxyConfigSource::Registry,
            )]),
        )
    }

    fn fill_past_capacity(shared: &Shared, rounds: usize) {
        let (direct, wpad) = two_distinct_configs();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(shared.poll_next(&mut cx).is_ready());
        shared.fail(sandboxed_error("filler"));
        for index in 0..rounds {
            shared.emit(if index % 2 == 0 {
                wpad.clone()
            } else {
                direct.clone()
            });
            shared.fail(sandboxed_error("filler"));
        }
    }

    #[test]
    fn a_stalled_consumer_cannot_grow_the_queue_without_bound() {
        let shared = Shared::new(ProxyConfig::direct());
        fill_past_capacity(&shared, MAX_QUEUED_CHANGES * 2);

        let state = shared.lock();
        assert!(
            state.queue.len() <= MAX_QUEUED_CHANGES + 1,
            "queue grew to {}",
            state.queue.len()
        );
        assert!(state.dropped > 0, "the cap must have discarded something");
    }

    #[test]
    fn the_cap_discards_the_oldest_failures_and_keeps_the_newest() {
        let shared = Shared::new(ProxyConfig::direct());
        let (direct, wpad) = two_distinct_configs();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(shared.poll_next(&mut cx).is_ready());
        let rounds = MAX_QUEUED_CHANGES * 2;
        for index in 0..rounds {
            shared.emit(if index % 2 == 0 {
                wpad.clone()
            } else {
                direct.clone()
            });
            shared.fail(sandboxed_error(&index.to_string()));
        }

        let state = shared.lock();
        assert!(state.dropped > 0, "the cap must have discarded something");
        let kept: Vec<usize> = state
            .queue
            .iter()
            .filter_map(|item| match item {
                Queued::Error(Error::Sandboxed { reason, .. }) => reason.parse().ok(),
                _ => None,
            })
            .collect();
        assert_eq!(kept.last(), Some(&(rounds - 1)), "{kept:?}");
        let first = kept[0];
        assert!(first > 0, "the oldest failure survived: {kept:?}");
        assert_eq!(kept, (first..rounds).collect::<Vec<_>>());
    }

    #[test]
    fn the_cap_keeps_the_initial_snapshot_first() {
        let (direct, wpad) = two_distinct_configs();
        let shared = Shared::new(direct.clone());
        let mut cx = Context::from_waker(Waker::noop());
        for index in 0..MAX_QUEUED_CHANGES * 2 {
            shared.fail(sandboxed_error("filler"));
            shared.emit(if index % 2 == 0 {
                wpad.clone()
            } else {
                direct.clone()
            });
        }
        {
            let state = shared.lock();
            assert!(state.dropped > 0, "the cap must have discarded something");
            let snapshots = state
                .queue
                .iter()
                .filter(|item| matches!(item, Queued::Snapshot))
                .count();
            assert!(snapshots <= 2, "{snapshots} snapshots queued");
        }
        assert!(
            matches!(
                shared.poll_next(&mut cx),
                Poll::Ready(Some(WatchEvent::Snapshot { .. }))
            ),
            "the first item must be the snapshot"
        );
    }

    #[test]
    fn undelivered_snapshots_fold_into_the_newest_one() {
        let (direct, wpad) = two_distinct_configs();
        let shared = Shared::new(direct.clone());
        let mut cx = Context::from_waker(Waker::noop());

        for index in 0..=64 {
            shared.emit(if index % 2 == 0 {
                wpad.clone()
            } else {
                direct.clone()
            });
        }

        assert_eq!(shared.lock().queue.len(), 1);
        match shared.poll_next(&mut cx) {
            Poll::Ready(Some(WatchEvent::Snapshot { state })) => {
                assert_eq!(state.config, wpad);
            }
            other => panic!("expected the newest snapshot, got {other:?}"),
        }
        assert!(shared.poll_next(&mut cx).is_pending());
    }

    #[test]
    fn draining_the_queue_resets_the_discard_counter() {
        let shared = Shared::new(ProxyConfig::direct());
        let mut cx = Context::from_waker(Waker::noop());

        fill_past_capacity(&shared, MAX_QUEUED_CHANGES + 5);
        assert!(shared.lock().dropped > 0);

        while shared.poll_next(&mut cx).is_ready() {
            if shared.lock().queue.is_empty() {
                break;
            }
        }
        assert_eq!(shared.lock().dropped, 0);
        assert_eq!(shared.lock().queue.len(), 0);
    }

    #[test]
    fn a_degrade_reaches_the_stream_even_when_every_later_read_is_equal() {
        let shared = Shared::new(ProxyConfig::direct());
        shared.set_construction_health(live_construction_health());
        let mut cx = Context::from_waker(Waker::noop());

        assert!(matches!(
            shared.poll_next(&mut cx),
            Poll::Ready(Some(WatchEvent::Snapshot { .. }))
        ));
        assert!(shared.poll_next(&mut cx).is_pending());

        shared.degrade(ProxyStore::Registry);
        shared.emit(ProxyConfig::direct());

        match shared.poll_next(&mut cx) {
            Poll::Ready(Some(WatchEvent::Snapshot { state })) => {
                assert_eq!(state.health.degraded, vec![ProxyStore::Registry]);
                assert_eq!(state.config, ProxyConfig::direct());
            }
            other => panic!("the lost route must reach the stream, got {other:?}"),
        }
        assert!(shared.poll_next(&mut cx).is_pending());
        shared.degrade(ProxyStore::Registry);
        assert!(shared.poll_next(&mut cx).is_pending());
    }

    #[test]
    fn losing_the_last_route_wakes_a_parked_consumer() {
        struct Signal(AtomicBool);
        impl Wake for Signal {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let shared = Shared::new(ProxyConfig::direct());
        shared.set_construction_health(live_construction_health());
        let signal = Arc::new(Signal(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&signal));
        let mut cx = Context::from_waker(&waker);

        assert!(shared.poll_next(&mut cx).is_ready());
        assert!(shared.poll_next(&mut cx).is_pending());
        assert!(!signal.0.load(Ordering::SeqCst));

        shared.mark_no_live_notifications();
        assert!(
            signal.0.load(Ordering::SeqCst),
            "losing the last route must wake the parked consumer"
        );
        match shared.poll_next(&mut cx) {
            Poll::Ready(Some(WatchEvent::Snapshot { state })) => {
                assert!(!state.health.has_live_notifications);
            }
            other => panic!("expected a snapshot reporting the loss, got {other:?}"),
        }
        assert!(shared.poll_next(&mut cx).is_pending());
        signal.0.store(false, Ordering::SeqCst);
        shared.mark_no_live_notifications();
        assert!(!signal.0.load(Ordering::SeqCst));
        assert!(shared.poll_next(&mut cx).is_pending());
    }

    #[test]
    fn a_second_poll_takes_the_waker_slot_from_the_first_consumer() {
        struct Signal(AtomicBool);
        impl Wake for Signal {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let shared = Shared::new(ProxyConfig::direct());
        shared.set_construction_health(live_construction_health());
        let first = Arc::new(Signal(AtomicBool::new(false)));
        let second = Arc::new(Signal(AtomicBool::new(false)));
        let first_waker = Waker::from(Arc::clone(&first));
        let second_waker = Waker::from(Arc::clone(&second));

        assert!(
            shared
                .poll_next(&mut Context::from_waker(&first_waker))
                .is_ready()
        );
        assert!(
            shared
                .poll_next(&mut Context::from_waker(&first_waker))
                .is_pending()
        );
        assert!(
            shared
                .poll_next(&mut Context::from_waker(&second_waker))
                .is_pending()
        );

        shared.mark_no_live_notifications();
        assert!(
            second.0.load(Ordering::SeqCst),
            "the most recently registered waker is the one that is kept"
        );
        assert!(
            !first.0.load(Ordering::SeqCst),
            "the first consumer stays parked: nothing on this watcher is left to wake it"
        );
    }

    #[test]
    fn closing_delivers_a_stopped_snapshot_exactly_once_before_the_end() {
        let shared = Shared::new(ProxyConfig::direct());
        shared.set_construction_health(live_construction_health());
        let mut cx = Context::from_waker(Waker::noop());

        assert!(shared.poll_next(&mut cx).is_ready());
        shared.close();
        shared.close();

        match shared.poll_next(&mut cx) {
            Poll::Ready(Some(WatchEvent::Snapshot { state })) => {
                assert!(state.health.stopped);
                assert!(state.health.is_frozen());
            }
            other => panic!("expected a stopped snapshot before the end, got {other:?}"),
        }
        assert!(matches!(shared.poll_next(&mut cx), Poll::Ready(None)));
        assert!(matches!(shared.poll_next(&mut cx), Poll::Ready(None)));
    }

    #[test]
    fn a_failure_does_not_stand_in_for_the_terminal_snapshot() {
        let shared = Shared::new(ProxyConfig::direct());
        shared.set_construction_health(live_construction_health());
        let mut cx = Context::from_waker(Waker::noop());

        assert!(shared.poll_next(&mut cx).is_ready());
        shared.fail(sandboxed_error("dying"));
        shared.close();

        assert!(matches!(
            shared.poll_next(&mut cx),
            Poll::Ready(Some(WatchEvent::Error { .. }))
        ));
        match shared.poll_next(&mut cx) {
            Poll::Ready(Some(WatchEvent::Snapshot { state })) => assert!(state.health.stopped),
            other => panic!("expected the terminal snapshot after the failure, got {other:?}"),
        }
        assert!(matches!(shared.poll_next(&mut cx), Poll::Ready(None)));
    }

    #[test]
    fn a_failure_behind_the_first_snapshot_is_followed_by_the_terminal_one() {
        let shared = Shared::new(ProxyConfig::direct());
        shared.set_construction_health(live_construction_health());
        let mut cx = Context::from_waker(Waker::noop());

        shared.fail(sandboxed_error("dying"));
        shared.close();

        assert!(matches!(
            shared.poll_next(&mut cx),
            Poll::Ready(Some(WatchEvent::Snapshot { .. }))
        ));
        assert!(matches!(
            shared.poll_next(&mut cx),
            Poll::Ready(Some(WatchEvent::Error { .. }))
        ));
        match shared.poll_next(&mut cx) {
            Poll::Ready(Some(WatchEvent::Snapshot { state })) => assert!(state.health.stopped),
            other => panic!("expected the terminal snapshot after the failure, got {other:?}"),
        }
        assert!(matches!(shared.poll_next(&mut cx), Poll::Ready(None)));
    }

    #[test]
    fn every_event_carries_the_state_it_was_delivered_with() {
        let shared = Shared::new(ProxyConfig::direct());
        shared.set_construction_health(live_construction_health());
        let mut cx = Context::from_waker(Waker::noop());

        let Poll::Ready(Some(snapshot)) = shared.poll_next(&mut cx) else {
            panic!("the subscription-time snapshot is always ready");
        };
        assert_eq!(snapshot.state(), &shared.state());

        shared.fail(sandboxed_error("only a read failed"));
        let Poll::Ready(Some(failure)) = shared.poll_next(&mut cx) else {
            panic!("the queued failure is always ready");
        };
        assert!(matches!(failure, WatchEvent::Error { .. }));
        assert_eq!(failure.state(), &shared.state());
        assert!(failure.state().health.has_live_notifications);
    }

    fn sandboxed_error(reason: &str) -> Error {
        Error::Sandboxed {
            sandbox: "Flatpak".to_owned(),
            reason: reason.to_owned(),
        }
    }

    #[test]
    fn consecutive_fails_coalesce_into_the_newest_error() {
        let shared = Shared::new(ProxyConfig::direct());
        assert!(matches!(
            shared.lock().queue.pop_front(),
            Some(Queued::Snapshot)
        ));

        shared.fail(sandboxed_error("first"));
        assert_eq!(shared.lock().queue.len(), 1);
        shared.fail(sandboxed_error("second"));
        assert_eq!(shared.lock().queue.len(), 1);
        shared.fail(sandboxed_error("third"));
        assert_eq!(shared.lock().queue.len(), 1);

        let state = shared.lock();
        match &state.queue[0] {
            Queued::Error(Error::Sandboxed { reason, .. }) => assert_eq!(reason, "third"),
            other => panic!("expected the newest coalesced Sandboxed error, got {other:?}"),
        }
    }

    #[test]
    fn fail_after_an_intervening_emit_is_not_coalesced() {
        let shared = Shared::new(ProxyConfig::direct());
        assert!(matches!(
            shared.lock().queue.pop_front(),
            Some(Queued::Snapshot)
        ));

        shared.fail(sandboxed_error("before"));
        shared.emit(ProxyConfig::from_records(vec![
            crate::SourceRecord::auto_detect(crate::config::ProxyConfigSource::Registry),
        ]));
        shared.fail(sandboxed_error("after"));

        let state = shared.lock();
        assert_eq!(state.queue.len(), 3);
        match &state.queue[0] {
            Queued::Error(Error::Sandboxed { reason, .. }) => assert_eq!(reason, "before"),
            other => panic!("expected the first Sandboxed error, got {other:?}"),
        }
        assert!(matches!(state.queue[1], Queued::Snapshot));
        match &state.queue[2] {
            Queued::Error(Error::Sandboxed { reason, .. }) => assert_eq!(reason, "after"),
            other => panic!("expected the second Sandboxed error, got {other:?}"),
        }
    }

    #[test]
    fn a_parked_consumer_is_woken_once_and_sees_one_coalesced_error() {
        struct Signal(AtomicBool);
        impl Wake for Signal {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let shared = Shared::new(ProxyConfig::direct());
        assert!(matches!(
            shared.lock().queue.pop_front(),
            Some(Queued::Snapshot)
        ));

        let signal = Arc::new(Signal(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&signal));
        let mut cx = Context::from_waker(&waker);

        assert!(shared.poll_next(&mut cx).is_pending());
        assert!(!signal.0.load(Ordering::SeqCst));

        shared.fail(sandboxed_error("first"));
        assert!(
            signal.0.load(Ordering::SeqCst),
            "the first failure must wake the parked consumer"
        );
        shared.fail(sandboxed_error("second"));

        match shared.poll_next(&mut cx) {
            Poll::Ready(Some(WatchEvent::Error {
                error: Error::Sandboxed { reason, .. },
                ..
            })) => {
                assert_eq!(reason, "second");
            }
            other => panic!("expected exactly one coalesced Sandboxed error, got {other:?}"),
        }
        assert!(shared.lock().queue.is_empty());
    }

    #[test]
    fn effective_poll_interval_clamps_to_the_floor() {
        let cases = [
            (Duration::ZERO, MIN_POLL_INTERVAL),
            (Duration::from_millis(1), MIN_POLL_INTERVAL),
            (
                MIN_POLL_INTERVAL - Duration::from_millis(1),
                MIN_POLL_INTERVAL,
            ),
            (MIN_POLL_INTERVAL, MIN_POLL_INTERVAL),
            (
                MIN_POLL_INTERVAL + Duration::from_secs(1),
                MIN_POLL_INTERVAL + Duration::from_secs(1),
            ),
            (Duration::from_secs(30), Duration::from_secs(30)),
        ];
        for (requested, expected) in cases {
            assert_eq!(
                effective_poll_interval(requested),
                expected,
                "requested {requested:?}"
            );
        }
    }

    #[test]
    fn effective_debounce_clamps_to_the_ceiling() {
        let cases = [
            (Duration::ZERO, Duration::ZERO),
            (DEFAULT_DEBOUNCE, DEFAULT_DEBOUNCE),
            (
                MAX_DEBOUNCE - Duration::from_millis(1),
                MAX_DEBOUNCE - Duration::from_millis(1),
            ),
            (MAX_DEBOUNCE, MAX_DEBOUNCE),
            (MAX_DEBOUNCE + Duration::from_millis(1), MAX_DEBOUNCE),
            (Duration::MAX, MAX_DEBOUNCE),
        ];
        for (requested, expected) in cases {
            assert_eq!(
                effective_debounce(requested),
                expected,
                "requested {requested:?}"
            );
        }
    }

    #[test]
    fn a_clamped_debounce_keeps_the_deadline_representable() {
        for requested in [Duration::MAX, MAX_DEBOUNCE + Duration::from_secs(1)] {
            let options = WatchOptions::new().with_debounce(requested);
            assert!(
                std::time::Instant::now()
                    .checked_add(effective_debounce(options.debounce))
                    .is_some(),
                "requested {requested:?}"
            );
        }
    }

    #[test]
    fn watch_health_live_and_frozen_flags() {
        let cases = [
            (Vec::new(), true, None, false, true, false),
            (
                vec![ProxyStore::GroupPolicy],
                true,
                None,
                false,
                false,
                false,
            ),
            (Vec::new(), false, None, false, false, true),
            (
                Vec::new(),
                false,
                Some(Duration::from_secs(30)),
                false,
                false,
                false,
            ),
            (
                Vec::new(),
                false,
                Some(Duration::from_secs(30)),
                true,
                false,
                true,
            ),
            (Vec::new(), true, None, true, false, true),
        ];
        for (degraded, has_live, poll_interval, stopped, fully_live, frozen) in cases {
            let health = WatchHealth {
                degraded,
                has_live_notifications: has_live,
                poll_interval,
                stopped,
            };
            assert_eq!(health.is_fully_live(), fully_live, "{health:?}");
            assert_eq!(health.is_frozen(), frozen, "{health:?}");
        }
    }

    fn join_silently(body: impl FnOnce() + Send + 'static) -> std::thread::Result<()> {
        static HOOK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _serial = HOOK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let result = std::thread::spawn(body).join();
        std::panic::set_hook(previous);
        result
    }

    #[test]
    fn a_panicking_watcher_thread_still_closes_the_stream() {
        let shared = Arc::new(Shared::new(ProxyConfig::direct()));

        let result = {
            let shared = Arc::clone(&shared);
            join_silently(move || {
                let _guard = ThreadGuard::new(Arc::clone(&shared));
                panic!("simulated backend panic");
            })
        };

        assert!(result.is_err());

        let state = shared.lock();
        assert_eq!(state.queue.len(), 2);
        assert!(matches!(state.queue[0], Queued::Snapshot));
        assert!(matches!(state.queue[1], Queued::Error(_)));
        assert!(state.closed);
        assert!(state.runtime_no_live_notifications);
        assert!(state.runtime_degraded.is_empty());
    }

    #[test]
    fn a_thread_that_panicked_holding_the_lock_still_gets_its_failure_delivered() {
        let shared = Arc::new(Shared::new(ProxyConfig::direct()));

        let result = {
            let shared = Arc::clone(&shared);
            join_silently(move || {
                let _guard = ThreadGuard::new(Arc::clone(&shared));
                let _held = shared.lock();
                panic!("simulated backend panic inside the critical section");
            })
        };

        assert!(result.is_err());
        assert!(shared.state.is_poisoned());

        let state = shared.lock();
        assert_eq!(state.queue.len(), 2);
        assert!(matches!(state.queue[0], Queued::Snapshot));
        assert!(matches!(state.queue[1], Queued::Error(_)));
        assert!(state.closed);
        assert!(state.runtime_no_live_notifications);
    }

    #[cfg(feature = "tracing")]
    #[test]
    fn no_subscriber_ever_runs_while_the_state_mutex_is_held() {
        use tracing::subscriber::Interest;

        struct Probe {
            shared: Arc<Shared>,
            held: Mutex<Vec<(&'static str, bool)>>,
        }

        impl Probe {
            fn note(&self, hook: &'static str) {
                let held = self.shared.state.try_lock().is_err();
                self.held.lock().unwrap().push((hook, held));
            }
        }

        struct Wired(Arc<Probe>);

        impl tracing::Subscriber for Wired {
            fn register_callsite(&self, _: &tracing::Metadata<'_>) -> Interest {
                Interest::sometimes()
            }

            fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                self.0.note("enabled");
                true
            }

            fn event(&self, _: &tracing::Event<'_>) {
                self.0.note("event");
            }

            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::Id {
                tracing::Id::from_u64(1)
            }

            fn record(&self, _: &tracing::Id, _: &tracing::span::Record<'_>) {}

            fn record_follows_from(&self, _: &tracing::Id, _: &tracing::Id) {}

            fn enter(&self, _: &tracing::Id) {}

            fn exit(&self, _: &tracing::Id) {}
        }

        let shared = Arc::new(Shared::new(ProxyConfig::direct()));
        let probe = Arc::new(Probe {
            shared: Arc::clone(&shared),
            held: Mutex::new(Vec::new()),
        });
        tracing::subscriber::with_default(Wired(Arc::clone(&probe)), || {
            shared.emit(ProxyConfig::direct());
            shared.emit(ProxyConfig::from_records(vec![
                crate::SourceRecord::auto_detect(crate::config::ProxyConfigSource::Registry),
            ]));
            shared.close();
        });

        let observed = probe.held.lock().unwrap();
        assert!(
            observed.iter().any(|(hook, _)| *hook == "enabled"),
            "the level filter has to have been consulted"
        );
        assert!(
            observed.iter().any(|(hook, _)| *hook == "event"),
            "an event has to have been emitted"
        );
        assert!(observed.iter().all(|(_, held)| !held), "{observed:?}");
    }

    #[test]
    fn a_panicking_guard_marks_the_route_lost_before_it_wakes_anyone() {
        struct Probe {
            shared: Arc<Shared>,
            live_at_wake: Mutex<Vec<bool>>,
        }
        impl Wake for Probe {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }
            fn wake_by_ref(self: &Arc<Self>) {
                let live = self.shared.health().has_live_notifications;
                self.live_at_wake.lock().unwrap().push(live);
            }
        }

        let shared = Arc::new(Shared::new(ProxyConfig::direct()));
        shared.set_construction_health(live_construction_health());
        let probe = Arc::new(Probe {
            shared: Arc::clone(&shared),
            live_at_wake: Mutex::new(Vec::new()),
        });
        let waker = Waker::from(Arc::clone(&probe));
        let mut cx = Context::from_waker(&waker);

        assert!(shared.poll_next(&mut cx).is_ready());
        assert!(shared.poll_next(&mut cx).is_pending());

        let result = {
            let shared = Arc::clone(&shared);
            join_silently(move || {
                let _guard = ThreadGuard::new(shared);
                panic!("simulated backend panic");
            })
        };
        assert!(result.is_err());

        assert_eq!(
            *probe.live_at_wake.lock().unwrap(),
            vec![false],
            "the consumer must be woken once, and told the route is gone"
        );
    }

    #[test]
    fn parking_never_runs_executor_code_under_the_state_mutex() {
        struct Probe {
            shared: Arc<Shared>,
            held_at_drop: Arc<Mutex<Vec<bool>>>,
        }
        impl Wake for Probe {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }
            fn wake_by_ref(self: &Arc<Self>) {}
        }
        impl Drop for Probe {
            fn drop(&mut self) {
                let held = self.shared.state.try_lock().is_err();
                self.held_at_drop.lock().unwrap().push(held);
            }
        }

        let shared = Arc::new(Shared::new(ProxyConfig::direct()));
        let held_at_drop = Arc::new(Mutex::new(Vec::new()));
        let probe = Arc::new(Probe {
            shared: Arc::clone(&shared),
            held_at_drop: Arc::clone(&held_at_drop),
        });

        let waker = Waker::from(Arc::clone(&probe));
        assert!(
            shared
                .poll_next(&mut Context::from_waker(&waker))
                .is_ready()
        );
        assert!(
            shared
                .poll_next(&mut Context::from_waker(&waker))
                .is_pending()
        );
        drop(waker);
        drop(probe);

        assert!(
            shared
                .poll_next(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );

        let observed = held_at_drop.lock().unwrap();
        assert_eq!(
            observed.len(),
            1,
            "the parked waker has to have been dropped"
        );
        assert!(observed.iter().all(|held| !held), "{observed:?}");
    }

    fn some_error() -> Error {
        Error::Unsupported
    }

    #[test]
    fn an_unreachable_platform_fails_the_route_as_it_is_whatever_the_interval() {
        let unreachable = || Err(Error::io("attaching", std::io::Error::other("no JavaVM")));
        for poll_interval in [None, Some(Duration::from_secs(1))] {
            let mut established = false;
            let outcome = watch_fail_soft_reachable(unreachable, true, poll_interval, || {
                established = true;
                Ok(())
            });
            let Err(error) = outcome else {
                panic!("an unreachable platform was softened under {poll_interval:?}");
            };
            assert!(
                matches!(&error, Error::Io { context, .. } if context == "attaching"),
                "{error:?}"
            );
            assert!(
                !established,
                "the route was attempted with no platform to reach"
            );
        }

        let failed = || Err::<(), _>(Error::Unsupported);
        assert!(matches!(
            watch_fail_soft_reachable(|| Ok(()), true, None, failed),
            Ok(WatchFailSoft::Fatal(Error::Unsupported))
        ));
        assert!(matches!(
            watch_fail_soft_reachable(|| Ok(()), true, Some(Duration::from_secs(1)), failed),
            Ok(WatchFailSoft::Degraded(Error::Unsupported))
        ));
    }

    #[test]
    fn watch_fail_soft_outcomes() {
        enum Input {
            Ok,
            Err,
        }
        enum Expect {
            Live,
            Degraded,
            Fatal,
        }

        let cases: &[(bool, Option<Duration>, Input, Expect)] = &[
            (true, None, Input::Ok, Expect::Live),
            (false, None, Input::Ok, Expect::Live),
            (true, Some(Duration::from_secs(1)), Input::Ok, Expect::Live),
            (false, Some(Duration::from_secs(1)), Input::Ok, Expect::Live),
            (false, None, Input::Err, Expect::Degraded),
            (
                false,
                Some(Duration::from_secs(1)),
                Input::Err,
                Expect::Degraded,
            ),
            (
                true,
                Some(Duration::from_secs(30)),
                Input::Err,
                Expect::Degraded,
            ),
            (true, None, Input::Err, Expect::Fatal),
        ];
        for (leading, poll_interval, input, expect) in cases {
            let outcome = watch_fail_soft(
                *leading,
                *poll_interval,
                match input {
                    Input::Ok => Ok(42),
                    Input::Err => Err(some_error()),
                },
            );
            match expect {
                Expect::Live => assert!(
                    matches!(outcome, WatchFailSoft::Live(42)),
                    "leading = {leading}, poll_interval = {poll_interval:?}"
                ),
                Expect::Degraded => assert!(
                    matches!(outcome, WatchFailSoft::Degraded(_)),
                    "leading = {leading}, poll_interval = {poll_interval:?}"
                ),
                Expect::Fatal => assert!(
                    matches!(outcome, WatchFailSoft::Fatal(_)),
                    "leading = {leading}, poll_interval = {poll_interval:?}"
                ),
            }
        }
    }

    #[test]
    fn shared_degrade_is_idempotent() {
        let shared = Shared::new(ProxyConfig::direct());
        shared.set_construction_health(live_construction_health());
        let health = shared.health();
        assert!(health.degraded.is_empty());
        assert!(health.has_live_notifications);
        assert!(!health.stopped);

        shared.degrade(ProxyStore::GroupPolicy);
        shared.degrade(ProxyStore::GroupPolicy);
        let health = shared.health();
        assert_eq!(health.degraded, vec![ProxyStore::GroupPolicy]);
        assert!(health.has_live_notifications);
        assert!(!health.stopped);
    }

    #[test]
    fn every_source_read_from_a_degraded_store_is_degraded() {
        let health = WatchHealth {
            degraded: vec![
                ProxyStore::Registry,
                ProxyStore::SystemConfiguration,
                ProxyStore::Kioslaverc,
            ],
            ..live_construction_health()
        };
        for source in [
            ProxyConfigSource::Registry,
            ProxyConfigSource::RegistryLan,
            ProxyConfigSource::SystemConfigurationSetup,
            ProxyConfigSource::SystemConfigurationState,
            ProxyConfigSource::Kioslaverc,
            ProxyConfigSource::KioslavercEnv,
        ] {
            assert!(health.is_degraded(source), "{source:?}");
        }
        for source in [
            ProxyConfigSource::GroupPolicy,
            ProxyConfigSource::GSettings,
            ProxyConfigSource::Env,
        ] {
            assert!(!health.is_degraded(source), "{source:?}");
        }
    }

    #[test]
    fn shared_mark_no_live_notifications_is_reflected_in_health() {
        let shared = Shared::new(ProxyConfig::direct());
        shared.set_construction_health(live_construction_health());
        assert!(shared.health().has_live_notifications);
        shared.mark_no_live_notifications();
        assert!(!shared.health().has_live_notifications);
    }

    #[test]
    fn merge_runtime_health_folds_in_new_state_without_disturbing_the_old() {
        let construction = WatchHealth {
            degraded: vec![ProxyStore::GroupPolicy],
            has_live_notifications: true,
            poll_interval: None,
            stopped: false,
        };

        let health = merge_runtime_health(&construction, Vec::new(), false, false);
        assert_eq!(health.degraded, vec![ProxyStore::GroupPolicy]);
        assert!(health.has_live_notifications);

        let health = merge_runtime_health(
            &construction,
            vec![ProxyStore::Registry, ProxyStore::GroupPolicy],
            false,
            false,
        );
        assert_eq!(
            health.degraded,
            vec![ProxyStore::GroupPolicy, ProxyStore::Registry]
        );
        assert!(health.has_live_notifications);

        let health = merge_runtime_health(&construction, Vec::new(), true, false);
        assert!(!health.has_live_notifications);
    }

    #[test]
    fn a_poll_interval_stops_counting_once_the_thread_is_gone() {
        let construction = WatchHealth {
            degraded: Vec::new(),
            has_live_notifications: true,
            poll_interval: Some(Duration::from_secs(30)),
            stopped: false,
        };

        let live = merge_runtime_health(&construction, Vec::new(), false, false);
        assert!(!live.is_frozen());

        let panicked = merge_runtime_health(&construction, Vec::new(), true, true);
        assert!(panicked.is_frozen());
        assert_eq!(
            panicked.poll_interval,
            Some(Duration::from_secs(30)),
            "the interval is still what the caller asked for"
        );
    }

    #[cfg(feature = "tracing")]
    #[test]
    fn the_failure_warning_holds_when_the_stream_closes_after_it() {
        use tracing_subscriber::layer::SubscriberExt;
        let recorder = crate::trace::record::Recorder::default();
        let subscriber = tracing_subscriber::registry().with(recorder.clone());
        let shared = Arc::new(Shared::new(ProxyConfig::direct()));
        tracing::subscriber::with_default(subscriber, || {
            let guarded = Arc::clone(&shared);
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                let _guard = ThreadGuard::new(guarded);
                panic!("the backend thread panics");
            }));
        });

        let events = recorder.events();
        assert!(
            events
                .iter()
                .any(|event| event.is(tracing::Level::WARN, &["error"])),
            "{events:?}"
        );
    }
}
