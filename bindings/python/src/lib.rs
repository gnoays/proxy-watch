use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use proxy_watch::{CapturedEnv, ProxyConfig};
use proxy_watch_shared::{self as shared, Answer, Failure, FailureCode, Layering, ReadMode};
use pyo3::exceptions::{PyException, PyKeyError, PyOverflowError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyDict, PyString, PyType};
use pyo3::{IntoPyObjectExt, PyTypeInfo};
use pyo3::{PyTraverseError, PyVisit};

pyo3::create_exception!(
    proxy_watch,
    ProxyWatchError,
    PyException,
    "A failure; `code` names it, as `ERR_INVALID_URL` or `ERR_WATCHER_CLOSED`."
);

static FINALIZING: AtomicBool = AtomicBool::new(false);

static INVALID_ARG_VALUE_ERROR: PyOnceLock<Py<PyType>> = PyOnceLock::new();

fn invalid_arg_value_error(py: Python<'_>) -> PyResult<&Bound<'_, PyType>> {
    INVALID_ARG_VALUE_ERROR
        .get_or_try_init(py, || {
            let namespace = PyDict::new(py);
            namespace.set_item("__module__", "proxy_watch")?;
            namespace.set_item(
                "__doc__",
                "An argument out of range or of an unknown name; `code` is `ERR_INVALID_ARG_VALUE`.",
            )?;
            let bases = (
                py.get_type::<ProxyWatchError>(),
                py.get_type::<PyValueError>(),
            );
            Ok(PyType::type_object(py)
                .call1(("InvalidArgValueError", bases, namespace))?
                .cast_into::<PyType>()?
                .unbind())
        })
        .map(|class| class.bind(py))
}

fn error(py: Python<'_>, failure: Failure) -> PyErr {
    let error = match failure.code {
        FailureCode::InvalidArgValue => match invalid_arg_value_error(py) {
            Ok(class) => PyErr::from_type(class.clone(), failure.message),
            Err(error) => return error,
        },
        _ => ProxyWatchError::new_err(failure.message),
    };
    if let Err(set) = error.value(py).setattr("code", failure.code.as_str()) {
        return set;
    }
    error
}

const ENVIRON_TRIES: usize = 1000;

fn copied<'py>(py: Python<'py>, mapping: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyDict>> {
    let os = py.import("os")?;
    let environ = mapping.is(&os.getattr("environ")?)
        || os
            .getattr("environb")
            .is_ok_and(|environb| mapping.is(&environb));
    let mut tries = 0;
    loop {
        tries += 1;
        match PyDict::type_object(py).call1((mapping,)) {
            Ok(copy) => return Ok(copy.cast_into::<PyDict>()?),
            Err(error)
                if environ && tries < ENVIRON_TRIES && error.is_instance_of::<PyKeyError>(py) => {}
            Err(error) => return Err(error),
        }
    }
}

fn captured(py: Python<'_>) -> PyResult<CapturedEnv> {
    #[cfg(unix)]
    {
        use pyo3::types::PyBytes;
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let environb = py.import("os")?.getattr("environb")?;
        let copy = copied(py, &environb)?;
        let mut vars = Vec::with_capacity(copy.len());
        for (name, value) in copy.iter() {
            let name = name.cast_into::<PyBytes>()?.as_bytes().to_vec();
            let value = value.cast_into::<PyBytes>()?.as_bytes().to_vec();
            vars.push((OsString::from_vec(name), OsString::from_vec(value)));
        }
        Ok(CapturedEnv::from_vars(vars))
    }
    #[cfg(not(unix))]
    {
        let _ = py;
        Ok(CapturedEnv::capture())
    }
}

fn auto_config(
    py: Python<'_>,
    given: Option<Bound<'_, PyAny>>,
) -> PyResult<Option<shared::AutoConfig>> {
    let Some(given) = given else {
        return Ok(None);
    };
    let invalid = || {
        error(
            py,
            Failure::new(
                FailureCode::InvalidArgValue,
                "auto_config is a mapping holding exactly one of 'url' and 'script', a str",
            ),
        )
    };
    let given = PyDict::type_object(py)
        .call1((given,))
        .and_then(|dict| Ok(dict.cast_into::<PyDict>()?))
        .map_err(|_| invalid())?;
    if given.len() != 1 {
        return Err(invalid());
    }
    let (key, value) = given.iter().next().ok_or_else(invalid)?;
    let value = value.extract::<String>().map_err(|_| invalid())?;
    match key.extract::<String>().as_deref() {
        Ok("url") => Ok(Some(shared::AutoConfig::Url(value))),
        Ok("script") => Ok(Some(shared::AutoConfig::Script(value))),
        _ => Err(invalid()),
    }
}

fn layering(
    py: Python<'_>,
    env: Option<Bound<'_, PyAny>>,
    precedence: Option<&str>,
    auto_config: Option<Bound<'_, PyAny>>,
    watching: bool,
) -> PyResult<Layering> {
    let auto_config = self::auto_config(py, auto_config)?;
    let mode = ReadMode::new(precedence, auto_config, env.is_some())
        .and_then(|mode| {
            if watching {
                mode.watchable().map(|()| mode)
            } else {
                Ok(mode)
            }
        })
        .map_err(|failure| error(py, failure))?;
    let env = match env {
        Some(env) => Some(env),
        None if mode.needs_env() => Some(py.import("os")?.getattr("environ")?),
        None => None,
    };
    let env = env
        .map(|env| -> PyResult<HashMap<String, String>> {
            let env = copied(py, &env)?;
            let mut vars = HashMap::with_capacity(env.len());
            for (name, value) in env.iter() {
                let name = name.cast_into::<PyString>()?;
                let value = value.cast_into::<PyString>()?;
                if let Ok(name) = name.extract::<String>() {
                    vars.insert(name, value.to_string_lossy().into_owned());
                }
            }
            Ok(vars)
        })
        .transpose()?;
    mode.layering(env).map_err(|failure| error(py, failure))
}

/// `steps` holds `"direct"` or proxy URLs.
#[pyclass(module = "proxy_watch", frozen, get_all, eq, hash)]
#[derive(PartialEq, Eq, Hash)]
pub struct Route {
    kind: &'static str,
    steps: Option<Vec<String>>,
    pac_url: Option<String>,
    script: Option<String>,
    engine: &'static str,
}

impl TryFrom<Answer> for Route {
    type Error = Failure;

    fn try_from(answer: Answer) -> Result<Self, Failure> {
        let shared::AnswerFields {
            kind,
            steps,
            pac_url,
            script,
            engine,
        } = answer.try_into()?;
        Ok(Self {
            kind,
            steps,
            pac_url,
            script,
            engine,
        })
    }
}

#[pymethods]
impl Route {
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let carried = match (&self.steps, &self.pac_url, &self.script) {
            (Some(steps), _, _) => {
                let masked: Vec<String> = steps
                    .iter()
                    .map(|step| proxy_watch::masked_url(step))
                    .collect();
                format!(", steps={}", repr(py, masked)?)
            }
            (_, Some(pac_url), _) => {
                format!(", pac_url={}", repr(py, proxy_watch::masked_url(pac_url))?)
            }
            (_, _, Some(script)) => format!(", script=<{} chars>", script.chars().count()),
            _ => String::new(),
        };
        Ok(format!(
            "Route(kind={}{carried}, engine={})",
            repr(py, self.kind)?,
            repr(py, self.engine)?
        ))
    }
}

fn repr<'py>(py: Python<'py>, value: impl IntoPyObject<'py>) -> PyResult<String> {
    Ok(value.into_bound_py_any(py)?.repr()?.to_string())
}

fn to_python(py: Python<'_>, value: shared::Value) -> PyResult<Bound<'_, PyAny>> {
    match value {
        shared::Value::Null => Ok(py.None().into_bound(py)),
        shared::Value::Bool(flag) => flag.into_bound_py_any(py),
        shared::Value::Int(number) => number.into_bound_py_any(py),
        shared::Value::Str(text) => text.into_bound_py_any(py),
        shared::Value::List(items) => items
            .into_iter()
            .map(|item| to_python(py, item))
            .collect::<PyResult<Vec<_>>>()?
            .into_bound_py_any(py),
        shared::Value::Map(entries) => {
            let dict = PyDict::new(py);
            for (key, value) in entries {
                dict.set_item(key, to_python(py, value)?)?;
            }
            Ok(dict.into_any())
        }
    }
}

fn seconds(value: &Bound<'_, PyAny>) -> PyResult<f64> {
    match value.extract::<f64>() {
        Err(err) if err.is_instance_of::<PyOverflowError>(value.py()) => {
            Ok(if value.lt(0)? { f64::MIN } else { f64::MAX })
        }
        other => other,
    }
}

/// What QuickJS runs a script under; each argument left out keeps its default.
#[pyclass(module = "proxy_watch", frozen, eq)]
#[derive(PartialEq)]
pub struct PacPolicy(proxy_watch::pac::PacPolicy);

#[pymethods]
impl PacPolicy {
    fn __repr__(&self) -> String {
        format!("<{:?}>", self.0)
    }

    #[new]
    #[pyo3(signature = (
        *,
        my_ip_address = None,
        resolve_dns = None,
        allow_internal_addresses = None,
        utc_offset_seconds = None,
        timeout = None,
    ))]
    fn new(
        py: Python<'_>,
        my_ip_address: Option<String>,
        resolve_dns: Option<bool>,
        allow_internal_addresses: Option<bool>,
        utc_offset_seconds: Option<i32>,
        timeout: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let timeout_ms = match timeout.as_ref().map(seconds).transpose()? {
            None => None,
            Some(seconds) if seconds.is_finite() && seconds > 0.0 => {
                let ms = (seconds * 1000.0).ceil();
                if ms > shared::MAX_TIMEOUT.as_millis() as f64 {
                    return Err(error(
                        py,
                        Failure::new(
                            FailureCode::InvalidArgValue,
                            format!(
                                "timeout {} is more than {} seconds",
                                shared::shown_number(seconds),
                                shared::MAX_TIMEOUT.as_secs()
                            ),
                        ),
                    ));
                }
                Some(ms as u64)
            }
            Some(seconds) => {
                return Err(error(
                    py,
                    Failure::new(
                        FailureCode::InvalidArgValue,
                        format!(
                            "timeout {} is not a positive number of seconds",
                            shared::shown_number(seconds)
                        ),
                    ),
                ));
            }
        };
        shared::policy(&shared::PolicyOptions {
            my_ip_address,
            resolve_dns,
            allow_internal_addresses,
            utc_offset_seconds,
            timeout_ms,
        })
        .map(Self)
        .map_err(|failure| error(py, failure))
    }
}

#[pyclass(module = "proxy_watch", frozen, get_all, eq, hash)]
#[derive(PartialEq, Eq, Hash)]
pub struct Diagnostics {
    /// Whether the OS had proxy settings to read.
    os_readable: bool,
    /// The sources that produced a configuration, highest precedence first.
    sources: Vec<String>,
    /// Sources that could not be read and were left out.
    unreadable: Vec<String>,
    /// Values the stores held but the snapshot dropped (settings that silently stopped
    /// applying): from every source, from the settings beside the one in effect,
    /// and values no setting can carry, such as a KDE `ProxyType` KDE does not know.
    rejected: Vec<Rejected>,
}

/// One value a store held that a snapshot dropped.
#[pyclass(module = "proxy_watch", frozen, get_all, eq, hash)]
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Rejected {
    kind: String,
    /// What the value was read as.
    source: String,
    /// The variable or key, such as `https_proxy`; `None` for `proxy-server` and
    /// `bypass-list`.
    key: Option<String>,
    value: String,
}

impl From<shared::Rejected> for Rejected {
    fn from(rejected: shared::Rejected) -> Self {
        Self {
            kind: rejected.kind,
            source: rejected.source,
            key: rejected.key,
            value: rejected.value,
        }
    }
}

#[pymethods]
impl Rejected {
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "Rejected(kind={}, source={}, key={}, value={})",
            repr(py, &self.kind)?,
            repr(py, &self.source)?,
            repr(py, &self.key)?,
            repr(py, &self.value)?
        ))
    }
}

#[pyclass(module = "proxy_watch", frozen, get_all, eq)]
#[derive(PartialEq)]
pub struct Health {
    /// Stores whose change notification could not be set up or was lost. A change there
    /// arrives only by `poll_interval`. Entries are added, not removed.
    degraded: Vec<String>,
    /// At least one OS change notification is live. Once `False`, it stays `False`.
    has_live_notifications: bool,
    /// `poll_interval` in seconds as given to `watch()`, before it is raised to 0.2; `None`
    /// without one.
    poll_interval: Option<f64>,
}

#[pymethods]
impl Health {
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "Health(degraded={}, has_live_notifications={}, poll_interval={})",
            repr(py, &self.degraded)?,
            repr(py, self.has_live_notifications)?,
            repr(py, self.poll_interval)?
        ))
    }
}

#[pymethods]
impl Diagnostics {
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "Diagnostics(os_readable={}, sources={}, unreadable={}, rejected={})",
            repr(py, self.os_readable)?,
            repr(py, &self.sources)?,
            repr(py, &self.unreadable)?,
            repr(py, self.rejected.clone())?
        ))
    }
}

#[pyclass(module = "proxy_watch", frozen)]
pub struct Snapshot {
    config: ProxyConfig,
    os_readable: bool,
}

#[pymethods]
impl Snapshot {
    fn __repr__(&self) -> String {
        format!(
            "<Snapshot os_readable={} {:?}>",
            if self.os_readable { "True" } else { "False" },
            self.config
        )
    }

    /// The route for `url`. `pac` names who runs a PAC configuration: `"none"` (the
    /// default), `"native"`, `"quickjs"` or `"auto"`, with `script`, `wpad`, `policy` and
    /// `bypass` as the stub file describes. The GIL is released while an engine downloads or
    /// runs a script. A URL with no host (`mailto:`, `file:`, `data:`) is `["direct"]` under
    /// every choice.
    #[pyo3(signature = (url, *, pac = None, script = None, wpad = false, policy = None, bypass = None))]
    #[allow(clippy::too_many_arguments)]
    fn route(
        &self,
        py: Python<'_>,
        url: &str,
        pac: Option<&str>,
        script: Option<String>,
        wpad: bool,
        policy: Option<PyRef<'_, PacPolicy>>,
        bypass: Option<&str>,
    ) -> PyResult<Route> {
        let policy = policy.map_or_else(proxy_watch::pac::PacPolicy::new, |policy| policy.0);
        shared::pac(pac)
            .and_then(|pac| shared::RouteOptions::new(pac, script, wpad, policy))
            .and_then(|options| match bypass {
                Some(bypass) => options.with_bypass(bypass),
                None => Ok(options),
            })
            .and_then(|options| py.detach(|| shared::route(&self.config, url, &options)))
            .and_then(Route::try_from)
            .map_err(|failure| error(py, failure))
    }

    /// The whole configuration as plain dicts and lists, in the shape the stub file
    /// describes.
    fn to_dict<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        to_python(py, shared::describe(&self.config, self.os_readable))
    }

    fn diagnostics(&self) -> Diagnostics {
        Diagnostics {
            os_readable: self.os_readable,
            sources: self
                .config
                .sources
                .iter()
                .map(|record| shared::source_label(&record.source))
                .collect(),
            unreadable: self
                .config
                .unreadable
                .iter()
                .map(shared::source_label)
                .collect(),
            rejected: shared::rejected(&self.config)
                .into_iter()
                .map(Rejected::from)
                .collect(),
        }
    }
}

/// Read the OS settings and the environment once.
///
/// `env` is the mapping to read `*_proxy` from, `os.environ` when omitted. `precedence`
/// is `"before-system"` (the default), `"after-system"`, `"ignore"` or `"only"`, which
/// reads no OS settings: the configuration is `env`'s alone, or `auto_config`'s. With
/// `"only"` alone, and not beside `env`, `auto_config` is a PAC configuration of the
/// caller's: `{"url": ...}` (`http:`, `https:` or `file:`) or `{"script": ...}` (up to
/// 1 MiB), whose source is `caller`.
#[pyfunction]
#[pyo3(signature = (*, env = None, precedence = None, auto_config = None))]
fn read(
    py: Python<'_>,
    env: Option<Bound<'_, PyAny>>,
    precedence: Option<&str>,
    auto_config: Option<Bound<'_, PyAny>>,
) -> PyResult<Snapshot> {
    let layering = layering(py, env, precedence, auto_config, false)?;
    let captured = captured(py)?;
    let (config, os_readable) = py
        .detach(|| layering.read(&captured))
        .map_err(|failure| error(py, failure))?;
    Ok(Snapshot {
        config,
        os_readable,
    })
}

type OnChange = Arc<Mutex<Option<Py<PyAny>>>>;

/// A running watch. Use it as a context manager, or call `close()`.
#[pyclass(module = "proxy_watch", frozen)]
pub struct Watcher {
    watch: shared::Watch,
    layering: Arc<Layering>,
    on_change: OnChange,
    pid: u32,
}

impl Watcher {
    fn forked(&self) -> bool {
        self.pid != std::process::id()
    }

    fn unforked(&self, py: Python<'_>) -> PyResult<()> {
        if self.forked() {
            return Err(error(
                py,
                Failure::new(
                    FailureCode::Forked,
                    "the watcher belongs to the parent process",
                ),
            ));
        }
        Ok(())
    }

    fn take_on_change(&self, wait: bool) -> Option<Py<PyAny>> {
        if wait {
            self.on_change
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        } else {
            self.on_change.try_lock().ok()?.take()
        }
    }
}

#[pymethods]
impl Watcher {
    /// The latest configuration, layered with the environment captured at the start. After
    /// `close()` it raises with `code` `ERR_WATCHER_CLOSED`, after the watch stops on its own
    /// with `ERR_PROXY_WATCH`, and in a child of `fork` with `ERR_FORKED`.
    fn current(&self, py: Python<'_>) -> PyResult<Snapshot> {
        self.unforked(py)?;
        let config = self.watch.current().map_err(|failure| error(py, failure))?;
        Ok(Snapshot {
            config: self.layering.apply(config),
            os_readable: self.watch.os_readable(),
        })
    }

    /// Raises as `current()` does.
    fn health(&self, py: Python<'_>) -> PyResult<Health> {
        self.unforked(py)?;
        let health = self.watch.health().map_err(|failure| error(py, failure))?;
        Ok(Health {
            degraded: health.degraded,
            has_live_notifications: health.has_live_notifications,
            poll_interval: health.poll_interval.map(|interval| interval.as_secs_f64()),
        })
    }

    /// Stop watching and wait for the watch thread. Safe to call more than once, and from
    /// `on_change`.
    fn close(&self, py: Python<'_>) {
        let forked = self.forked();
        drop(self.take_on_change(!forked));
        if !forked {
            py.detach(|| self.watch.close());
        }
    }

    fn __repr__(&self) -> String {
        let state = if self.forked() {
            "forked"
        } else if self.watch.is_closed() {
            "closed"
        } else {
            "open"
        };
        format!("<Watcher {state}>")
    }

    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        if let Ok(on_change) = self.on_change.try_lock()
            && let Some(on_change) = on_change.as_ref()
        {
            visit.call(on_change)?;
        }
        Ok(())
    }

    fn __clear__(&self) {
        drop(self.take_on_change(false));
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (*_exc))]
    fn __exit__(&self, py: Python<'_>, _exc: &Bound<'_, pyo3::types::PyTuple>) {
        self.close(py);
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        if !self.forked() {
            self.watch.close_in_background();
        }
        drop(self.take_on_change(false));
    }
}

/// Watch the OS settings, calling `on_change(err, snapshot)` after each change on a thread
/// of the watcher's own. A watch that stops on its own calls it a last time with
/// `ERR_PROXY_WATCH`.
///
/// `env` and `precedence` are as for `read()`, captured once; `"only"` raises with `code`
/// `ERR_INVALID_ARG_VALUE`, as it reads nothing to watch. `poll_interval` (seconds)
/// also re-reads on that interval. Without it, where the OS gives no change notification, a
/// watch fails to start (iOS, Android below API 26 or where in-memory code loading is
/// refused) or starts and keeps the first settings it reads (a Flatpak or Snap sandbox, a
/// Linux process that cannot open the D-Bus session bus). On GNOME the
/// interval helps that process only while its `XDG_RUNTIME_DIR` is the desktop session's:
/// with another one, or none, dconf keeps answering with the values the process first
/// read. Anything under 0.2, zero included, is raised to 0.2, and anything past the longest
/// wait the OS's timer takes is that wait; `None` turns the timer off. A negative, infinite or NaN value raises
/// `InvalidArgValueError`, a `ValueError`, and an `on_change` that is not callable `TypeError`.
/// `on_change` can run before this returns.
#[pyfunction]
#[pyo3(signature = (on_change, *, env = None, precedence = None, poll_interval = None))]
fn watch(
    py: Python<'_>,
    on_change: Py<PyAny>,
    env: Option<Bound<'_, PyAny>>,
    precedence: Option<&str>,
    poll_interval: Option<Bound<'_, PyAny>>,
) -> PyResult<Watcher> {
    if !on_change.bind(py).is_callable() {
        return Err(PyTypeError::new_err("on_change must be callable"));
    }
    let layering = Arc::new(layering(py, env, precedence, None, true)?);
    let poll_interval = poll_interval
        .as_ref()
        .map(seconds)
        .transpose()?
        .map(|seconds| {
            (seconds.is_finite() && seconds >= 0.0)
                .then(|| Duration::try_from_secs_f64(seconds).unwrap_or(Duration::MAX))
                .ok_or_else(|| {
                    let shown = shared::shown_number(seconds);
                    error(
                        py,
                        Failure::new(
                            FailureCode::InvalidArgValue,
                            format!("poll_interval {shown} is not a finite number of 0 or more"),
                        ),
                    )
                })
        })
        .transpose()?;
    let delivered = Arc::clone(&layering);
    let on_change: OnChange = Arc::new(Mutex::new(Some(on_change)));
    let lent = Arc::clone(&on_change);
    let deliver = move |value: Result<ProxyConfig, Failure>| {
        if FINALIZING.load(Ordering::SeqCst) {
            return false;
        }
        Python::try_attach(|py| {
            if FINALIZING.load(Ordering::SeqCst) {
                return false;
            }
            let Some(on_change) = lent
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .map(|on_change| on_change.clone_ref(py))
            else {
                return false;
            };
            let args = match value {
                Ok(config) => Snapshot {
                    config: delivered.apply(config),
                    os_readable: true,
                }
                .into_pyobject(py)
                .map(|snapshot| (py.None(), snapshot.into_any().unbind())),
                Err(failure) => Ok((error(py, failure).into_value(py).into_any(), py.None())),
            };
            if let Err(raised) = args.and_then(|args| on_change.call1(py, args)) {
                raised.write_unraisable(py, Some(on_change.bind(py)));
            }
            true
        })
        .unwrap_or(false)
    };
    let captured = captured(py)?;
    let watch = py
        .detach(|| shared::Watch::start(poll_interval, &captured, "proxy-watch-python", deliver))
        .map_err(|failure| error(py, failure))?;
    Ok(Watcher {
        watch,
        layering,
        on_change,
        pid: std::process::id(),
    })
}

#[pyfunction]
fn _finalizing() {
    FINALIZING.store(true, Ordering::SeqCst);
}

#[pymodule(name = "proxy_watch")]
fn proxy_watch_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add("ProxyWatchError", py.get_type::<ProxyWatchError>())?;
    m.add("InvalidArgValueError", invalid_arg_value_error(py)?)?;
    m.add_class::<Route>()?;
    m.add_class::<PacPolicy>()?;
    m.add_class::<Diagnostics>()?;
    m.add_class::<Rejected>()?;
    m.add_class::<Health>()?;
    m.add_class::<Snapshot>()?;
    m.add_class::<Watcher>()?;
    m.add_function(wrap_pyfunction!(read, m)?)?;
    m.add_function(wrap_pyfunction!(watch, m)?)?;
    let finalizing = wrap_pyfunction!(_finalizing, m)?;
    py.import("atexit")?
        .call_method1("register", (finalizing,))?;
    Ok(())
}
