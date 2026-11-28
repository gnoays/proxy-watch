use std::cell::Cell;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use napi::bindgen_prelude::{
    AsyncTask, ClassInstance, Either, FnArgs, FromNapiValue, Function, JsObjectValue, JsValue,
    Null, Object, ToNapiValue, Undefined, Unknown, ValidateNapiValue,
};
use napi::bindgen_prelude::{TypeName, ValueType};
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi::{Env, Task, sys};
use napi_derive::napi;
use proxy_watch::{CapturedEnv, ProxyConfig};
use proxy_watch_shared::{self as shared, Answer, Failure, FailureCode, Layering, ReadMode};

fn into_napi(failure: Failure) -> napi::Error<&'static str> {
    napi::Error::new(failure.code.as_str(), failure.message)
}

pub struct EnvVars(HashMap<String, String>);

fn to_string_tag(env: sys::napi_env, value: sys::napi_value) -> Option<String> {
    // SAFETY: `env` and `value` are the handles napi passed in, valid for this call; every
    // other handle is created here and lives in the current scope.
    unsafe {
        let property = |object: sys::napi_value, name: &std::ffi::CStr| {
            let mut out = std::ptr::null_mut();
            (sys::napi_get_named_property(env, object, name.as_ptr(), &mut out)
                == sys::Status::napi_ok)
                .then_some(out)
        };
        let mut global = std::ptr::null_mut();
        if sys::napi_get_global(env, &mut global) != sys::Status::napi_ok {
            return None;
        }
        let to_string = property(
            property(property(global, c"Object")?, c"prototype")?,
            c"toString",
        )?;
        let mut tag = std::ptr::null_mut();
        if sys::napi_call_function(env, value, to_string, 0, std::ptr::null(), &mut tag)
            != sys::Status::napi_ok
        {
            return None;
        }
        String::from_napi_value(env, tag).ok()
    }
}

impl TypeName for EnvVars {
    fn type_name() -> &'static str {
        "Record<string, string>"
    }

    fn value_type() -> ValueType {
        ValueType::Object
    }
}

impl FromNapiValue for EnvVars {
    unsafe fn from_napi_value(env: sys::napi_env, value: sys::napi_value) -> napi::Result<Self> {
        let mut kind = 0;
        let mut array = false;
        // SAFETY: `env` and `value` are the handles napi passed in, valid for this call.
        let checked = unsafe {
            sys::napi_typeof(env, value, &mut kind) == sys::Status::napi_ok
                && sys::napi_is_array(env, value, &mut array) == sys::Status::napi_ok
        };
        if !checked
            || kind != sys::ValueType::napi_object
            || array
            || to_string_tag(env, value).as_deref() != Some("[object Object]")
        {
            return Err(napi::Error::new(
                napi::Status::ObjectExpected,
                "env must be an object of variable names to values",
            ));
        }
        // SAFETY: as above.
        unsafe { HashMap::from_napi_value(env, value) }.map(Self)
    }
}

impl ToNapiValue for EnvVars {
    unsafe fn to_napi_value(env: sys::napi_env, value: Self) -> napi::Result<sys::napi_value> {
        // SAFETY: `env` is the live environment napi hands every conversion.
        unsafe { HashMap::to_napi_value(env, value.0) }
    }
}

fn process_env(env: &Env) -> napi::Result<EnvVars, &'static str> {
    let raw = env.raw();
    // SAFETY: `raw` is the live environment of this call; every handle is created here and
    // lives in the current scope.
    let vars = unsafe {
        let property = |object: sys::napi_value, name: &std::ffi::CStr| {
            let mut out = std::ptr::null_mut();
            (sys::napi_get_named_property(raw, object, name.as_ptr(), &mut out)
                == sys::Status::napi_ok)
                .then_some(out)
        };
        let mut global = std::ptr::null_mut();
        (sys::napi_get_global(raw, &mut global) == sys::Status::napi_ok)
            .then_some(global)
            .and_then(|global| property(global, c"process"))
            .and_then(|process| property(process, c"env"))
    };
    let unreadable = |reason: String| napi::Error::new(FailureCode::ProxyWatch.as_str(), reason);
    let vars = vars.ok_or_else(|| unreadable("process.env could not be read".to_owned()))?;
    // SAFETY: `vars` is a handle of this call's environment.
    unsafe { EnvVars::from_napi_value(raw, vars) }.map_err(|error| {
        unreadable(match error.status {
            napi::Status::ObjectExpected => {
                "process.env is not an object of variable names to values".to_owned()
            }
            _ => format!("process.env: {}", error.reason),
        })
    })
}

fn layering(
    env: &Env,
    vars: Option<EnvVars>,
    mode: ReadMode,
) -> napi::Result<Layering, &'static str> {
    let vars = match vars {
        Some(vars) => Some(vars.0),
        None if mode.needs_env() => Some(process_env(env)?.0),
        None => None,
    };
    mode.layering(vars).map_err(into_napi)
}

fn read_mode(
    vars: &Option<EnvVars>,
    precedence: Option<&str>,
    auto_config: Option<AutoConfig>,
) -> napi::Result<ReadMode, &'static str> {
    ReadMode::new(precedence, self::auto_config(auto_config)?, vars.is_some()).map_err(into_napi)
}

#[napi(object)]
pub struct RouteOptions {
    pub pac: Option<String>,
    pub script: Option<String>,
    pub wpad: Option<bool>,
    pub policy: Option<PacPolicy>,
    pub bypass: Option<String>,
}

#[napi(object)]
pub struct PacPolicy {
    pub my_ip_address: Option<String>,
    pub resolve_dns: Option<bool>,
    pub allow_internal_addresses: Option<bool>,
    pub utc_offset_seconds: Option<f64>,
    pub timeout_ms: Option<f64>,
}

fn whole<T: TryFrom<i64>>(value: f64) -> Option<T> {
    let whole = value.trunc();
    (whole.is_finite() && whole.abs() < 2f64.powi(53))
        .then(|| T::try_from(whole as i64).ok())
        .flatten()
}

fn policy_options(policy: PacPolicy) -> Result<shared::PolicyOptions, Failure> {
    let invalid = |message: String| Failure::new(FailureCode::InvalidArgValue, message);
    let utc_offset_seconds = policy
        .utc_offset_seconds
        .map(|seconds| {
            whole::<i32>(seconds)
                .filter(|whole| whole.unsigned_abs() < 86_400)
                .ok_or_else(|| {
                    let shown = shared::shown_number(seconds);
                    invalid(format!("a UTC offset of {shown} s is not within a day"))
                })
        })
        .transpose()?;
    let max = shared::MAX_TIMEOUT.as_millis();
    let timeout_ms = policy
        .timeout_ms
        .map(|ms| {
            whole::<u64>(ms)
                .filter(|&whole| whole >= 1 && u128::from(whole) <= max)
                .ok_or_else(|| {
                    let shown = shared::shown_number(ms);
                    invalid(format!(
                        "a timeout of {shown} ms is not between 1 ms and {max} ms"
                    ))
                })
        })
        .transpose()?;
    Ok(shared::PolicyOptions {
        my_ip_address: policy.my_ip_address,
        resolve_dns: policy.resolve_dns,
        allow_internal_addresses: policy.allow_internal_addresses,
        utc_offset_seconds,
        timeout_ms,
    })
}

fn route_options(options: Option<RouteOptions>) -> Result<shared::RouteOptions, Failure> {
    let Some(options) = options else {
        return Ok(shared::RouteOptions::none());
    };
    let policy = options.policy.map(policy_options).transpose()?;
    let route = shared::RouteOptions::new(
        shared::pac(options.pac.as_deref())?,
        options.script,
        options.wpad.unwrap_or(false),
        shared::policy(&policy.unwrap_or_default())?,
    )?;
    match options.bypass {
        Some(bypass) => route.with_bypass(&bypass),
        None => Ok(route),
    }
}

#[napi(object)]
pub struct ReadOptions {
    pub env: Option<EnvVars>,
    pub precedence: Option<String>,
    pub auto_config: Option<AutoConfig>,
}

#[napi(object)]
pub struct AutoConfig {
    pub url: Option<String>,
    pub script: Option<String>,
}

fn auto_config(
    given: Option<AutoConfig>,
) -> napi::Result<Option<shared::AutoConfig>, &'static str> {
    match given {
        None => Ok(None),
        Some(AutoConfig {
            url: Some(url),
            script: None,
        }) => Ok(Some(shared::AutoConfig::Url(url))),
        Some(AutoConfig {
            url: None,
            script: Some(script),
        }) => Ok(Some(shared::AutoConfig::Script(script))),
        Some(_) => Err(napi::Error::new(
            FailureCode::InvalidArgValue.as_str(),
            "autoConfig takes exactly one of url and script".to_owned(),
        )),
    }
}

#[napi(object)]
pub struct JsRoute {
    pub kind: String,
    pub steps: Option<Vec<String>>,
    pub pac_url: Option<String>,
    pub script: Option<String>,
    pub engine: String,
}

impl TryFrom<Answer> for JsRoute {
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
            kind: kind.to_owned(),
            steps,
            pac_url,
            script,
            engine: engine.to_owned(),
        })
    }
}

#[napi(object)]
pub struct Diagnostics {
    pub os_readable: bool,
    pub sources: Vec<String>,
    pub unreadable: Vec<String>,
    pub rejected: Vec<Rejected>,
}

#[napi(object)]
pub struct Rejected {
    pub kind: String,
    pub source: String,
    pub key: Either<String, Null>,
    pub value: String,
}

impl From<shared::Rejected> for Rejected {
    fn from(rejected: shared::Rejected) -> Self {
        let shared::Rejected {
            kind,
            source,
            key,
            value,
        } = rejected;
        Self {
            kind,
            source,
            key: key.map_or(Either::B(Null), Either::A),
            value,
        }
    }
}

#[napi(object)]
pub struct Health {
    pub degraded: Vec<String>,
    pub has_live_notifications: bool,
    pub poll_interval_ms: Either<f64, Null>,
}

#[napi]
pub struct Snapshot {
    config: ProxyConfig,
    os_readable: bool,
}

#[napi]
impl Snapshot {
    #[napi]
    pub fn route(
        &self,
        url: String,
        options: Option<RouteOptions>,
    ) -> napi::Result<JsRoute, &'static str> {
        route_options(options)
            .and_then(|options| shared::route(&self.config, &url, &options))
            .and_then(JsRoute::try_from)
            .map_err(into_napi)
    }

    #[napi]
    pub fn route_async(
        &self,
        url: String,
        options: Option<RouteOptions>,
    ) -> napi::Result<AsyncTask<RouteTask>, &'static str> {
        let options = route_options(options).map_err(into_napi)?;
        Ok(AsyncTask::new(RouteTask {
            config: self.config.clone(),
            url,
            options,
        }))
    }

    #[napi(js_name = "toString")]
    pub fn describe(&self) -> String {
        format!(
            "Snapshot {{ osReadable: {}, config: {:?} }}",
            self.os_readable, self.config
        )
    }

    #[napi(js_name = "toJSON")]
    pub fn to_json(&self) -> Json {
        Json(shared::describe(&self.config, self.os_readable))
    }

    #[napi]
    pub fn diagnostics(&self) -> Diagnostics {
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

pub struct RouteTask {
    config: ProxyConfig,
    url: String,
    options: shared::RouteOptions,
}

impl Task for RouteTask {
    type Output = Result<Answer, Failure>;
    type JsValue = JsRoute;

    fn compute(&mut self) -> napi::Result<Self::Output> {
        Ok(shared::route(&self.config, &self.url, &self.options))
    }

    fn resolve(&mut self, env: Env, output: Self::Output) -> napi::Result<JsRoute> {
        output
            .and_then(JsRoute::try_from)
            .map_err(|failure| reject(env, failure))
    }
}

fn reject(env: Env, failure: Failure) -> napi::Error {
    // SAFETY: `env` is the live environment of the thread this runs on.
    let error = unsafe {
        ToNapiValue::to_napi_value(env.raw(), into_napi(failure))
            .and_then(|raw| Unknown::from_napi_value(env.raw(), raw))
    };
    match error {
        Ok(error) => napi::Error::from(error),
        Err(error) => error,
    }
}

pub struct Read {
    layering: Layering,
    env: CapturedEnv,
}

impl Task for Read {
    type Output = Result<Snapshot, Failure>;
    type JsValue = Snapshot;

    fn compute(&mut self) -> napi::Result<Self::Output> {
        Ok(self
            .layering
            .read(&self.env)
            .map(|(config, os_readable)| Snapshot {
                config,
                os_readable,
            }))
    }

    fn resolve(&mut self, env: Env, output: Self::Output) -> napi::Result<Snapshot> {
        output.map_err(|failure| reject(env, failure))
    }
}

fn read_options(env: &Env, options: Option<ReadOptions>) -> napi::Result<Layering, &'static str> {
    let options = options.unwrap_or(ReadOptions {
        env: None,
        precedence: None,
        auto_config: None,
    });
    let mode = read_mode(
        &options.env,
        options.precedence.as_deref(),
        options.auto_config,
    )?;
    layering(env, options.env, mode)
}

#[napi(ts_return_type = "Promise<Snapshot>")]
pub fn read(env: Env, options: Option<ReadOptions>) -> napi::Result<AsyncTask<Read>, &'static str> {
    Ok(AsyncTask::new(Read {
        layering: read_options(&env, options)?,
        env: CapturedEnv::capture(),
    }))
}

#[napi]
pub fn read_sync(env: Env, options: Option<ReadOptions>) -> napi::Result<Snapshot, &'static str> {
    let layering = read_options(&env, options)?;
    let (config, os_readable) = layering.read(&CapturedEnv::capture()).map_err(into_napi)?;
    Ok(Snapshot {
        config,
        os_readable,
    })
}

#[napi(object)]
pub struct WatchOptions {
    pub env: Option<EnvVars>,
    pub precedence: Option<String>,
    pub auto_config: Option<AutoConfig>,
    pub poll_interval_ms: Option<f64>,
}

pub struct Code(String);

impl AsRef<str> for Code {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<napi::Status> for Code {
    fn from(status: napi::Status) -> Self {
        Self(status.to_string())
    }
}

type OnChange = ThreadsafeFunction<Snapshot, Undefined, Snapshot, Code, true, true>;

type UserArgs = FnArgs<(Unknown<'static>, Either<Unknown<'static>, Undefined>)>;
type UserOnChange<'f> = Function<'f, UserArgs, Unknown<'static>>;

fn gated(
    env: &Env,
    on_change: &UserOnChange<'_>,
    open: Arc<AtomicBool>,
) -> napi::Result<OnChange, &'static str> {
    // SAFETY: both handles belong to this call's environment.
    unsafe { <UserOnChange<'_> as ValidateNapiValue>::validate(env.raw(), on_change.raw()) }
        .map_err(|error| napi::Error::new("ERR_INVALID_ARG_TYPE", error.reason))?;
    gate(env, on_change, open)
        .map_err(|error| napi::Error::new(FailureCode::ProxyWatch.as_str(), error.reason))
}

fn gate(env: &Env, on_change: &UserOnChange<'_>, open: Arc<AtomicBool>) -> napi::Result<OnChange> {
    let on_change = on_change.create_ref()?;
    let gate =
        env.create_function_from_closure::<Snapshot, Undefined, _>("onChange", move |ctx| {
            if !open.load(Ordering::SeqCst) {
                return Ok(());
            }
            let first = ctx.get::<Unknown<'static>>(0)?;
            let second = if ctx.length() > 1 {
                Either::A(ctx.get::<Unknown<'static>>(1)?)
            } else {
                Either::B(())
            };
            on_change
                .borrow_back(ctx.env)?
                .call(FnArgs::from((first, second)))
                .map(drop)
        })?;
    gate.build_threadsafe_function::<Snapshot>()
        .error_status::<Code>()
        .callee_handled::<true>()
        .weak::<true>()
        .build()
}

pub struct Json(shared::Value);

impl ToNapiValue for Json {
    unsafe fn to_napi_value(
        env: sys::napi_env,
        Json(value): Self,
    ) -> napi::Result<sys::napi_value> {
        // SAFETY: `env` is the live environment napi hands every conversion.
        unsafe {
            match value {
                shared::Value::Null => Null::to_napi_value(env, Null),
                shared::Value::Bool(flag) => bool::to_napi_value(env, flag),
                shared::Value::Int(number) => i64::to_napi_value(env, number),
                shared::Value::Str(text) => String::to_napi_value(env, text),
                shared::Value::List(items) => {
                    Vec::to_napi_value(env, items.into_iter().map(Json).collect())
                }
                shared::Value::Map(entries) => {
                    let mut object = Object::new(&Env::from(env))?;
                    for (key, value) in entries {
                        object.set(camel_case(&key), Json(value))?;
                    }
                    Object::to_napi_value(env, object)
                }
            }
        }
    }
}

fn camel_case(key: &str) -> String {
    let mut parts = key.split('_');
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let mut chars = part.chars();
        out.extend(chars.next().map(|first| first.to_ascii_uppercase()));
        out.push_str(chars.as_str());
    }
    out
}

#[napi]
pub struct Watcher {
    watch: shared::Watch,
    layering: Arc<Layering>,
    open: Arc<AtomicBool>,
    hook: Cell<*mut shared::Watch>,
}

#[napi]
impl Watcher {
    #[napi]
    pub fn current(&self) -> napi::Result<Snapshot, &'static str> {
        let config = self.watch.current().map_err(into_napi)?;
        Ok(Snapshot {
            config: self.layering.apply(config),
            os_readable: self.watch.os_readable(),
        })
    }

    #[napi]
    pub fn health(&self) -> napi::Result<Health, &'static str> {
        let health = self.watch.health().map_err(into_napi)?;
        Ok(Health {
            degraded: health.degraded,
            has_live_notifications: health.has_live_notifications,
            poll_interval_ms: health.poll_interval.map_or(Either::B(Null), |interval| {
                Either::A(interval.as_secs_f64() * 1000.0)
            }),
        })
    }

    #[napi]
    pub fn close(&self, env: Env) {
        self.open.store(false, Ordering::SeqCst);
        self.watch.close();
        let hook = self.hook.replace(std::ptr::null_mut());
        if hook.is_null() {
            return;
        }
        // SAFETY: `env` is the environment `watcher` registered `hook` in, as this object
        // belongs to it, and JavaScript still runs, so the hook has not run.
        let status = unsafe {
            sys::napi_remove_env_cleanup_hook(env.raw(), Some(close_at_teardown), hook.cast())
        };
        if status == sys::Status::napi_ok {
            // SAFETY: the hook is gone, so nothing else takes `hook` back.
            drop(unsafe { Box::from_raw(hook) });
        }
    }

    #[napi(js_name = "toString")]
    pub fn describe(&self) -> String {
        let open = self.open.load(Ordering::SeqCst) && !self.watch.is_closed();
        format!("Watcher {{ open: {open} }}")
    }
}

#[napi(module_exports)]
pub fn install_inspect(exports: Object, env: Env) -> napi::Result<()> {
    shared::settle_time_zone();
    let custom = env
        .get_global()?
        .get_named_property::<Function<(), Unknown>>("Symbol")?
        .get_named_property::<Function<&str, Unknown>>("for")?
        .call("nodejs.util.inspect.custom")?;
    let snapshot = env.create_function_from_closure::<(), String, _>("inspect", |ctx| {
        Ok(ctx
            .this::<ClassInstance<Snapshot>>()
            .map_or_else(|_| "Snapshot {}".to_owned(), |this| this.describe()))
    })?;
    let watcher = env.create_function_from_closure::<(), String, _>("inspect", |ctx| {
        Ok(ctx
            .this::<ClassInstance<Watcher>>()
            .map_or_else(|_| "Watcher {}".to_owned(), |this| this.describe()))
    })?;
    for (class, inspect) in [("Snapshot", snapshot), ("Watcher", watcher)] {
        exports
            .get_named_property::<Function<(), Unknown>>(class)?
            .get_named_property::<Object>("prototype")?
            .set_property(custom, inspect)?;
    }
    Ok(())
}

fn watch_options(
    env: &Env,
    options: Option<WatchOptions>,
) -> napi::Result<(Arc<Layering>, Option<Duration>), &'static str> {
    let options = options.unwrap_or(WatchOptions {
        env: None,
        precedence: None,
        auto_config: None,
        poll_interval_ms: None,
    });
    let mode = read_mode(
        &options.env,
        options.precedence.as_deref(),
        options.auto_config,
    )?;
    mode.watchable().map_err(into_napi)?;
    let layering = Arc::new(layering(env, options.env, mode)?);
    let poll_interval = options
        .poll_interval_ms
        .map(|ms| {
            (ms.is_finite() && ms >= 0.0)
                .then(|| Duration::try_from_secs_f64(ms / 1000.0).unwrap_or(Duration::MAX))
                .ok_or_else(|| {
                    let shown = shared::shown_number(ms);
                    napi::Error::new(
                        FailureCode::InvalidArgValue.as_str(),
                        format!("pollIntervalMs {shown} is not a finite number of 0 or more"),
                    )
                })
        })
        .transpose()?;
    Ok((layering, poll_interval))
}

fn start(
    on_change: OnChange,
    layering: &Arc<Layering>,
    poll_interval: Option<Duration>,
    env: &CapturedEnv,
) -> Result<shared::Watch, Failure> {
    let delivered = Arc::clone(layering);
    shared::Watch::start(poll_interval, env, "proxy-watch-node", move |value| {
        let value = value
            .map(|config| Snapshot {
                config: delivered.apply(config),
                os_readable: true,
            })
            .map_err(|failure| {
                napi::Error::new(Code(failure.code.as_str().to_owned()), failure.message)
            });
        on_change.call(value, ThreadsafeFunctionCallMode::NonBlocking) != napi::Status::Closing
    })
}

fn watcher(
    env: &Env,
    watch: shared::Watch,
    layering: Arc<Layering>,
    open: Arc<AtomicBool>,
) -> Result<Watcher, Failure> {
    let hook = Box::into_raw(Box::new(watch.clone()));
    // SAFETY: `env` is the live environment of this thread, and `hook` is a `Box` that
    // `close_at_teardown` or `Watcher::close` takes back exactly once.
    let status =
        unsafe { sys::napi_add_env_cleanup_hook(env.raw(), Some(close_at_teardown), hook.cast()) };
    if status != sys::Status::napi_ok {
        // SAFETY: napi did not take `hook`, so it is still this function's.
        drop(unsafe { Box::from_raw(hook) });
        watch.close_in_background();
        return Err(Failure::new(
            FailureCode::ProxyWatch,
            format!("registering the watch's cleanup hook failed with napi status {status}"),
        ));
    }
    Ok(Watcher {
        watch,
        layering,
        open,
        hook: Cell::new(hook),
    })
}

unsafe extern "C" fn close_at_teardown(hook: *mut std::ffi::c_void) {
    // SAFETY: `hook` is the `Box` `watcher` registered, and napi calls this only for a hook
    // `Watcher::close` has not removed.
    let watch = unsafe { Box::from_raw(hook.cast::<shared::Watch>()) };
    watch.close();
}

pub struct Started(Option<shared::Watch>);

impl Drop for Started {
    fn drop(&mut self) {
        if let Some(watch) = self.0.take() {
            watch.close_in_background();
        }
    }
}

pub struct StartWatch {
    on_change: Option<OnChange>,
    open: Arc<AtomicBool>,
    layering: Arc<Layering>,
    poll_interval: Option<Duration>,
    env: CapturedEnv,
}

impl Task for StartWatch {
    type Output = Result<Started, Failure>;
    type JsValue = Watcher;

    fn compute(&mut self) -> napi::Result<Self::Output> {
        let Some(on_change) = self.on_change.take() else {
            return Ok(Err(Failure::new(
                FailureCode::ProxyWatch,
                "the watch already started",
            )));
        };
        Ok(
            start(on_change, &self.layering, self.poll_interval, &self.env)
                .map(|watch| Started(Some(watch))),
        )
    }

    fn resolve(&mut self, env: Env, output: Self::Output) -> napi::Result<Watcher> {
        output
            .and_then(|mut started| {
                let watch = started.0.take().expect("a started watch resolves once");
                watcher(
                    &env,
                    watch,
                    Arc::clone(&self.layering),
                    Arc::clone(&self.open),
                )
            })
            .map_err(|failure| reject(env, failure))
    }
}

#[napi(
    ts_args_type = "onChange: (err: Error | null, snapshot?: Snapshot) => void, options?: WatchOptions",
    ts_return_type = "Promise<Watcher>"
)]
pub fn watch(
    env: Env,
    on_change: UserOnChange<'_>,
    options: Option<WatchOptions>,
) -> napi::Result<AsyncTask<StartWatch>, &'static str> {
    let (layering, poll_interval) = watch_options(&env, options)?;
    let open = Arc::new(AtomicBool::new(true));
    let on_change = gated(&env, &on_change, Arc::clone(&open))?;
    Ok(AsyncTask::new(StartWatch {
        on_change: Some(on_change),
        open,
        layering,
        poll_interval,
        env: CapturedEnv::capture(),
    }))
}

#[napi(
    ts_args_type = "onChange: (err: Error | null, snapshot?: Snapshot) => void, options?: WatchOptions"
)]
pub fn watch_sync(
    env: Env,
    on_change: UserOnChange<'_>,
    options: Option<WatchOptions>,
) -> napi::Result<Watcher, &'static str> {
    let (layering, poll_interval) = watch_options(&env, options)?;
    let open = Arc::new(AtomicBool::new(true));
    let on_change = gated(&env, &on_change, Arc::clone(&open))?;
    start(on_change, &layering, poll_interval, &CapturedEnv::capture())
        .and_then(|watch| watcher(&env, watch, layering, open))
        .map_err(into_napi)
}
