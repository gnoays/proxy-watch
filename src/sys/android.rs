use std::ffi::c_void;
use std::sync::OnceLock;

use jni::objects::{JObject, JObjectArray, JString};
use jni::refs::Global;
use jni::strings::JNIStr;
use jni::{Env, JValue, JavaVM, jni_sig, jni_str};

#[cfg(feature = "pac-android-native")]
use super::proxy_info::SelectedProxy;
use super::proxy_info::{ProxyInfo, record_from_proxy_info};
use crate::config::ProxyConfig;
use crate::error::Error;
use crate::watch::WatchOptions;

mod receiver;

pub(crate) use receiver::Watch;

pub(crate) fn read_config(_options: &WatchOptions) -> Result<ProxyConfig, Error> {
    let info = read_proxy_info()?;
    let record = record_from_proxy_info(info.as_ref())?;
    Ok(ProxyConfig::from_records(vec![record]))
}

fn read_proxy_info() -> Result<Option<ProxyInfo>, Error> {
    with_framework(READING, read_in)
}

const READING: &str = "reading ConnectivityManager.getDefaultProxy() through JNI";

static HOST: OnceLock<Host> = OnceLock::new();

struct Host {
    vm: JavaVM,
    app: Global<JObject<'static>>,
}

const INITIALIZING: &str = "proxy_watch::android::init";

/// Hands the crate the process's `JavaVM` and a `Context`, from which it keeps the
/// application `Context` for the life of the process.
///
/// Once `init` has succeeded, the crate uses what it was given and ignores `ndk-context`.
/// A second call with the same `JavaVM` returns `Ok` and changes nothing, so a host whose
/// set-up code runs more than once needs no guard of its own.
///
/// # Errors
///
/// [`Error::Io`] when `vm` is null, when the thread cannot attach to `vm`, when `context`
/// has no application yet (`getApplicationContext()` is `null`), or when an earlier call
/// succeeded with a different `JavaVM`.
///
/// # Safety
///
/// `vm` is a valid `JavaVM*`, and `context` is a valid JNI reference (local or global) to
/// an `android.content.Context` (an `Activity`, a `Service` or the `Application`) alive for
/// the duration of the call. The crate only borrows `context`; the caller keeps ownership.
pub unsafe fn init(vm: *mut c_void, context: *mut c_void) -> Result<(), Error> {
    let raw = vm.cast::<jni::sys::JavaVM>();
    if let Some(host) = HOST.get() {
        return same_vm(host, raw);
    }
    // SAFETY: the caller passes a valid `JavaVM*`.
    let vm = unsafe { java_vm(INITIALIZING, raw) }?;
    let app = call_in(INITIALIZING, &vm, |env| {
        // SAFETY: the caller passes a valid reference to a `Context`, alive for this call; it
        // is only borrowed, and the wrapper does not delete it.
        let given = unsafe { JObject::from_raw(env, context.cast()) };
        let app = application_context(env, &given)?;
        if app.is_null() {
            return Err(jni::errors::Error::NullPtr(
                "getApplicationContext() result",
            ));
        }
        env.new_global_ref(app)
    })?;
    match HOST.set(Host { vm, app }) {
        Ok(()) => Ok(()),
        Err(_) => same_vm(HOST.get().expect("HOST is set"), raw),
    }
}

fn same_vm(host: &Host, raw: *mut jni::sys::JavaVM) -> Result<(), Error> {
    if host.vm.get_raw() == raw {
        Ok(())
    } else {
        Err(jni_error(
            INITIALIZING,
            "called again with a different JavaVM than the first call",
        ))
    }
}

/// # Safety
///
/// `raw` is null or a valid `JavaVM*`.
unsafe fn java_vm(what: &'static str, raw: *mut jni::sys::JavaVM) -> Result<JavaVM, Error> {
    if raw.is_null() {
        return Err(jni_error(what, "the JavaVM pointer is null"));
    }
    // SAFETY: `raw` is not null, and the caller passes a valid `JavaVM*`.
    let vm = unsafe { JavaVM::from_raw(raw) };
    if vm.get_raw() == raw {
        Ok(vm)
    } else {
        Err(jni_error(
            what,
            "the jni crate already holds a different JavaVM for this process",
        ))
    }
}

fn with_framework<T>(
    what: &'static str,
    body: impl FnOnce(&mut Env, &JObject) -> jni::errors::Result<T>,
) -> Result<T, Error> {
    if let Some(host) = HOST.get() {
        return call_in(what, &host.vm, |env| body(env, &host.app));
    }
    let context = std::panic::catch_unwind(ndk_context::android_context).map_err(|_| {
        jni_error(
            what,
            "the host app has neither called proxy_watch::android::init nor registered its \
             JavaVM and Context with ndk_context::initialize_android_context",
        )
    })?;
    // SAFETY: `ndk-context` holds a `JavaVM*` the host registered and does not release while
    // the app runs.
    let vm = unsafe { java_vm(what, context.vm().cast()) }?;
    call_in(what, &vm, |env| {
        // SAFETY: a global reference to the `Context` the host registered, valid for the
        // process; the wrapper does not delete it.
        let registered = unsafe { JObject::from_raw(env, context.context().cast()) };
        let app = application_context(env, &registered)?;
        let app = if app.is_null() { registered } else { app };
        body(env, &app)
    })
}

fn application_context<'local>(
    env: &mut Env<'local>,
    context: &JObject,
) -> jni::errors::Result<JObject<'local>> {
    env.call_method(
        context,
        jni_str!("getApplicationContext"),
        jni_sig!("()Landroid/content/Context;"),
        &[],
    )?
    .l()
}

fn call_in<T>(
    what: &'static str,
    vm: &JavaVM,
    body: impl FnOnce(&mut Env) -> jni::errors::Result<T>,
) -> Result<T, Error> {
    vm.attach_current_thread_for_scope(|env| {
        let result = body(env);
        Ok::<_, jni::errors::Error>(result.map_err(|e| match take_exception(env) {
            Some(thrown) => jni_error(what, format!("{e}: {thrown}")),
            None => jni_error(what, e),
        }))
    })
    .map_err(|e| jni_error(what, e))?
}

fn take_exception(env: &mut Env) -> Option<String> {
    if !env.exception_check() {
        return None;
    }
    let thrown = env.exception_occurred();
    env.exception_clear();
    let thrown = thrown?;
    let text = env
        .with_local_frame(4, |env| string_of(env, &thrown, jni_str!("toString")))
        .ok()
        .flatten();
    if env.exception_check() {
        env.exception_clear();
    }
    env.delete_local_ref(thrown);
    text
}

fn read_in(env: &mut Env, app: &JObject) -> jni::errors::Result<Option<ProxyInfo>> {
    let service = env
        .get_static_field(
            jni_str!("android/content/Context"),
            jni_str!("CONNECTIVITY_SERVICE"),
            jni_sig!("Ljava/lang/String;"),
        )?
        .l()?;
    let manager = env
        .call_method(
            app,
            jni_str!("getSystemService"),
            jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
            &[JValue::Object(&service)],
        )?
        .l()?;
    let info = env
        .call_method(
            &manager,
            jni_str!("getDefaultProxy"),
            jni_sig!("()Landroid/net/ProxyInfo;"),
            &[],
        )?
        .l()?;
    if info.is_null() {
        return Ok(None);
    }
    let host = string_of(env, &info, jni_str!("getHost"))?;
    let port = env
        .call_method(&info, jni_str!("getPort"), jni_sig!("()I"), &[])?
        .i()?;
    let list = env
        .call_method(
            &info,
            jni_str!("getExclusionList"),
            jni_sig!("()[Ljava/lang/String;"),
            &[],
        )?
        .l()?;
    let list = env.cast_local::<JObjectArray<JString>>(list)?;
    let mut exclusions = Vec::new();
    if !list.is_null() {
        for index in 0..list.len(env)? {
            let entry = list.get_element(env, index)?;
            if !entry.is_null() {
                exclusions.push(entry.try_to_string(env)?);
            }
            env.delete_local_ref(entry);
        }
    }
    let uri = env
        .call_method(
            &info,
            jni_str!("getPacFileUrl"),
            jni_sig!("()Landroid/net/Uri;"),
            &[],
        )?
        .l()?;
    let pac_url = if uri.is_null() {
        None
    } else {
        string_of(env, &uri, jni_str!("toString"))?
    };
    Ok(Some(ProxyInfo {
        host,
        port,
        exclusions,
        pac_url,
    }))
}

/// Ask `ProxySelector.getDefault()` where `uri` goes, the way `java.net` clients in this
/// process are routed. Under a PAC configuration the framework installs `PacProxySelector`,
/// which has the system PAC service evaluate the script for this URL.
///
/// Also returns the PAC URL `getDefaultProxy()` names now, read under the same attach, so
/// the caller can tell whether the selector answered for the configuration it holds.
/// `None` in place of the answer when there is no default selector or it is not
/// `PacProxySelector`.
#[cfg(feature = "pac-android-native")]
pub(crate) fn select(uri: &str) -> Result<(Option<String>, Option<Vec<SelectedProxy>>), Error> {
    with_framework(READING, |env, app| {
        let pac_url = read_in(env, app)?.and_then(|info| info.pac_url);
        Ok((pac_url, select_in(env, uri)?))
    })
}

#[cfg(feature = "pac-android-native")]
const PAC_SELECTOR: &str = "android.net.PacProxySelector";

#[cfg(feature = "pac-android-native")]
fn select_in(env: &mut Env, uri: &str) -> jni::errors::Result<Option<Vec<SelectedProxy>>> {
    let selector = env
        .call_static_method(
            jni_str!("java/net/ProxySelector"),
            jni_str!("getDefault"),
            jni_sig!("()Ljava/net/ProxySelector;"),
            &[],
        )?
        .l()?;
    if selector.is_null() {
        return Ok(None);
    }
    let class = env
        .call_method(
            &selector,
            jni_str!("getClass"),
            jni_sig!("()Ljava/lang/Class;"),
            &[],
        )?
        .l()?;
    if string_of(env, &class, jni_str!("getName"))?.as_deref() != Some(PAC_SELECTOR) {
        return Ok(None);
    }
    let text = env.new_string(uri)?;
    let uri = env
        .call_static_method(
            jni_str!("java/net/URI"),
            jni_str!("create"),
            jni_sig!("(Ljava/lang/String;)Ljava/net/URI;"),
            &[JValue::Object(&text)],
        )?
        .l()?;
    let list = env
        .call_method(
            &selector,
            jni_str!("select"),
            jni_sig!("(Ljava/net/URI;)Ljava/util/List;"),
            &[JValue::Object(&uri)],
        )?
        .l()?;
    let mut selected = Vec::new();
    let size = env
        .call_method(&list, jni_str!("size"), jni_sig!("()I"), &[])?
        .i()?;
    for index in 0..size {
        selected.push(env.with_local_frame(8, |env| {
            let proxy = env
                .call_method(
                    &list,
                    jni_str!("get"),
                    jni_sig!("(I)Ljava/lang/Object;"),
                    &[JValue::Int(index)],
                )?
                .l()?;
            let kind = env
                .call_method(
                    &proxy,
                    jni_str!("type"),
                    jni_sig!("()Ljava/net/Proxy$Type;"),
                    &[],
                )?
                .l()?;
            let kind = string_of(env, &kind, jni_str!("name"))?.unwrap_or_default();
            let address = env
                .call_method(
                    &proxy,
                    jni_str!("address"),
                    jni_sig!("()Ljava/net/SocketAddress;"),
                    &[],
                )?
                .l()?;
            let (host, port) = if address.is_null() {
                (None, 0)
            } else {
                let host = string_of(env, &address, jni_str!("getHostString"))?;
                let port = env
                    .call_method(&address, jni_str!("getPort"), jni_sig!("()I"), &[])?
                    .i()?;
                (host, port)
            };
            Ok::<_, jni::errors::Error>(SelectedProxy { kind, host, port })
        })?);
    }
    Ok(Some(selected))
}

fn string_of(
    env: &mut Env,
    object: &JObject,
    getter: &JNIStr,
) -> jni::errors::Result<Option<String>> {
    let value = env
        .call_method(object, getter, jni_sig!("()Ljava/lang/String;"), &[])?
        .l()?;
    let value = env.cast_local::<JString>(value)?;
    if value.is_null() {
        return Ok(None);
    }
    Ok(Some(value.try_to_string(env)?))
}

fn jni_error(what: &'static str, source: impl std::fmt::Display) -> Error {
    Error::io(what, std::io::Error::other(source.to_string()))
}
