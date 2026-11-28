use std::ffi::c_void;
use std::sync::Arc;
use std::sync::mpsc::SyncSender;

use jni::objects::{JClass, JObject};
use jni::refs::Global;
use jni::sys::jlong;
use jni::{Env, EnvUnowned, JValue, NativeMethod, jni_sig, jni_str};

use super::super::poll::{self, WakeSlot};
use crate::config::ProxyStore;
use crate::error::Error;
use crate::watch::{
    BackendHealth, Shared, WatchFailSoft, WatchOptions, fatal_watch_error,
    watch_fail_soft_reachable,
};

static DEX: &[u8] = include_bytes!("receiver.dex");
const PROXY_CHANGE_ACTION: &str = "android.intent.action.PROXY_CHANGE";
const MIN_SDK: i32 = 26;
const FLAGS_SDK: i32 = 33;
const RECEIVER_NOT_EXPORTED: i32 = 4;
const REGISTERING: &str = "registering the PROXY_CHANGE_ACTION receiver through JNI";

#[derive(Debug)]
pub(crate) struct Watch {
    registration: Option<Registration>,
    poll: poll::Watch,
}

impl Watch {
    #[cfg_attr(not(feature = "tracing"), allow(unused_variables))]
    pub(crate) fn armed(options: &WatchOptions) -> Result<Self, Error> {
        let poll = poll::Watch::new(options);
        let registration = match watch_fail_soft_reachable(
            || super::with_framework(REGISTERING, |_, _| Ok(())),
            true,
            options.poll_interval,
            || Registration::new(poll.waker()),
        )? {
            WatchFailSoft::Live(registration) => Some(registration),
            WatchFailSoft::Degraded(error) => {
                crate::trace::warning!(
                    error = %crate::trace::SafeError(&error),
                    "registering the PROXY_CHANGE_ACTION receiver failed; continuing on \
                     WatchOptions::poll_interval alone"
                );
                None
            }
            WatchFailSoft::Fatal(error) => {
                return Err(fatal_watch_error(
                    "registering the PROXY_CHANGE_ACTION receiver",
                    "the broadcast is the only proxy change notification Android sends",
                    error,
                ));
            }
        };
        Ok(Self { registration, poll })
    }

    pub(crate) fn spawn(
        &mut self,
        options: &WatchOptions,
        shared: Arc<Shared>,
    ) -> Result<(), Error> {
        self.poll.spawn(options, shared)
    }

    pub(crate) fn health(&self) -> BackendHealth {
        let live = self.registration.is_some();
        BackendHealth {
            degraded: if live {
                Vec::new()
            } else {
                vec![ProxyStore::ConnectivityManager]
            },
            has_live_notifications: live,
        }
    }

    pub(crate) fn poll_now(&self) {
        self.poll.poll_now();
    }
}

#[derive(Debug)]
struct Registration {
    receiver: Global<JObject<'static>>,
    _slot: WakeSlot,
}

impl Registration {
    fn new(wake: SyncSender<()>) -> Result<Self, Error> {
        let slot = WakeSlot::new(wake);
        match super::with_framework(REGISTERING, |env, app| register(env, app, slot.id()))? {
            Some(receiver) => Ok(Self {
                receiver,
                _slot: slot,
            }),
            None => Err(Error::Unsupported),
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let _ = super::with_framework(REGISTERING, |env, app| {
            env.call_method(
                app,
                jni_str!("unregisterReceiver"),
                jni_sig!("(Landroid/content/BroadcastReceiver;)V"),
                &[JValue::Object(&self.receiver)],
            )
            .map(drop)
        });
    }
}

fn register(
    env: &mut Env,
    app: &JObject,
    id: i64,
) -> jni::errors::Result<Option<Global<JObject<'static>>>> {
    let sdk = env
        .get_static_field(
            jni_str!("android/os/Build$VERSION"),
            jni_str!("SDK_INT"),
            jni_sig!("I"),
        )?
        .i()?;
    if sdk < MIN_SDK {
        return Ok(None);
    }
    let bytes = env.byte_array_from_slice(DEX)?;
    let buffer = env
        .call_static_method(
            jni_str!("java/nio/ByteBuffer"),
            jni_str!("wrap"),
            jni_sig!("([B)Ljava/nio/ByteBuffer;"),
            &[JValue::Object(&bytes)],
        )?
        .l()?;
    let parent = env
        .call_method(
            app,
            jni_str!("getClassLoader"),
            jni_sig!("()Ljava/lang/ClassLoader;"),
            &[],
        )?
        .l()?;
    let loader = env.new_object(
        jni_str!("dalvik/system/InMemoryDexClassLoader"),
        jni_sig!("(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V"),
        &[JValue::Object(&buffer), JValue::Object(&parent)],
    )?;
    let name = env.new_string("proxywatch.ProxyChangeReceiver")?;
    let class = env
        .call_method(
            &loader,
            jni_str!("loadClass"),
            jni_sig!("(Ljava/lang/String;)Ljava/lang/Class;"),
            &[JValue::Object(&name)],
        )?
        .l()?;
    let class = env.cast_local::<JClass>(class)?;
    // SAFETY: `changed` is an `extern "system"` function taking `EnvUnowned`, then `JClass`
    // for the receiving class of a static method, then `jlong`, which is the static native
    // `changed(long)` that `ProxyChangeReceiver` declares, and returns nothing, as `(J)V` says.
    let methods = [unsafe {
        NativeMethod::from_raw_parts(
            jni_str!("changed"),
            jni_str!("(J)V"),
            changed as *mut c_void,
        )
    }];
    // SAFETY: `changed` is declared `static native` in `ProxyChangeReceiver`, and its second
    // parameter is the `JClass` a static native method receives.
    unsafe { env.register_native_methods(&class, &methods) }?;
    let receiver = env.new_object(&class, jni_sig!("(J)V"), &[JValue::Long(id)])?;
    let receiver = env.new_global_ref(receiver)?;
    let action = env.new_string(PROXY_CHANGE_ACTION)?;
    let filter = env.new_object(
        jni_str!("android/content/IntentFilter"),
        jni_sig!("(Ljava/lang/String;)V"),
        &[JValue::Object(&action)],
    )?;
    if sdk >= FLAGS_SDK {
        env.call_method(
            app,
            jni_str!("registerReceiver"),
            jni_sig!(
                "(Landroid/content/BroadcastReceiver;Landroid/content/IntentFilter;I)Landroid/content/Intent;"
            ),
            &[
                JValue::Object(&receiver),
                JValue::Object(&filter),
                JValue::Int(RECEIVER_NOT_EXPORTED),
            ],
        )?;
    } else {
        env.call_method(
            app,
            jni_str!("registerReceiver"),
            jni_sig!(
                "(Landroid/content/BroadcastReceiver;Landroid/content/IntentFilter;)Landroid/content/Intent;"
            ),
            &[JValue::Object(&receiver), JValue::Object(&filter)],
        )?;
    }
    Ok(Some(receiver))
}

extern "system" fn changed(_env: EnvUnowned, _class: JClass, id: jlong) {
    poll::wake(id);
}
