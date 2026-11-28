//! Android: hand the crate the host's `JavaVM` and a `Context`.
//!
//! Every read goes through the Java framework and needs both. A host built on
//! `android-activity`, or on `tao` 0.36 or later (Tauri 2.12), registers them with
//! `ndk-context` before app code runs, and the crate reads them from there. Any other host
//! calls [`init`] once, before the first [`read`](crate::read) or
//! [`ProxyWatcher`](crate::ProxyWatcher). Without it a read returns
//! [`Error::Io`](crate::Error::Io) after the panic hook reports `ndk-context`'s panic, and a
//! build with `panic = "abort"` aborts there.
//!
//! A Tauri app makes the call in `setup`, with no Kotlin of its own. On `tao` 0.36 and later
//! it is redundant and harmless, and keeps the same application `Context`:
//!
//! ```ignore
//! tauri::Builder::default().setup(|_app| {
//!     #[cfg(target_os = "android")]
//!     if let Some(ctx) = tauri::tao::platform::android::prelude::main_android_context() {
//!         // SAFETY: tao holds a global reference to the Activity while it exists.
//!         unsafe { proxy_watch::android::init(ctx.java_vm, ctx.context_jobject) }?;
//!     }
//!     Ok(())
//! })
//! ```
//!
//! Elsewhere, `JNI_OnLoad` receives the `JavaVM` but no `Context`, so the call is usually
//! made in a JNI function that the app's Kotlin or Java side calls with one.
//!
//! [`ProxyWatcher`](crate::ProxyWatcher) hears `PROXY_CHANGE_ACTION` through a compiled
//! `BroadcastReceiver` it loads with `InMemoryDexClassLoader`, whatever the options. Below
//! API 26, or where the platform refuses that load, it runs on
//! [`WatchOptions::poll_interval`](crate::WatchOptions::poll_interval) alone and fails to
//! construct without one. Such a host can receive the broadcast itself and call
//! [`ProxyWatcher::poll_now`](crate::ProxyWatcher::poll_now) from its receiver, leaving the
//! interval to catch any change the receiver misses:
//!
//! ```kotlin
//! context.registerReceiver(object : BroadcastReceiver() {
//!     override fun onReceive(context: Context, intent: Intent) = nativePollNow()
//! }, IntentFilter(Proxy.PROXY_CHANGE_ACTION))
//! ```

pub use crate::sys::android::init;
