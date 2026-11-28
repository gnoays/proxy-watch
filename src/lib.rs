//! Detect and *watch* the operating system's proxy settings on Windows, macOS, Linux,
//! Android and iOS.
//!
//! [`read`] answers once, starting no watcher and arming no notification route:
//!
//! ```no_run
//! use proxy_watch::{ProxyEntry, Scheme, read};
//!
//! let config = read()?;
//! match config.effective().manual().and_then(|manual| manual.entry_for(Scheme::Https)) {
//!     Some(ProxyEntry::Use(endpoint)) => println!("https goes through {endpoint}"),
//!     Some(ProxyEntry::Unusable(_)) => println!("the https proxy could not be read"),
//!     // Also under PAC or WPAD, so this is not "direct": `resolve()` answers for those.
//!     _ => println!("no fixed https proxy"),
//! }
//! # Ok::<(), proxy_watch::Error>(())
//! ```
//!
//! [`ProxyWatcher`] follows changes instead: a [`Stream`] of [`WatchEvent`] that opens with
//! a snapshot and coalesces updates over [`WatchOptions::debounce`] (200 ms default) on its
//! own OS threads. Where no OS store is readable (unsupported OS, or headless Linux),
//! [`read`] and [`ProxyWatcher`] return [`Error::Unsupported`]; fall back to
//! `ProxyEnv::from_env()`.
//!
//! `resolve()` (behind the default `resolve` feature) turns a snapshot and a URL into the
//! ordered endpoints to try, with bypass rules applied. On PAC or WPAD hosts it returns
//! [`Error::PacNotSupported`] whatever features are enabled; `resolve_with_pac()` evaluates
//! the script with `pac-quickjs`. `pac-native` and `pac-subprocess` run it through
//! `pac::PacResolver` and `pac::SubprocessEvaluator` instead.
//!
//! # Platforms
//!
//! | Platform | What it reads |
//! |---|---|
//! | Windows | Settings → Network & Internet → Proxy, `netsh winhttp set proxy`, and Group Policy |
//! | macOS | System Settings → Network → Proxies (`networksetup`, `scutil --proxy`) |
//! | Linux (GNOME) | Settings → Network → Network Proxy (`gsettings`, behind `linux-gnome`) |
//! | Linux (KDE) | System Settings → Network → Proxy (`~/.config/kioslaverc`, behind `linux-kde`) |
//! | Linux (Flatpak/Snap) | Host desktop proxy via XDG portal (`linux-gnome`, or [`Error::Sandboxed`]); watch needs [`WatchOptions::poll_interval`] |
//! | Android | Wi-Fi / VPN proxy or global `http_proxy` (API 23+); watch needs [`WatchOptions::poll_interval`] below API 26 |
//! | iOS | Wi-Fi / VPN proxy or MDM profile; watch needs [`WatchOptions::poll_interval`] |
//! | Environment variables | `http_proxy`, `https_proxy`, `ftp_proxy`, `all_proxy`, `no_proxy` via `ProxyEnv::from_env()` (snapshot only) |
//!
//! Bypass list syntax differs per store; see [`parse`].
//!
//! # Feature flags
//!
//! | Feature | Default | What it adds |
//! |---|---|---|
//! | `resolve` | **on** | `resolve()` and `ProxyStep` |
//! | `linux-gnome` | **on** | GNOME GSettings and XDG portal fallback (loads GLib at run time; no build-time C deps) |
//! | `linux-kde` | **on** | KDE `kioslaverc` reader and file watch (pure Rust) |
//! | `tokio` | off | `watch_channel()` (`tokio::sync::watch::Receiver`) |
//! | `tracing` | off | Lifecycle and change logs |
//! | `pac-native` | off | OS native PAC resolvers (WinHTTP, CFNetwork, Android; implies `pac`) |
//! | `pac-quickjs` | off | Embedded QuickJS evaluator (needs a C compiler; implies `pac`) |
//! | `pac-subprocess` | off | Experimental: out-of-process PAC worker via `pac::SubprocessEvaluator` (implies `pac`) |
//! | `pac` | off | `pac` module and `resolve_with_pac()`, no JS engine (implies `resolve`) |
//!
//! OS backends are selected by target `cfg`, not features. On Linux, disabling a desktop's
//! own store feature (or both) yields `Error::Unsupported`, or `Error::Sandboxed` in a
//! sandbox without `linux-gnome`.
//!
//! # Backend limits
//!
//! - **Windows**: requires Windows 8 / Server 2012+ (unchecked). Reads only the active
//!   connection, falling back to LAN values as [`RegistryLan`](ProxyConfigSource::RegistryLan).
//! - **GNOME**: prefer [`ProxyWatcher::current`] over repeated [`read`] calls (each
//!   subscribes over D-Bus). Outside the desktop session, pass its `XDG_RUNTIME_DIR` and
//!   `DBUS_SESSION_BUS_ADDRESS` or dconf stays stale even with [`WatchOptions::poll_interval`].
//!   Do not `fork` right after [`read`] (GLib threads), and disable `exit-on-close` on GLib's
//!   shared session bus if the process must outlive the session.
//! - **KDE**: "No proxy" removes `ProxyType`, so it falls through to
//!   [`ProxyConfigSource::GSettings`] unless GNOME is also `'none'`. `kioslaverc` merges the
//!   XDG cascade (`[$i]` wins; `[$e]` with `$` goes to `SourceRecord::rejected_all`), and
//!   symlink targets are not watched (set [`WatchOptions::poll_interval`]).
#![doc(test(attr(deny(unused_imports))))]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod auth;
#[cfg(feature = "tokio")]
mod bridge;
mod bypass;
mod config;
mod diagnostic;
mod endpoint;
mod env;
mod error;
#[cfg(feature = "resolve")]
mod resolve;
mod settings;
mod sys;
mod trace;
mod util;
mod watch;

#[cfg(target_os = "android")]
pub mod android;
#[cfg(feature = "pac")]
pub mod pac;
pub mod parse;

pub use crate::auth::{PasswordState, ProxyAuth};
pub use crate::bypass::{
    BypassRules, DomainName, ExactHost, Glob, HostPattern, ImplicitBypass, LOCAL_TOKEN,
    NO_LOOPBACK_TOKEN,
};
pub use crate::config::{EnvPrecedence, ProxyConfig, ProxyConfigSource, ProxyStore};
pub use crate::diagnostic::{RejectedValue, RejectionKind, RejectionSource};
pub use crate::endpoint::{ProxyEndpoint, ProxyEntry, ProxyScheme, Scheme};
pub use crate::env::{CGI_MARKER_VAR, ProxyEnv};
pub use crate::error::{AutoConfigMode, Error};
pub use crate::settings::{Effective, ManualProxy, PacSource, ProxySettings, SourceRecord};
pub use crate::watch::{
    CapturedEnv, DEFAULT_DEBOUNCE, ProxyWatcher, WatchEvent, WatchHealth, WatchOptions, WatchState,
    read, read_in, read_with_options,
};

#[cfg(feature = "resolve")]
pub use crate::resolve::{ProxyStep, resolve};

#[doc(hidden)]
pub use crate::util::masked_url;

#[cfg(feature = "pac")]
pub use crate::resolve::resolve_with_pac;

#[cfg(feature = "tokio")]
pub use crate::bridge::watch_channel;

pub use futures_core::Stream;

/// IPv6 brackets already resolved.
pub use url::Host;

pub use ipnet::IpNet;

pub use url::Url;

#[cfg(all(doctest, feature = "resolve"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
