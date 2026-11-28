//! The XDG portal fallback, driven by a fake `org.freedesktop.portal.ProxyResolver`.
//!
//! `src/sys/linux/portal.rs` documents itself as unverified: no real Flatpak or Snap
//! runtime has exercised it, and its own unit tests reach only the pure parts,
//! `first_choice` and the probe table, because `read_mode` opens a session bus. This file
//! reaches the read, through the public [`proxy_watch::read`], without a sandbox runtime
//! and without widening anything to `pub`.
//!
//! Two things make that possible. `Sandbox::Snap` is decided from `$SNAP/meta/snap.yaml`
//! (GLib's own rule, `gio/gsandbox.c`), and `SNAP` is an environment variable a test can
//! set, unlike Flatpak's `/.flatpak-info`, an absolute path only root can create. And the
//! portal is reached by bus name, so a service this file owns answers in its place.
//!
//! ```text
//! dbus-run-session -- cargo test -p proxy-watch-gnome-tests --test portal_watch
//! ```
//!
//! The bus is not optional and neither is owning the name: on a real GNOME or KDE session
//! `org.freedesktop.portal.Desktop` already has an owner, `DO_NOT_QUEUE` turns that into a
//! refusal rather than a wait, and this file self-skips through `support::skip_or_fail`.
//! The real portal is not contacted in that case: the skip happens before the first read.
//! Under `dbus-run-session` the name is free, so a skip there means the bus is missing.
//! With `CI` set, `skip_or_fail` then fails the test instead of skipping it.
//!
//! **Not covered:** `TIMEOUT_MS`. A service that does not reply would prove only that the
//! constant reaches `call_sync`, at a cost of five seconds of wall clock per run.
#![cfg(all(target_os = "linux", feature = "linux-gnome"))]

#[path = "../../tests/support/mod.rs"]
mod support;

use std::sync::Mutex;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use gio::prelude::*;

use proxy_watch::{
    Effective, Error, ProxyConfigSource, ProxyEntry, ProxyScheme, ProxyWatcher, Scheme,
    SourceRecord, WatchOptions,
};

#[cfg(feature = "resolve")]
use proxy_watch::{ProxyEndpoint, ProxyStep, Url};

use support::skip_or_fail;

/// What the fake portal answers next. Written by the test, read by the service thread.
static ANSWER: Mutex<Answer> = Mutex::new(Answer::PerScheme);

#[derive(Debug, Clone, Copy)]
enum Answer {
    /// A different proxy per probed scheme, so the five answers can be told apart.
    PerScheme,
    /// What a host with no proxy at all looks like.
    Direct,
    /// The portal call itself failed.
    Refused,
    /// A proxy string no endpoint can be built from.
    Unparseable,
    /// One probed scheme is proxied and the other four are not, the shape that tells
    /// "every probe said direct" apart from "some probe did".
    OneProxiedRestDirect,
    /// A proxy named without a scheme and without a port, so that the answer's port is
    /// the crate's own default rather than anything the portal said.
    NoPort,
    /// Every probe answered with a `socks5://` proxy, the spelling GIO's resolver hands out
    /// for a SOCKS5 setting.
    Socks5,
}

/// The scheme prefixes `src/sys/linux/portal.rs`'s `PROBES` asks about, in its order.
/// `https://` does not start with `http://`, so a prefix match here is unambiguous. The
/// last row is the catch-all, which GIO is asked about with `none://` rather than `all://`.
const PROBED: [(&str, Scheme); 5] = [
    ("http://", Scheme::Http),
    ("https://", Scheme::Https),
    ("ftp://", Scheme::Ftp),
    ("socks://", Scheme::Socks),
    ("none://", Scheme::All),
];

#[test]
fn the_portal_fallback_rebuilds_a_mode_from_its_five_probes() {
    let snap = std::env::temp_dir().join(format!("proxy-watch-portal-{}", std::process::id()));
    std::fs::create_dir_all(snap.join("meta")).expect("creating the fake snap directory");
    std::fs::write(
        snap.join("meta/snap.yaml"),
        "name: proxy-watch\nconfinement: strict\n",
    )
    .expect("writing the fake snap manifest");
    // SAFETY: this is the only test in this binary and the only write to the environment
    // in it, and no thread below has been started yet, so nothing can be reading.
    unsafe {
        std::env::set_var("SNAP", &snap);
    }

    if !serve_the_fake_portal() {
        let _ = std::fs::remove_dir_all(&snap);
        return;
    }

    let config = proxy_watch::read().expect("the fake portal answered every probe");
    assert_eq!(
        config
            .source(ProxyConfigSource::Portal)
            .map(SourceRecord::effective),
        Some(config.effective()),
        "the sandbox route reports the portal as the source: {:?}",
        config.sources
    );
    for (index, (_, scheme)) in PROBED.into_iter().enumerate() {
        assert_eq!(
            config
                .effective()
                .manual()
                .and_then(|manual| manual.entry_for(scheme)?.endpoint())
                .unwrap_or_else(|| panic!("an endpoint for {scheme}"))
                .authority(),
            format!("127.0.0.1:1808{index}"),
            "{scheme} was given another probe's answer: {:?}",
            config.effective()
        );
    }

    #[cfg(feature = "resolve")]
    {
        let steps = proxy_watch::resolve(
            &config,
            &Url::parse("gopher://example.invalid/x").expect("a valid URL"),
        )
        .expect("resolving a scheme the crate does not model");
        assert_eq!(
            steps
                .first()
                .and_then(ProxyStep::endpoint)
                .map(ProxyEndpoint::authority)
                .as_deref(),
            Some("127.0.0.1:18084"),
            "an unmodelled scheme takes what the portal answered for none://: {steps:?}"
        );
    }

    *ANSWER.lock().expect("the answer lock") = Answer::Direct;
    assert_eq!(
        proxy_watch::read()
            .expect("a direct answer is not a failure")
            .effective(),
        Effective::Direct
    );

    *ANSWER.lock().expect("the answer lock") = Answer::OneProxiedRestDirect;
    let config = proxy_watch::read().expect("a partly direct answer is not a failure");
    assert_eq!(
        config
            .effective()
            .manual()
            .and_then(|manual| manual.entry_for(Scheme::Http)?.endpoint())
            .expect("the one proxied scheme keeps its endpoint")
            .authority(),
        "127.0.0.1:18090",
        "{:?}",
        config.effective()
    );
    for (_, scheme) in PROBED.into_iter().skip(1) {
        assert_eq!(
            config
                .effective()
                .manual()
                .and_then(|manual| manual.entry_for(scheme)),
            Some(&ProxyEntry::Disabled),
            "{scheme} answered direct:// and must be recorded as answering it: {:?}",
            config.effective()
        );
    }

    *ANSWER.lock().expect("the answer lock") = Answer::NoPort;
    let config = proxy_watch::read().expect("a portless answer is not a failure");
    assert_eq!(
        config
            .effective()
            .manual()
            .and_then(|manual| manual.entry_for(Scheme::Http)?.endpoint())
            .expect("an endpoint built from a bare host")
            .authority(),
        "127.0.0.1:80",
        "{:?}",
        config.effective()
    );

    *ANSWER.lock().expect("the answer lock") = Answer::Socks5;
    let config = proxy_watch::read().expect("a SOCKS5 answer is not a failure");
    assert_eq!(
        config
            .effective()
            .manual()
            .and_then(|manual| manual.entry_for(Scheme::Socks)?.endpoint())
            .expect("an endpoint for the socks probe")
            .scheme,
        ProxyScheme::Socks5h,
        "{:?}",
        config.effective()
    );

    *ANSWER.lock().expect("the answer lock") = Answer::Refused;
    let error = proxy_watch::read().expect_err("a failed Lookup must not read as Direct");
    let Error::Sandboxed { sandbox, reason } = &error else {
        panic!("a failed portal call names the sandbox: {error:?}");
    };
    assert_eq!(sandbox, "Snap", "a strict snap is not a Flatpak: {error:?}");
    assert!(
        !reason.contains('\n') && reason.contains("***@corp") && !reason.contains("alice"),
        "the portal's own message must not reach a public field with its newline or its \
         credential intact: {reason}"
    );

    *ANSWER.lock().expect("the answer lock") = Answer::Unparseable;
    let error = proxy_watch::read().expect_err("an unparseable proxy must not read as Direct");
    assert!(
        matches!(error, Error::InvalidProxyServer { .. }),
        "the parse failure is what propagates: {error:?}"
    );

    *ANSWER.lock().expect("the answer lock") = Answer::Direct;
    let watcher = ProxyWatcher::new().expect("a sandboxed watcher starts without polling");
    let health = watcher.health();
    assert!(
        !health.has_live_notifications && health.is_frozen(),
        "the portal route has no notification and no timer was asked for: {health:?}"
    );
    assert_eq!(watcher.current().effective(), Effective::Direct);
    *ANSWER.lock().expect("the answer lock") = Answer::PerScheme;
    thread::sleep(Duration::from_millis(700));
    assert_eq!(
        watcher.current().effective(),
        Effective::Direct,
        "nothing tells a sandboxed watcher that the host's answer changed"
    );
    drop(watcher);

    *ANSWER.lock().expect("the answer lock") = Answer::Direct;
    let mut options = WatchOptions::new();
    options.poll_interval = Some(Duration::from_millis(200));
    let watcher = ProxyWatcher::with_options(options).expect("a polling sandboxed watcher");
    assert!(!watcher.health().is_frozen());
    assert_eq!(watcher.current().effective(), Effective::Direct);
    *ANSWER.lock().expect("the answer lock") = Answer::PerScheme;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while watcher.current().effective() == Effective::Direct {
        assert!(
            std::time::Instant::now() < deadline,
            "a polling watcher must pick the new answer up"
        );
        thread::sleep(Duration::from_millis(50));
    }
    drop(watcher);

    let _ = std::fs::remove_dir_all(&snap);
}

/// How the service thread reports whether it got the name.
type Outcome = mpsc::Sender<Result<(), String>>;

/// Own `org.freedesktop.portal.Desktop`, answer `Lookup` from [`ANSWER`], and report
/// whether this machine let it.
fn serve_the_fake_portal() -> bool {
    let (ready, acquired) = mpsc::channel();
    let lost = ready.clone();

    thread::spawn(move || {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| serve(&context, ready, lost))
            .expect("a freshly created main context is not owned by another thread");
    });

    let reason = match acquired.recv_timeout(Duration::from_secs(5)) {
        Ok(Ok(())) => return true,
        Ok(Err(reason)) => reason,
        Err(_) => "no answer from the session bus within 5s".to_owned(),
    };
    skip_or_fail(&format!(
        "{reason}. Run this under `dbus-run-session -- cargo test -p proxy-watch-gnome-tests --test portal_watch`."
    ));
    false
}

/// The body of [`serve_the_fake_portal`]'s thread, with `context` already thread-default.
///
/// Returns only if the session bus cannot be reached. The loop it ends on is not stopped,
/// and neither the registration nor the [`gio::OwnerId`] is dropped; the
/// service lives as long as the test binary.
fn serve(context: &glib::MainContext, ready: Outcome, lost: Outcome) {
    let connection = match gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE) {
        Ok(connection) => connection,
        Err(error) => {
            let _ = ready.send(Err(format!("the session bus is not reachable: {error}")));
            return;
        }
    };
    let node = gio::DBusNodeInfo::for_xml(INTERFACE_XML).expect("the interface XML is valid");
    let interface = node
        .lookup_interface("org.freedesktop.portal.ProxyResolver")
        .expect("the XML declares that interface");
    let _registration = connection
        .register_object("/org/freedesktop/portal/desktop", &interface)
        .method_call(
            |_connection, _sender, _path, _interface, method, parameters, call| {
                assert_eq!(method, "Lookup", "the crate calls no other method");
                let (uri,) = parameters
                    .get::<(String,)>()
                    .expect("Lookup takes one string, as the XML says");
                let proxies = match *ANSWER.lock().expect("the answer lock") {
                    Answer::Refused => {
                        call.return_error(
                            gio::IOErrorEnum::Failed,
                            "the fake portal was asked to fail\nalice:hunter2@corp",
                        );
                        return;
                    }
                    Answer::Direct => vec!["direct://".to_owned()],
                    Answer::OneProxiedRestDirect => {
                        if uri.starts_with("http://") {
                            vec!["http://127.0.0.1:18090".to_owned()]
                        } else {
                            vec!["direct://".to_owned()]
                        }
                    }
                    Answer::NoPort => vec!["127.0.0.1".to_owned()],
                    Answer::Socks5 => vec!["socks5://127.0.0.1:1080".to_owned()],
                    Answer::Unparseable => vec!["http://".to_owned()],
                    Answer::PerScheme => {
                        let index = PROBED
                            .iter()
                            .position(|(prefix, _)| uri.starts_with(prefix))
                            .unwrap_or_else(|| panic!("{uri} is not one of the five probes"));
                        vec![format!("http://127.0.0.1:1808{index}")]
                    }
                };
                call.return_value(Some(&(proxies,).to_variant()));
            },
        )
        .build()
        .expect("registering the fake portal");

    let _owner = gio::bus_own_name_on_connection(
        &connection,
        "org.freedesktop.portal.Desktop",
        gio::BusNameOwnerFlags::DO_NOT_QUEUE,
        move |_connection, _name| {
            let _ = ready.send(Ok(()));
        },
        move |_connection, _name| {
            let _ = lost.send(Err(
                "org.freedesktop.portal.Desktop already has an owner".to_owned()
            ));
        },
    );
    glib::MainLoop::new(Some(context), false).run();
}

/// Only the method the crate calls, declared with the signature the portal documents.
/// GDBus checks a reply against it on the way out as well as against the caller's expected
/// type on the way in, so a reply built here cannot drift from `(as)` unnoticed.
const INTERFACE_XML: &str = "\
<node>
  <interface name='org.freedesktop.portal.ProxyResolver'>
    <method name='Lookup'>
      <arg type='s' name='uri' direction='in'/>
      <arg type='as' name='proxies' direction='out'/>
    </method>
  </interface>
</node>";
