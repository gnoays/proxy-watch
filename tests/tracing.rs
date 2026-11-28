#![cfg(feature = "tracing")]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use std::{fmt, io};

use proxy_watch::{ProxyWatcher, WatchOptions};
use tracing::field::{Field, Visit};
use tracing::{Level, Subscriber};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

mod support;

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Capture {
    fn text(&self) -> String {
        String::from_utf8(self.lock().clone()).expect("the fmt layer writes UTF-8")
    }

    fn lock(&self) -> MutexGuard<'_, Vec<u8>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.lock().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[derive(Debug)]
struct Event {
    level: Level,
    target: String,
    fields: BTreeMap<&'static str, String>,
}

impl Event {
    fn is(&self, level: Level, names: &[&str]) -> bool {
        self.level == level && names.iter().all(|name| self.fields.contains_key(name))
    }
}

#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<Event>>>);

impl Recorder {
    fn events(&self) -> MutexGuard<'_, Vec<Event>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

struct Fields(BTreeMap<&'static str, String>);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() != "message" {
            self.0.insert(field.name(), format!("{value:?}"));
        }
    }
}

impl<S: Subscriber> Layer<S> for Recorder {
    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        let mut fields = Fields(BTreeMap::new());
        event.record(&mut fields);
        self.events().push(Event {
            level: *event.metadata().level(),
            target: event.metadata().target().to_owned(),
            fields: fields.0,
        });
    }
}

fn is_start(event: &Event) -> bool {
    event.is(Level::DEBUG, &["debounce", "group_policy", "poll_interval"])
}

#[test]
fn a_real_watcher_reports_its_lifecycle_and_its_first_snapshot() {
    #[cfg(target_os = "linux")]
    support::seed_a_configuration();

    let sink = Capture::default();
    let recorder = Recorder::default();
    tracing::subscriber::set_global_default(
        tracing_subscriber::registry()
            .with(tracing_subscriber::fmt::layer().with_writer(sink.clone()))
            .with(recorder.clone()),
    )
    .expect("no other test in this binary installs a subscriber");

    let mut watcher = match ProxyWatcher::with_options(WatchOptions::new()) {
        Ok(watcher) => watcher,
        Err(error) => {
            assert!(
                recorder.events().iter().any(is_start),
                "even a failed start is announced: {error}"
            );
            if !cfg!(all(target_os = "linux", not(feature = "linux-kde"))) {
                panic!("a build with a seeded backend must start a watcher: {error}");
            }
            return;
        }
    };

    let _ = support::expect_config(&mut watcher, Duration::from_secs(2));
    drop(watcher);

    let events = recorder.events();
    assert!(events.iter().any(is_start), "{events:?}");
    let initial = events
        .iter()
        .find(|event| {
            event.is(Level::INFO, &["current", "sources"]) && !event.fields.contains_key("previous")
        })
        .unwrap_or_else(|| panic!("no initial snapshot in {events:?}"));
    assert!(
        ["direct", "manual(", "pac-inline(", "pac(", "wpad"]
            .iter()
            .any(|shape| initial.fields["current"].starts_with(shape)),
        "{initial:?}"
    );
    assert!(
        events.iter().any(|event| event.is(Level::DEBUG, &[])
            && event.fields.is_empty()
            && event.target == "proxy_watch::watch"),
        "no end of the watcher thread in {events:?}"
    );

    let text = sink.text();
    assert!(!text.contains("ProxyConfig {"), "{text}");
    assert!(!text.contains("ProxyAuth {"), "{text}");
}
