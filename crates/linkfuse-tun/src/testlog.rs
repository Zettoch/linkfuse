//! Log capture for tests: a tracing subscriber that records each event's level and text.

use std::sync::{Arc, Mutex};

use tracing::Level;

/// The events seen so far: level, then the message and its fields (" name=value").
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<(Level, String)>>>);

struct Text<'a>(&'a mut String);

impl tracing::field::Visit for Text<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0.insert_str(0, &format!("{value:?}"));
        } else {
            self.0.push_str(&format!(" {}={value:?}", field.name()));
        }
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut text = String::new();
        e.record(&mut Text(&mut text));
        self.0.lock().expect("lock").push((*e.metadata().level(), text));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Records the events of this thread while it lives. A test on tokio's current-thread runtime
/// (the default of `#[tokio::test]`) also gets the events of the tasks it spawned.
pub(crate) struct Recording {
    cap: Capture,
    _guard: tracing::subscriber::DefaultGuard,
    /// Tests run in parallel, and tracing keeps one interest per log line for all threads.
    /// While a single subscriber is registered, a line first hit on another thread (with no
    /// subscriber) is switched off for every thread, ours too. A second registered subscriber
    /// makes tracing ask all of them instead.
    _second: tracing::Dispatch,
}

/// Starts recording this thread's events.
pub(crate) fn record() -> Recording {
    let _second = tracing::Dispatch::new(Capture::default());
    let cap = Capture::default();
    let _guard = tracing::subscriber::set_default(cap.clone());
    Recording { cap, _guard, _second }
}

impl Recording {
    /// A dispatcher that records here too, for a future that runs on other threads
    /// (`tracing::instrument::WithSubscriber`).
    pub(crate) fn dispatch(&self) -> tracing::Dispatch {
        tracing::Dispatch::new(self.cap.clone())
    }

    /// Every event so far.
    pub(crate) fn lines(&self) -> Vec<(Level, String)> {
        self.cap.0.lock().expect("lock").clone()
    }

    /// The events at `level` whose text contains `part`.
    pub(crate) fn matching(&self, level: Level, part: &str) -> Vec<String> {
        self.lines().into_iter().filter(|(l, t)| *l == level && t.contains(part)).map(|(_, t)| t).collect()
    }
}
