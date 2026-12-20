//! Optional, process-wide counters for the isolated voice delay fixture.
//! All clock reads and storage here compile out of a normal build.

use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Stage {
    Grant,
    Requested,
    #[cfg(feature = "voice-timing")]
    Pool,
    #[cfg(feature = "voice-timing")]
    BeginImmediate,
    #[cfg(feature = "voice-timing")]
    WriterWait,
    WriterHeld,
    LoadGroup,
    FloorLock,
    CheckPaused,
    Activity,
    InputQueue,
    AudioLock,
    Forward,
    OutputQueue,
    WebSocket,
    Datagram,
    StreamFallback,
    #[cfg(feature = "voice-timing")]
    DeviceRelease,
    #[cfg(feature = "voice-timing")]
    LinkRelease,
    #[cfg(feature = "voice-timing")]
    DeviceExpired,
    #[cfg(feature = "voice-timing")]
    LinkExpired,
    StaleAudio,
    StrayAudio,
    RateLimited,
    RejectedFrame,
    SendFailed,
    OverBudget,
}

#[derive(Clone, Copy)]
pub(crate) struct Start {
    #[cfg(feature = "voice-timing")]
    at: Instant,
}

impl Start {
    pub(crate) fn now() -> Self {
        Self {
            #[cfg(feature = "voice-timing")]
            at: Instant::now(),
        }
    }

    pub(crate) fn since(_read: Instant) -> Self {
        Self {
            #[cfg(feature = "voice-timing")]
            at: _read,
        }
    }

    pub(crate) fn record(self, stage: Stage) {
        self.until(Self::now(), stage);
    }

    pub(crate) fn until(self, _end: Self, _stage: Stage) {
        #[cfg(feature = "voice-timing")]
        enabled::record(_stage, _end.at.saturating_duration_since(self.at));
    }
}

#[cfg(feature = "voice-timing")]
pub use enabled::{next_history, next_writer, summary};

#[cfg(feature = "voice-timing")]
pub(crate) use enabled::{HISTORY, WRITER};

impl Stage {
    pub(crate) fn count(self) {
        #[cfg(feature = "voice-timing")]
        enabled::record(self, std::time::Duration::ZERO);
    }
}

#[cfg(feature = "voice-timing")]
mod enabled {
    use super::Stage;
    use hdrhistogram::Histogram;
    use parking_lot::Mutex;
    use std::{collections::BTreeMap, time::Duration};
    use tokio::sync::Notify;

    pub(crate) static WRITER: Notify = Notify::const_new();
    pub(crate) static HISTORY: Notify = Notify::const_new();

    /// Register before sending the request. No stored notification can
    /// satisfy a later wait. Neither hook blocks any server task.
    pub fn next_writer() -> impl Future<Output = ()> {
        WRITER.notified()
    }

    /// The next eligible history read in the isolated test process.
    pub fn next_history() -> impl Future<Output = ()> {
        HISTORY.notified()
    }

    // Only fixed stage names are keys. No stream, room, connection,
    // person, absolute time or packet data survives a sample.
    static STAGES: Mutex<BTreeMap<Stage, Histogram<u64>>> = Mutex::new(BTreeMap::new());

    pub(super) fn record(stage: Stage, elapsed: Duration) {
        let mut stages = STAGES.lock();
        let h = stages.entry(stage).or_insert_with(|| {
            Histogram::new_with_max(60_000_000, 3).expect("valid microsecond range")
        });
        h.saturating_record(elapsed.as_micros().min(u128::from(u64::MAX)) as u64);
    }

    /// Drain the isolated fixture's aggregate counters. No exporter runs
    /// on the server. Use one measurement per process at a time.
    pub fn summary() -> String {
        use std::fmt::Write;
        let mut out = String::new();
        let stages = std::mem::take(&mut *STAGES.lock());
        let count = |key| stages.get(&key).map_or(0, Histogram::len);
        let requested = count(Stage::Requested);
        if requested != 0 {
            let _ = writeln!(
                out,
                "floor requests={requested} ungranted={}",
                requested.saturating_sub(count(Stage::Grant))
            );
        }
        for (stage, h) in stages {
            if stage == Stage::Requested {
                continue;
            }
            let _ = write!(out, "{stage:?} n={}", h.len());
            if !matches!(
                stage,
                Stage::RateLimited
                    | Stage::RejectedFrame
                    | Stage::SendFailed
                    | Stage::OverBudget
                    | Stage::DeviceExpired
                    | Stage::LinkExpired
                    | Stage::StaleAudio
                    | Stage::StrayAudio
            ) {
                let _ = write!(out, " median={}us", h.value_at_quantile(0.5));
                if h.len() >= 20 {
                    let _ = write!(out, " p95={}us", h.value_at_quantile(0.95));
                }
                if h.len() >= 100 {
                    let _ = write!(out, " p99={}us", h.value_at_quantile(0.99));
                }
                let _ = write!(out, " max={}us", h.max());
            }
            out.push('\n');
        }
        out
    }
}
