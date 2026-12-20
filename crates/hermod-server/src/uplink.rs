//! Release on the last processed packet of one grant. The receipt, its
//! timer and its count live on that grant and are changed under the same
//! lock as relay. No packet length or sequence determines an allocation.
#[cfg(feature = "voice-timing")]
use crate::voice_timing::{Stage, Start};
use hermod_proto::voice::{PacketWindow, TalkTail, UPLINK_WAIT};
use std::time::Duration;
use tokio::time::Instant;

#[derive(Clone, Copy)]
pub(crate) enum Route {
    Device { quic: bool },
    Link { frames: u32, recent: u8 },
}

#[derive(Clone, Copy)]
struct Wait {
    until: Instant,
    last: u32,
    route: Route,
}

#[derive(Default)]
pub(crate) struct Input {
    pub(crate) press: u32,
    processed: PacketWindow,
    count: u32,
    wait: Option<Wait>,
    #[cfg(feature = "voice-timing")]
    release: Option<(Start, Stage)>,
    timer: Option<tokio::task::AbortHandle>,
}

impl Drop for Input {
    fn drop(&mut self) {
        #[cfg(feature = "voice-timing")]
        if let Some((start, stage)) = self.release {
            start.record(stage);
            if self.expired() {
                if stage == Stage::DeviceRelease {
                    Stage::DeviceExpired.count()
                } else {
                    Stage::LinkExpired.count()
                }
            }
        }
        if let Some(timer) = self.timer.take() {
            timer.abort();
        }
    }
}

impl Input {
    pub(crate) fn new(press: u32) -> Self {
        Self {
            press,
            processed: PacketWindow::default(),
            count: 0,
            wait: None,
            #[cfg(feature = "voice-timing")]
            release: None,
            timer: None,
        }
    }
    pub(crate) fn ending(&self) -> bool {
        self.wait.is_some()
    }
    pub(crate) fn expired(&self) -> bool {
        self.wait.is_some_and(|w| Instant::now() >= w.until)
    }
    pub(crate) fn accepts(&self, seq: u32) -> bool {
        !self.processed.contains(seq)
            && self.wait.is_none_or(|w| {
                Instant::now() < w.until
                    && seq <= w.last
                    && (matches!(w.route, Route::Link { .. }) || seq >= w.last.saturating_sub(7))
            })
    }

    fn complete(&self, w: Wait) -> bool {
        match w.route {
            Route::Device { quic } => !quic || !self.processed.missing(w.last),
            Route::Link { frames, recent } => self
                .processed
                .link_complete(w.last, recent, self.count, frames),
        }
    }

    /// A packet is processed only after relay or definitive rejection.
    /// True means that a pending normal release can now complete.
    pub(crate) fn processed(&mut self, seq: u32) -> bool {
        if !self.processed.contains(seq) {
            self.processed.record(seq);
            self.count = self.count.saturating_add(1);
        }
        self.wait.is_some_and(|w| self.complete(w))
    }

    /// True means finish synchronously. The owner checks the stream
    /// again on wake in case this timer raced a cut or a new grant.
    pub(crate) fn release(
        &mut self,
        tail: TalkTail,
        route: Route,
        wake: impl FnOnce() + Send + 'static,
    ) -> bool {
        #[cfg(feature = "voice-timing")]
        if self.release.is_none() && tail != TalkTail::Cut {
            self.release = Some((
                Start::now(),
                match route {
                    Route::Device { .. } => Stage::DeviceRelease,
                    Route::Link { .. } => Stage::LinkRelease,
                },
            ));
        }
        if tail == TalkTail::Cut {
            return true;
        }
        if self.ending() {
            return self.expired();
        }
        let TalkTail::FinalSeq(last) = tail else {
            return true;
        };
        let until = Instant::now()
            + match route {
                Route::Device { .. } => UPLINK_WAIT,
                Route::Link { .. } => {
                    Duration::from_millis(hermod_proto::federation::TALK_END_WAIT_MS)
                }
            };
        let wait = Wait { last, until, route };
        if self.complete(wait) {
            return true;
        }
        self.wait = Some(wait);
        self.timer = Some(
            tokio::spawn(async move {
                tokio::time::sleep_until(until).await;
                wake();
            })
            .abort_handle(),
        );
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const QUIC: Route = Route::Device { quic: true };

    #[tokio::test(start_paused = true)]
    async fn wait_only_for_missing_numbers_and_never_renew_the_deadline() {
        for delay in [6, 29, 30, 31] {
            let mut turn = Input::new(3);
            for seq in 35..42 {
                assert!(!turn.processed(seq));
            }
            assert!(!turn.release(TalkTail::FinalSeq(42), QUIC, || {}));
            assert!(!turn.accepts(34));
            assert!(!turn.accepts(41));
            assert!(!turn.accepts(43));
            tokio::time::advance(Duration::from_millis(5)).await;
            assert!(!turn.release(TalkTail::Empty, QUIC, || panic!("duplicate timer")));
            tokio::time::advance(Duration::from_millis(delay - 5)).await;
            assert_eq!(turn.accepts(42), delay < 30);
            if delay < 30 {
                assert!(turn.processed(42));
            } else {
                assert!(turn.expired());
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_missing_packet_can_be_cut_but_the_timer_cannot_outlive_the_grant() {
        let mut turn = Input::new(1);
        for seq in (35..=42).filter(|s| *s != 41) {
            turn.processed(seq);
        }
        let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = fired.clone();
        assert!(!turn.release(TalkTail::FinalSeq(42), QUIC, move || {
            seen.store(true, std::sync::atomic::Ordering::Release)
        }));
        tokio::task::yield_now().await;
        assert!(turn.release(TalkTail::Cut, QUIC, || {}));
        drop(turn);
        tokio::time::advance(UPLINK_WAIT).await;
        tokio::task::yield_now().await;
        assert!(!fired.load(std::sync::atomic::Ordering::Acquire));
        let mut replacement = Input::new(2);
        assert!(replacement.accepts(0));
        assert!(replacement.release(TalkTail::Empty, QUIC, || {}));
    }

    #[test]
    fn no_timer_for_ordered_complete_or_contradictory_ends() {
        let mut t = Input::new(1);
        t.processed(0);
        for n in [1, 2, 3, 4, 5, 6, 7, 8] {
            t.processed(n);
        }
        assert!(t.release(TalkTail::FinalSeq(8), QUIC, || {}));
        assert!(t.release(TalkTail::FinalSeq(7), QUIC, || {}));
        assert!(t.release(
            TalkTail::FinalSeq(u32::MAX),
            Route::Device { quic: false },
            || {}
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn a_link_counts_only_processed_audio_and_requires_the_recent_packets() {
        let link = Route::Link {
            frames: 3,
            recent: 5,
        };
        let mut t = Input::new(1);
        for n in [9, 40, 40] {
            t.processed(n);
        }
        assert!(!t.release(TalkTail::FinalSeq(42), link, || {}));
        tokio::time::advance(Duration::from_millis(249)).await;
        assert!(t.accepts(42));
        assert!(t.processed(42));
        let mut lost = Input::new(2);
        assert!(!lost.release(TalkTail::FinalSeq(42), link, || {}));
        tokio::time::advance(Duration::from_millis(250)).await;
        assert!(lost.expired());
        assert!(!lost.accepts(42));
    }
}
