//! Device and link output. One byte budget, one writer, one Tokio
//! wakeup channel. Only typed room traffic can opt into prioritization.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::{Outbound, Queued, SendBudget};
use crate::voice_timing::{Stage, Start};

/// Only ordinary room messages and history yield to a live turn.
/// A grant, its live frames and its end stay ordered with one another and
/// with every change of permissions, binding or connection.
#[derive(Clone, Copy)]
enum Kind {
    Ordered,
    Content,
    Floor,
    Grant {
        stream: u32,
        press: u32,
    },
    Live {
        stream: u32,
        at: tokio::time::Instant,
    },
}

impl Kind {
    fn urgent(self) -> bool {
        matches!(self, Self::Floor | Self::Grant { .. } | Self::Live { .. })
    }
}

struct Entry {
    order: u64,
    kind: Kind,
    queued: Start,
    message: Outbound,
}

// Arrival age and packet count are different bounds. A stall upstream
// can deliver the entire allowed burst in one turn of the scheduler.
// Leave room for that burst plus what one sender can add before the
// oldest packet expires. All speakers still share one listener budget.
const LIVE_AGE: Duration = Duration::from_millis(250);
const LIVE_LIMIT: usize = crate::throttle::FRAME_BURST as usize
    + (crate::throttle::FRAMES_PER_SECOND as usize * LIVE_AGE.as_millis() as usize).div_ceil(1000);
// Give waiting text and history a turn even during continuous speech.
const BURST: usize = 8;

#[derive(Default)]
pub(super) struct QueueState {
    pub(super) bytes: usize,
    serial: u64,
    burst: usize,
    ordered: VecDeque<Entry>,
    content: VecDeque<Entry>,
    live: VecDeque<Entry>,
}

impl QueueState {
    fn push(&mut self, message: Outbound, kind: Kind) {
        self.serial += 1;
        let queue = match kind {
            Kind::Content => &mut self.content,
            Kind::Live { .. } => &mut self.live,
            _ => &mut self.ordered,
        };
        queue.push_back(Entry {
            order: self.serial,
            kind,
            queued: Start::now(),
            message,
        });
    }

    /// The oldest control event or live frame. No search through a backlog and no
    /// parsing the serialized message to decide what can pass.
    fn next_foreground(&self) -> Option<&Entry> {
        match (self.live.front(), self.ordered.front()) {
            (Some(frame), Some(event)) if frame.order < event.order => Some(frame),
            (_, Some(event)) => Some(event),
            (frame, _) => frame,
        }
    }

    fn pop(&mut self) -> Option<Entry> {
        let front = self.next_foreground();
        if let Some(page) = self.content.front()
            && front
                .is_none_or(|e| page.order < e.order && (!e.kind.urgent() || self.burst >= BURST))
        {
            self.burst = 0;
            return self.content.pop_front();
        }
        let entry = match front?.kind {
            Kind::Live { .. } => self.live.pop_front(),
            _ => self.ordered.pop_front(),
        }?;
        if self
            .content
            .front()
            .is_some_and(|page| page.order < entry.order)
        {
            self.burst += 1;
        }
        Some(entry)
    }
}

impl Queued {
    fn refund(&self, state: &mut QueueState, bytes: usize) {
        state.bytes -= bytes;
        self.global.total.fetch_sub(bytes, Ordering::SeqCst);
    }

    fn expire(&self, state: &mut QueueState) {
        while let Some(frame) = state.live.front()
            && matches!(frame.kind, Kind::Live { at, .. } if at.elapsed() >= LIVE_AGE)
        {
            self.drop_oldest(state);
        }
    }

    fn drop_oldest(&self, state: &mut QueueState) {
        if let Some(old) = state.live.pop_front() {
            self.refund(state, old.message.cost());
            Stage::StaleAudio.count();
        }
    }

    fn pop(&self) -> Option<Entry> {
        let mut state = self.state.lock();
        if self.closed.is_cancelled() {
            return None;
        }
        self.expire(&mut state);
        let item = state.pop()?;
        self.refund(&mut state, item.message.cost());
        Some(item)
    }

    /// Gives this queue's bytes back to the server's budget and closes it.
    pub(super) fn release(&self, state: &mut QueueState) {
        if !self.closed.is_cancelled() {
            self.global.total.fetch_sub(state.bytes, Ordering::SeqCst);
            *state = QueueState::default();
            self.closed.cancel();
        }
    }
}

/// The sending end of a connection's outgoing queue. The queue is counted
/// in bytes, not messages: a client that stops reading must not make the
/// server hold on to everything sent its way (one vault is half a
/// megabyte). Past the budget the connection is closed, and the client
/// can come back and fetch what it missed.
#[derive(Clone)]
pub struct OutTx {
    tx: mpsc::Sender<()>,
    queued: Arc<Queued>,
}

/// The writer's end of a connection's outgoing queue.
pub struct OutRx {
    rx: mpsc::Receiver<()>,
    queued: Arc<Queued>,
}

/// A connection's outgoing queue, holding at most `budget` bytes, and
/// counted in the server's `global` budget too.
pub fn out_queue(budget: usize, global: &Arc<SendBudget>) -> (OutTx, OutRx) {
    let (tx, rx) = mpsc::channel(1);
    let queued = Arc::new(Queued {
        id: global.next_id.fetch_add(1, Ordering::SeqCst),
        budget,
        state: Mutex::new(QueueState::default()),
        closed: CancellationToken::new(),
        global: global.clone(),
    });
    global
        .queues
        .lock()
        .insert(queued.id, Arc::downgrade(&queued));
    (
        OutTx {
            tx,
            queued: queued.clone(),
        },
        OutRx { rx, queued },
    )
}

impl OutTx {
    /// Queue a reliable message or Echo playback in order.
    #[allow(clippy::result_unit_err)]
    pub fn send(&self, msg: Outbound) -> Result<(), ()> {
        self.enqueue(msg, Kind::Ordered)
    }

    pub(crate) fn room(&self, event: &hermod_proto::RoomEvent, text: String) -> Result<(), ()> {
        use hermod_proto::RoomEvent;
        let kind = match event {
            RoomEvent::Message { .. }
            | RoomEvent::History { .. }
            | RoomEvent::Missed { .. }
            | RoomEvent::Turn { .. } => Kind::Content,
            RoomEvent::TalkGranted { stream, press, .. } => Kind::Grant {
                stream: *stream,
                press: *press,
            },
            RoomEvent::TalkEnded {
                room,
                stream,
                tail: hermod_proto::voice::TalkTail::Cut,
                reason,
            } => {
                if let Some(press) = self.cut(*stream) {
                    // The grant was still queued. Answer that press without
                    // ever telling the device to start its microphone.
                    let refused = crate::rooms::turned_away(
                        crate::rooms::ReplyTo::Talk(room.clone(), press),
                        reason.clone().unwrap_or_else(|| "The turn ended.".into()),
                    );
                    // The refusal identifies the press. The original cut
                    // below still identifies the stream and its stop reason.
                    self.enqueue(Outbound::Text(crate::rooms::wrap(&refused)), Kind::Floor)?;
                }
                Kind::Floor
            }
            RoomEvent::TalkStarted { .. }
            | RoomEvent::TalkEnded { .. }
            | RoomEvent::Busy { .. }
            | RoomEvent::ListenOnly { press: Some(_), .. }
            | RoomEvent::Error { press: Some(_), .. } => Kind::Floor,
            _ => Kind::Ordered,
        };
        self.enqueue(Outbound::Text(text), kind)
    }

    /// Once a turn is cut, neither a waiting grant nor its unsent
    /// datagrams can still be handed to the writer.
    pub(crate) fn cut(&self, stream: u32) -> Option<u32> {
        let q = &self.queued;
        let mut state = q.state.lock();
        if q.closed.is_cancelled() {
            return None;
        }
        let mut refund = 0;
        state.live.retain(|e| {
            if matches!(e.kind, Kind::Live { stream: s, .. } if s == stream) {
                refund += e.message.cost();
                return false;
            }
            true
        });
        let mut press = None;
        state.ordered.retain(|e| {
            if let Kind::Grant {
                stream: s,
                press: p,
            } = e.kind
                && s == stream
            {
                refund += e.message.cost();
                press = Some(p);
                return false;
            }
            true
        });
        if refund != 0 {
            q.refund(&mut state, refund);
        }
        press
    }

    pub(crate) fn live(&self, stream: u32, frame: bytes::Bytes) {
        let _ = self.enqueue(
            Outbound::Binary(frame),
            Kind::Live {
                stream,
                at: tokio::time::Instant::now(),
            },
        );
    }

    fn enqueue(&self, msg: Outbound, kind: Kind) -> Result<(), ()> {
        let q = &self.queued;
        let cost = msg.cost();
        let live = matches!(kind, Kind::Live { .. });
        loop {
            let mut state = q.state.lock();
            if q.closed.is_cancelled() {
                return Err(());
            }
            q.expire(&mut state);
            while !state.live.is_empty()
                && ((live && state.live.len() >= LIVE_LIMIT) || state.bytes + cost > q.budget)
            {
                q.drop_oldest(&mut state);
            }
            if state.bytes + cost > q.budget {
                if matches!(msg, Outbound::Binary(_)) {
                    Stage::OverBudget.count();
                }
                if !live {
                    q.release(&mut state);
                }
                return Err(());
            }
            // Reserve atomically across connections. Never hold this
            // queue's lock while looking for the fullest one.
            if q.global
                .total
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |total| {
                    (total + cost <= q.global.limit).then_some(total + cost)
                })
                .is_err()
            {
                if live {
                    Stage::OverBudget.count();
                    return Err(());
                }
                drop(state);
                q.global.shed(q, cost);
                continue;
            }
            state.bytes += cost;
            state.push(msg, kind);
            // One consumer. A full channel already has the wakeup we need.
            // Dropping the last sender still lets the writer drain and stop.
            let _ = self.tx.try_send(());
            return Ok(());
        }
    }
}

impl OutRx {
    #[cfg(test)]
    pub(crate) fn try_next(&mut self) -> Option<Outbound> {
        self.queued.pop().map(|e| e.message)
    }

    pub async fn recv(&mut self) -> Option<Outbound> {
        self.next_write().await.map(|(msg, _)| msg)
    }

    /// Return whether live datagrams can pass this particular stream
    /// write. Never pass a grant, turn start, key change, Echo, or close.
    pub(crate) async fn next_write(&mut self) -> Option<(Outbound, bool)> {
        loop {
            tokio::task::consume_budget().await;
            if let Some(entry) = self.queued.pop() {
                if matches!(entry.message, Outbound::Binary(_)) {
                    entry.queued.record(Stage::OutputQueue);
                }
                return Some((entry.message, matches!(entry.kind, Kind::Content)));
            }
            tokio::select! {
                _ = self.queued.closed.cancelled() => return None,
                msg = self.rx.recv() => msg?,
            }
        }
    }

    /// While an independent stream write is pending, offer only live
    /// sound at the front. Keep it charged and in place until Quinn
    /// accepts it. If it needs stream fallback it retains its position.
    pub(crate) async fn datagram(&mut self) -> Option<(u64, bytes::Bytes)> {
        loop {
            tokio::task::consume_budget().await;
            {
                let q = &self.queued;
                let mut state = q.state.lock();
                if q.closed.is_cancelled() {
                    return None;
                }
                q.expire(&mut state);
                if let Some(e) = state.next_foreground()
                    && matches!(e.kind, Kind::Live { .. })
                    && let Outbound::Binary(frame) = &e.message
                {
                    return Some((e.order, frame.clone()));
                }
            }
            self.rx.recv().await?;
        }
    }

    pub(crate) fn handed_off(&self, order: u64, handoff: Start) {
        let q = &self.queued;
        let mut state = q.state.lock();
        // An overflow, cut or expiry may already have removed this
        // exact packet during handoff. Never pop its replacement.
        if !q.closed.is_cancelled()
            && state.live.front().is_some_and(|e| e.order == order)
            && let Some(item) = state.live.pop_front()
        {
            q.refund(&mut state, item.message.cost());
            drop(state);
            item.queued.until(handoff, Stage::OutputQueue);
        }
    }

    pub(crate) fn closed(&self) -> CancellationToken {
        self.queued.closed.clone()
    }

    /// Whether the queue ran over its budget, or the server's.
    pub fn over_budget(&self) -> bool {
        self.queued.closed.is_cancelled()
    }

    /// Finishes once the queue runs over its budget: a writer stuck on a
    /// client that stopped reading waits on this as well, to stop at once.
    pub async fn overflowed(&self) {
        self.queued.closed.cancelled().await
    }
}

impl Drop for OutRx {
    fn drop(&mut self) {
        let q = &self.queued;
        // Whatever is still queued goes with the receiver, and nothing
        // more may be queued.
        q.release(&mut q.state.lock());
        q.global.queues.lock().remove(&q.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use hermod_proto::{RoomEvent, voice::TalkTail};

    fn queue() -> (Arc<SendBudget>, OutTx, OutRx) {
        let global = SendBudget::new(1 << 20);
        let (tx, rx) = out_queue(1 << 18, &global);
        (global, tx, rx)
    }

    fn page(tx: &OutTx, name: &str) {
        tx.room(
            &RoomEvent::History {
                room: "Lobby".into(),
                messages: Vec::new(),
                more: false,
            },
            name.into(),
        )
        .unwrap();
    }

    fn end(tx: &OutTx, stream: u32, tail: TalkTail) {
        tx.room(
            &RoomEvent::TalkEnded {
                room: "Den".into(),
                stream,
                tail,
                reason: None,
            },
            "end".into(),
        )
        .unwrap();
    }

    fn text(rx: &mut OutRx, expected: &str) {
        assert!(matches!(rx.try_next(), Some(Outbound::Text(s)) if s == expected));
    }

    fn frame(rx: &mut OutRx, expected: u8) {
        assert!(matches!(rx.try_next(), Some(Outbound::Binary(b)) if b[..] == [expected]));
    }

    #[tokio::test]
    async fn a_turn_passes_pages_in_order_but_never_a_binding_or_close() {
        let (global, tx, mut rx) = queue();
        page(&tx, "first");
        tx.send(Outbound::Text("binding".into())).unwrap();
        page(&tx, "second");
        tx.room(
            &RoomEvent::TalkStarted {
                room: "Den".into(),
                stream: 7,
                from: 1,
                note: Vec::new(),
            },
            "start".into(),
        )
        .unwrap();
        tx.live(7, Bytes::from_static(&[0]));
        tx.live(7, Bytes::from_static(&[1]));
        end(&tx, 7, TalkTail::FinalSeq(1));
        tx.send(Outbound::GoingAway).unwrap();
        drop(tx);
        text(&mut rx, "first");
        text(&mut rx, "binding");
        text(&mut rx, "start");
        frame(&mut rx, 0);
        frame(&mut rx, 1);
        text(&mut rx, "end");
        text(&mut rx, "second");
        assert!(matches!(rx.recv().await, Some(Outbound::GoingAway)));
        assert!(rx.recv().await.is_none());
        assert_eq!(global.queued(), 0);
    }

    #[test]
    fn a_grant_passes_text_and_history_without_reordering_them() {
        let (global, tx, mut rx) = queue();
        let message = RoomEvent::Message {
            room: "Lobby".into(),
            seq: 1,
            at: 1,
            data: Vec::new(),
            kept: None,
        };
        tx.room(&message, "first".into()).unwrap();
        page(&tx, "page");
        tx.room(
            &RoomEvent::TalkGranted {
                room: "Den".into(),
                press: 2,
                stream: 7,
            },
            "grant".into(),
        )
        .unwrap();
        text(&mut rx, "grant");
        text(&mut rx, "first");
        text(&mut rx, "page");
        assert_eq!(global.queued(), 0);
    }

    #[tokio::test]
    async fn continuous_speech_leaves_room_for_history_and_echo_stays_ordered() {
        let (global, tx, mut rx) = queue();
        page(&tx, "first");
        page(&tx, "second");
        for i in 0..=BURST {
            tx.live(7, Bytes::from(vec![i as u8]));
        }
        tx.send(Outbound::Binary(Bytes::from_static(&[90])))
            .unwrap();
        for i in 0..BURST {
            frame(&mut rx, i as u8);
        }
        text(&mut rx, "first");
        frame(&mut rx, BURST as u8);
        text(&mut rx, "second");
        frame(&mut rx, 90);
        assert_eq!(global.queued(), 0);
    }

    /// A network burst can reach the relay in one scheduling turn.
    /// Hold the writer still, with no elapsed time or byte pressure.
    #[tokio::test(start_paused = true)]
    async fn a_permitted_voice_burst_reaches_the_listener_from_packet_zero() {
        use crate::throttle::FRAME_BURST;
        use hermod_proto::AudioDown;

        for (packets, size) in [
            (71, 105),
            (100, 165),
            (FRAME_BURST, 105),
            (FRAME_BURST, 135),
            (100, 225),
        ] {
            let (global, tx, mut rx) = queue();
            for seq in 0..packets {
                let frame = AudioDown {
                    stream: 7,
                    seq,
                    payload: vec![0; size],
                };
                tx.live(7, frame.encode().into());
            }
            drop(tx);
            for seq in 0..packets {
                let Some(Outbound::Binary(frame)) = rx.recv().await else {
                    panic!("missing frame {seq} of {packets}");
                };
                let heard = AudioDown::decode(&frame).unwrap();
                assert_eq!(heard.seq, seq, "burst of {packets} frames");
                assert_eq!(heard.stream, 7);
            }
            assert!(rx.recv().await.is_none());
            assert_eq!(global.queued(), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fresh_frames_after_the_burst_do_not_displace_its_start() {
        use crate::throttle::{FRAME_BURST, FRAMES_PER_SECOND};

        let (global, tx, mut rx) = queue();
        for _ in 0..FRAME_BURST {
            tx.live(7, Bytes::from_static(&[1]));
        }
        // A fifth of a second's new allowance, before anything expires.
        tokio::time::advance(Duration::from_millis(200)).await;
        for _ in 0..FRAMES_PER_SECOND / 5 {
            tx.live(7, Bytes::from_static(&[2]));
        }
        for _ in 0..FRAME_BURST {
            frame(&mut rx, 1);
        }
        for _ in 0..FRAMES_PER_SECOND / 5 {
            frame(&mut rx, 2);
        }
        assert_eq!(global.queued(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_newest_live_frames_wait_and_expiry_refunds_both_budgets() {
        let (global, tx, mut rx) = queue();
        for i in 0..=LIVE_LIMIT {
            tx.live(7, Bytes::from(vec![i as u8]));
        }
        assert_eq!(
            global.queued(),
            LIVE_LIMIT * (1 + super::super::QUEUED_OVERHEAD)
        );
        frame(&mut rx, 1);
        tokio::time::advance(LIVE_AGE).await;
        tx.live(8, Bytes::from_static(&[99]));
        frame(&mut rx, 99);
        tx.live(8, Bytes::from_static(&[100]));
        tokio::time::advance(LIVE_AGE).await;
        assert!(rx.try_next().is_none());
        assert_eq!(global.queued(), 0);
        assert_eq!(tx.queued.state.lock().bytes, 0);
    }

    #[tokio::test]
    async fn a_cut_retracts_only_its_unsent_frames_and_refuses_a_waiting_grant() {
        let (global, tx, mut rx) = queue();
        tx.room(
            &RoomEvent::TalkGranted {
                room: "Den".into(),
                press: 12,
                stream: 7,
            },
            "grant".into(),
        )
        .unwrap();
        tx.live(8, Bytes::from_static(&[2]));
        end(&tx, 7, TalkTail::Cut);
        frame(&mut rx, 2);
        let Some(Outbound::Text(answer)) = rx.try_next() else {
            panic!("missing floor reply")
        };
        assert!(matches!(
            hermod_proto::ServerMessage::from_json(&answer).unwrap(),
            hermod_proto::ServerMessage::Room {
                event: RoomEvent::Error {
                    press: Some(12),
                    ..
                }
            }
        ));
        text(&mut rx, "end");
        assert!(rx.try_next().is_none());
        tx.live(8, Bytes::from_static(&[3]));
        let (order, _) = rx.datagram().await.unwrap();
        tx.live(9, Bytes::from_static(&[4]));
        end(&tx, 8, TalkTail::Cut);
        rx.handed_off(order, Start::now());
        frame(&mut rx, 4);
        text(&mut rx, "end");
        assert_eq!(global.queued(), 0);
    }

    #[test]
    fn simultaneous_listeners_cannot_reserve_the_same_global_bytes() {
        let one = super::super::QUEUED_OVERHEAD + 1;
        let global = SendBudget::new(one);
        let (a, mut first) = out_queue(1024, &global);
        let (b, mut second) = out_queue(1024, &global);
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for tx in [&a, &b] {
                let start = &barrier;
                scope.spawn(move || {
                    start.wait();
                    tx.live(1, Bytes::from_static(&[1]));
                });
            }
        });
        assert_eq!(global.queued(), one);
        assert_ne!(first.try_next().is_some(), second.try_next().is_some());
        assert_eq!(global.queued(), 0);
        assert!(!first.over_budget() && !second.over_budget());
    }

    #[tokio::test]
    async fn a_canceled_grant_cannot_start_a_mic_or_cancel_the_next_turn() {
        let (global, tx, mut rx) = queue();
        page(&tx, "history");
        for stream in [7, 8] {
            tx.room(
                &RoomEvent::TalkGranted {
                    room: "Den".into(),
                    press: stream + 1,
                    stream,
                },
                format!("grant {stream}"),
            )
            .unwrap();
        }
        assert_eq!(tx.cut(7), Some(8));
        assert_eq!(tx.cut(7), None);
        text(&mut rx, "grant 8");
        text(&mut rx, "history");
        assert_eq!(global.queued(), 0);
    }

    #[tokio::test]
    async fn a_full_live_budget_preserves_reliable_output_and_another_listener() {
        let global = SendBudget::new(1024);
        let (tx, mut slow) = out_queue(160, &global);
        let (fast, mut other) = out_queue(512, &global);
        page(&tx, "history");
        tx.live(1, Bytes::from(vec![0; 80]));
        fast.live(1, Bytes::from_static(&[4]));
        frame(&mut other, 4);
        text(&mut slow, "history");
        assert!(!slow.over_budget());
        assert!(slow.try_next().is_none());
        assert_eq!(global.queued(), 0);
    }
}
