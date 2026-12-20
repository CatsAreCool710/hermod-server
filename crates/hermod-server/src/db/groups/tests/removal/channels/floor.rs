use super::super::nominations::{connect, events};
use super::*;
use crate::{
    db::{Permit, Window},
    history, rooms,
};
use hermod_proto::{
    AudioUp, Retention, RoomEvent, RoomRequest,
    moderation::{PacketLength, VoiceQuality},
};
use std::time::Instant;

/// Exercise the request handler and the recording worker's storage path
/// without depending on the minimum real-time duration of a turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_floor_and_recording_share_the_checked_epoch_and_admission() -> anyhow::Result<()> {
    let Started {
        server,
        room,
        mut kim,
        key,
        ..
    } = start_public().await?;
    let draft = renewal(&server, &mut kim, &room).await?;
    let at = kim.commit(&server.db, &room, &key, &draft).await?;
    let r = room.id();
    let (conn, _, mut inbox) = connect(&server, &kim, &room).await?;
    server.rooms.lock().set_retention(&r, Retention::ANY, true);
    rooms::handle(
        &server,
        conn,
        kim.user,
        false,
        &[],
        RoomRequest::TalkStart {
            press: 1,
            room: r.clone(),
            note: b"sealed".to_vec(),
            quality: VoiceQuality::Standard,
            admin: None,
            owner: None,
        },
    )
    .await;
    let stream = events(&mut inbox)
        .into_iter()
        .find_map(|event| match event {
            RoomEvent::TalkGranted {
                room,
                stream,
                press: 1,
            } if room == r => Some(stream),
            _ => None,
        })
        .expect("no grant");
    let (recording, permit) = {
        let mut rooms = server.rooms.lock();
        let packet = AudioUp {
            stream,
            seq: 0,
            payload: vec![7; 24],
        };
        rooms.audio(conn, packet, Instant::now(), true);
        let saved = rooms.take_recording(&r).unwrap();
        rooms.talk_end(conn, rooms::End::Release);
        saved
    };
    assert_eq!(permit.epoch(), at.epoch);
    assert_eq!(permit.admission().group, at.group);
    assert_eq!(permit.admission().device, kim.device.id());
    // A different admission in the same leaf cannot receive this
    // recording, even if neither the group nor the epoch changed.
    let mut tx = server.db.begin_write().await?;
    let mut replaced = permit.admission().clone();
    replaced.admitted = Some(at.epoch);
    assert_ne!(&replaced, permit.admission());
    sqlx::query("UPDATE group_admissions SET admission=? WHERE room=? AND leaf=?")
        .bind(serde_json::to_vec(&replaced)?)
        .bind(&r)
        .bind(replaced.leaf)
        .execute(&mut *tx)
        .await?;
    assert!(!permit.matches_recording(&mut tx, &r, at.epoch).await?);
    tx.rollback().await?;
    history::store_recording(&server, recording, &permit).await?;
    let window = Window::voice(Retention::ANY, history::now());
    let kept = server.db.turn(&r, 1, window).await?.unwrap();
    assert_eq!(kept.epoch, at.epoch);
    assert_eq!(kept.frames, [vec![7; 24]]);
    Ok(())
}

fn refused_before_grant(server: &AppState, conn: rooms::RoomConnId, r: &str, permit: &Permit) {
    let mut rooms = server.rooms.lock();
    rooms.stop_paused();
    let grant = permit.send(|| {
        rooms.talk_start(
            conn,
            1,
            r,
            permit,
            vec![],
            None,
            None,
            VoiceQuality::Standard,
            (VoiceQuality::High, PacketLength::default()),
        )
    });
    assert!(grant.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewal_or_departure_between_check_and_grant_refuses_the_turn() -> anyhow::Result<()> {
    let (server, room, mut kim, bo, place) = joined_public("bo").await?;
    let r = room.id();
    let (conn, _, mut inbox) = connect(&server, &kim, &room).await?;
    let db = &server.db;
    let old = db
        .send_permit(&r, kim.user, Some(&kim.session), None)
        .await?
        .unwrap();
    let draft = renewal(&server, &mut kim, &room).await?;
    let key = server.key_log.current_proposer().await?;
    let at = kim.commit(db, &room, &key, &draft).await?;
    assert_eq!(old.epoch() + 1, at.epoch);
    refused_before_grant(&server, conn, &r, &old);
    let fresh = db
        .send_permit(&r, kim.user, Some(&kim.session), None)
        .await?
        .unwrap();
    assert_eq!(fresh.epoch(), at.epoch);
    let signed = bo.device.depart(&place).unwrap();
    assert!(db.departure(&place, signed, bo.user, HOST).await?.is_some());
    refused_before_grant(&server, conn, &r, &fresh);
    assert!(
        !events(&mut inbox)
            .iter()
            .any(|e| matches!(e, RoomEvent::TalkGranted { .. }))
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_missing_packet_of_this_grant_reaches_the_original_subscriptions()
-> anyhow::Result<()> {
    use crate::hub::{Outbound, SendBudget, out_queue};
    use crate::uplink::Route;
    use hermod_proto::ServerMessage;
    use hermod_proto::voice::TalkTail;
    let Started {
        server,
        room,
        mut kim,
        key,
        ..
    } = start_public().await?;
    let draft = renewal(&server, &mut kim, &room).await?;
    kim.commit(&server.db, &room, &key, &draft).await?;
    let r = room.id();
    let (conn, _, mut inbox) = connect(&server, &kim, &room).await?;
    let listener = |name: &str| {
        let (tx, rx) = out_queue(1 << 20, &SendBudget::new(1 << 24));
        let mut all = server.rooms.lock();
        let id = all.connect(
            rooms::Sink::Device(tx),
            format!("{name}@example.org"),
            -1,
            None,
        );
        all.open(id, &r, room.auth_key().to_vec(), None, 10)
            .unwrap();
        (id, rx)
    };
    let (_, mut heard) = listener("sam");
    let (other, mut reopened) = listener("bo");
    let start = async |press| {
        rooms::handle(
            &server,
            conn,
            kim.user,
            false,
            &[],
            RoomRequest::TalkStart {
                press,
                room: r.clone(),
                note: b"sealed".to_vec(),
                quality: VoiceQuality::Standard,
                admin: None,
                owner: None,
            },
        )
        .await;
    };
    start(1).await;
    let grant = |rx: &mut crate::hub::OutRx, expected| {
        events(rx)
            .into_iter()
            .find_map(|e| match e {
                RoomEvent::TalkGranted { press, stream, .. } if press == expected => Some(stream),
                _ => None,
            })
            .expect("expected floor")
    };
    let first = grant(&mut inbox, 1);
    let packet = |stream, seq| AudioUp {
        stream,
        seq,
        payload: vec![7; 20],
    };
    let route = Route::Device { quic: true };
    // The storage provider needs the multi-thread runtime. Keep only
    // the packet interleaving on a current-thread clock we can freeze.
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .start_paused(true)
                    .build()
                    .unwrap()
                    .block_on(async {
                        {
                            let mut all = server.rooms.lock();
                            all.set_quic(conn);
                            all.audio(conn, packet(first, 0), Instant::now(), true);
                            all.release(&server, conn, first, TalkTail::FinalSeq(2), route);
                            all.audio(conn, packet(first, 2), Instant::now(), false);
                            all.audio(conn, packet(first, 0), Instant::now(), true);
                            all.audio(conn, packet(first + 1, 1), Instant::now(), true);
                            all.cancel(conn, 2);
                            all.release(&server, conn, first + 1, TalkTail::Cut, route);
                            all.leave(other, &r);
                            all.open(other, &r, room.auth_key().to_vec(), None, 10)
                                .unwrap();
                            while reopened.try_next().is_some() {}
                            all.audio(conn, packet(first, 1), Instant::now(), true);
                            all.audio(conn, packet(first, 1), Instant::now(), true);
                        }
                    });
            })
            .join()
            .unwrap()
    });
    let mut passed = Vec::new();
    let mut tails = Vec::new();
    while let Some(msg) = heard.try_next() {
        match msg {
            Outbound::Binary(b) => passed.push(hermod_proto::AudioDown::decode(&b).unwrap().seq),
            Outbound::Text(json) => {
                if let ServerMessage::Room {
                    event: RoomEvent::TalkEnded { stream, tail, .. },
                } = ServerMessage::from_json(&json).unwrap()
                {
                    tails.push((stream, tail));
                }
            }
            _ => {}
        }
    }
    assert_eq!(passed, [0, 1]);
    assert_eq!(tails, [(first, TalkTail::FinalSeq(1))]);
    while let Some(msg) = reopened.try_next() {
        assert!(!matches!(msg, Outbound::Binary(_)));
    }
    start(2).await;
    let second = grant(&mut inbox, 2);
    assert_ne!(first, second);
    let mut all = server.rooms.lock();
    all.release(&server, conn, first, TalkTail::Cut, route);
    all.cancel(conn, 1);
    all.audio(conn, packet(first, 3), Instant::now(), true);
    all.audio(conn, packet(second, 0), Instant::now(), true);
    all.release(&server, conn, second, TalkTail::FinalSeq(0), route);
    assert!(matches!(heard.try_next(), Some(Outbound::Text(_))));
    let Some(Outbound::Binary(frame)) = heard.try_next() else {
        panic!("no new audio")
    };
    assert_eq!(
        hermod_proto::AudioDown::decode(&frame).unwrap().stream,
        second
    );
    assert!(matches!(
        events(&mut heard).as_slice(),
        [RoomEvent::TalkEnded {
            tail: TalkTail::FinalSeq(0),
            ..
        }]
    ));
    Ok(())
}
