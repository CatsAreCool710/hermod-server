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
            room: r.clone(),
            note: b"sealed".to_vec(),
            quality: VoiceQuality::Standard,
            admin: None,
            owner: None,
        },
    )
    .await;
    assert!(
        events(&mut inbox)
            .iter()
            .any(|e| matches!(e, RoomEvent::TalkGranted{ room, .. } if room == &r))
    );
    let (recording, permit) = {
        let mut rooms = server.rooms.lock();
        let packet = AudioUp {
            seq: 0,
            payload: vec![7; 24],
        }
        .encode();
        rooms.audio(conn, &packet, Instant::now());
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
