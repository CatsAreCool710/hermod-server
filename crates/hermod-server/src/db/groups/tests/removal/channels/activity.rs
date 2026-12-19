//! Count database work independently of the time spent waiting for it.
use super::*;
use crate::db::{Permit, Window};
use hermod_proto::due::Due;

async fn sender(db: &Db, room: &str, member: &Member) -> anyhow::Result<Permit> {
    db.send_permit(room, member.user, Some(&member.session), None)
        .await?
        .context("expected send permit")
}

// Only for single-connection pools. total_changes is
// connection local, and counts even an UPDATE that sets the same value.
async fn counts(db: &Db) -> anyhow::Result<(usize, i64)> {
    let rows = sqlx::query_scalar("SELECT total_changes()")
        .fetch_one(&db.pool)
        .await?;
    Ok((db.writers.load(std::sync::atomic::Ordering::Relaxed), rows))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activity_takes_one_writer_per_interval_and_shares_the_text_writer() -> anyhow::Result<()> {
    let (state, room, kim, bo, _) = joined_public("bo").await?;
    let db = &state.db;
    let r = room.id();
    let kim = sender(db, &r, &kim).await?;
    let bo = sender(db, &r, &bo).await?;
    let (writers, rows) = counts(db).await?;
    db.note_said(&kim, 100).await?;
    db.note_said(&bo, 109).await?;
    db.note_said(&kim, 117).await?;
    assert_eq!(counts(db).await?, (writers + 1, rows + 1));
    assert!(!db.request_refresh(&r, Some(1), 159, 60).await?);
    assert!(db.request_refresh(&r, Some(1), 160, 60).await?);

    // Both senders saw the cleared bit. Bo gets the writer first.
    assert_eq!(
        kim.activity(&mut *db.pool.acquire().await?).await?,
        Some(false)
    );
    db.note_said(&bo, 160).await?;
    let (writers, rows) = counts(db).await?;
    let mut tx = db.begin_write().await?;
    assert!(Db::mark_activity(&mut tx, &kim, 161).await?);
    tx.commit().await?;
    db.note_said(&kim, 162).await?;
    assert_eq!(counts(db).await?, (writers + 1, rows));
    // The earlier request is still outstanding. Don't duplicate it.
    assert!(!db.request_refresh(&r, Some(1), 220, 60).await?);
    assert_eq!(db.dues(&r).await?, [(1, Due::Refresh)]);
    let epoch = db.room_epoch(&r).await?.unwrap();
    let two = Window { since: 0, count: 2 };
    // A failed item insert must roll back the mark and its sequence.
    sqlx::query(
        "CREATE TRIGGER fail_item BEFORE INSERT ON room_items
        BEGIN SELECT RAISE(ABORT,'failed item'); END",
    )
    .execute(&db.pool)
    .await?;
    let error = db
        .store_message(&bo, None, 221, epoch, b"sealed", two)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("failed item"));
    sqlx::query("DROP TRIGGER fail_item")
        .execute(&db.pool)
        .await?;
    assert!(db.refreshes_due(280, 60).await?.is_empty());
    let (writers, rows) = counts(db).await?;
    assert_eq!(
        db.store_message(&bo, None, 221, epoch, b"sealed", two)
            .await?,
        Some(1)
    );
    // One sequence, one item, one mark. The next item needs only two.
    assert_eq!(counts(db).await?, (writers + 1, rows + 3));
    assert_eq!(
        db.store_message(&kim, None, 222, epoch, b"second", two)
            .await?,
        Some(2)
    );
    assert_eq!(counts(db).await?, (writers + 2, rows + 5));
    // Above the limit, the same writer also removes the oldest text.
    assert_eq!(
        db.store_message(&bo, None, 223, epoch, b"third", two)
            .await?,
        Some(3)
    );
    assert_eq!(counts(db).await?, (writers + 3, rows + 8));
    let frames = [vec![7; 24]];
    let record = |at| crate::db::NewTurn {
        room: &r,
        owner: None,
        at,
        note: b"note",
        frames: &frames,
        epoch,
        millis: 1000,
    };
    let one = Window { since: 0, count: 1 };
    assert_eq!(
        db.store_turn_from(record(224), &kim, one)
            .await?
            .unwrap()
            .seq,
        4
    );
    assert_eq!(
        db.store_turn_from(record(225), &bo, one)
            .await?
            .unwrap()
            .seq,
        5
    );
    assert_eq!(counts(db).await?, (writers + 5, rows + 13));
    let stored: Vec<i64> =
        sqlx::query_scalar("SELECT seq FROM room_items WHERE room=? ORDER BY seq")
            .bind(&r)
            .fetch_all(&db.pool)
            .await?;
    assert_eq!(stored, [2, 3, 5]);
    assert_eq!(db.refreshes_due(280, 60).await?, [(r, Some(1))]);
    Ok(())
}

// Two independent single-connection pools on the same WAL database.
// A barrier starts the two tasks together. Whichever observes the first
// commit can avoid the writer. If both read first, the loser rechecks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_activity_changes_one_row_across_two_connections() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("concurrent.db");
    let db = Db::open_with_backup(&path, 1, false).await?;
    let started = channel_in(db.clone(), "bo", false, false).await?;
    let (_state, room, kim, bo, _) = join_second(started).await?;
    let other = Db::open_with_backup(&path, 1, false).await?;
    let kim = sender(&db, &room.id(), &kim).await?;
    let bo = sender(&other, &room.id(), &bo).await?;
    let ready = Arc::new(tokio::sync::Barrier::new(2));
    let send = |db: Db, permit: Permit| {
        let ready = ready.clone();
        tokio::spawn(async move {
            ready.wait().await;
            db.note_said(&permit, 100).await
        })
    };
    let before = counts(&db).await?;
    let other_before = counts(&other).await?;
    let (a, b) = tokio::try_join!(send(db.clone(), kim), send(other.clone(), bo))?;
    a?;
    b?;
    let after = counts(&db).await?;
    let other_after = counts(&other).await?;
    assert_eq!((after.1 - before.1) + (other_after.1 - other_before.1), 1);
    let writers = (after.0 - before.0) + (other_after.0 - other_before.0);
    assert!((1..=2).contains(&writers));
    assert_eq!(db.refreshes_due(160, 60).await?, [(room.id(), Some(1))]);
    other.close().await;
    db.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activity_survives_failed_refresh_publication_and_restart() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("activity.db");
    let db = Db::open(&path).await?;
    let started = channel_in(db.clone(), "bo", false, false).await?;
    let (state, room, kim, bo, _) = join_second(started).await?;
    let r = room.id();
    let kim = sender(&db, &r, &kim).await?;
    let bo = sender(&db, &r, &bo).await?;
    db.note_said(&kim, 100).await?;
    // Abort between resetting the clock and committing the durable due.
    sqlx::query(
        "CREATE TRIGGER fail_refresh BEFORE INSERT ON room_dues
        BEGIN SELECT RAISE(ABORT,'failed refresh'); END",
    )
    .execute(&db.pool)
    .await?;
    let error = db.request_refresh(&r, Some(1), 160, 60).await.unwrap_err();
    assert!(error.to_string().contains("failed refresh"));
    sqlx::query("DROP TRIGGER fail_refresh")
        .execute(&db.pool)
        .await?;
    assert_eq!(db.refreshes_due(160, 60).await?, [(r.clone(), Some(1))]);
    assert!(db.dues(&r).await?.is_empty());
    assert!(db.request_refresh(&r, Some(1), 160, 60).await?);
    // Simulate failure to publish. No carrier has seen the request.
    let mut tx = db.begin_write().await?;
    assert!(Db::mark_activity(&mut tx, &kim, 160).await?);
    tx.rollback().await?;
    assert!(db.refreshes_due(220, 60).await?.is_empty());
    db.note_said(&bo, 160).await?;
    // A stale sweep cannot clear Bo's mark in the new interval.
    assert!(!db.request_refresh(&r, Some(1), 160, 60).await?);
    drop(state);
    db.close().await;
    let db = Db::open(&path).await?;
    assert_eq!(db.dues(&r).await?, [(1, Due::Refresh)]);
    db.dues_done(&r, &[1]).await?;
    assert!(db.refreshes_due(219, 60).await?.is_empty());
    assert_eq!(db.refreshes_due(220, 60).await?, [(r.clone(), Some(1))]);
    assert!(db.request_refresh(&r, Some(1), 220, 60).await?);
    assert_eq!(db.dues(&r).await?, [(2, Due::Refresh)]);
    db.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activity_cannot_follow_a_move_or_name_reuse() -> anyhow::Result<()> {
    let Started {
        server,
        room,
        kim,
        at,
        key,
        staff,
        ..
    } = public_room("bo", false).await?;
    let db = &server.db;
    let r = room.id();
    let old = sender(db, &r, &kim).await?;
    // Isolate each part of the lifetime even when the room name and
    // generation still match. Roll the fixture back before the real move.
    for sql in [
        "UPDATE authority_heads SET host='other.example.org'",
        "UPDATE authority_heads SET origin=randomblob(32)",
        "UPDATE authority_heads SET creation=randomblob(16)",
        "UPDATE public_heads SET mls_group=randomblob(32)",
    ] {
        let mut tx = db.begin_write().await?;
        sqlx::query(sql).execute(&mut *tx).await?;
        assert!(!Db::mark_activity(&mut tx, &old, 100).await?);
        tx.rollback().await?;
    }
    let moving = Moving {
        db: db.clone(),
        member: kim,
        room: r.clone(),
        epoch: at.epoch,
    };
    let next = RoomKey::for_channel("lobby", HOST, Reach::Federated).id();
    assert_eq!(moving.to(&next, Some("lobby"), false).await, Ok(false));
    db.note_said(&old, 100).await?;
    assert!(db.refreshes_due(i64::MAX, 0).await?.is_empty());
    assert!(db.close_channel(&next).await?.is_some());
    db.note_said(&old, 100).await?;
    assert!(db.refreshes_due(i64::MAX, 0).await?.is_empty());

    assert!(
        db.create_channel(
            "den",
            HOST,
            &staff,
            crate::db::public::operator(db).await,
            Reach::Federated
        )
        .await?
        .unwrap()
        .is_some()
    );
    let group = Device::open(None)
        .await?
        .fresh_group(&room, at.group.generation + 1)?;
    let mut kim = another_phone(db, &moving.member, &group).await?;
    start_for(&server, &room, &mut kim, group, &key).await?;
    let fresh = sender(db, &r, &kim).await?;
    let (writers, rows) = counts(db).await?;
    db.note_said(&old, 100).await?;
    assert_eq!(counts(db).await?, (writers, rows));
    // Also cover a replacement between an initial read and the writer.
    let mut tx = db.begin_write().await?;
    assert!(!Db::mark_activity(&mut tx, &old, 100).await?);
    tx.commit().await?;
    assert_eq!(
        db.store_message(
            &old,
            None,
            100,
            at.epoch,
            b"late",
            Window::text(hermod_proto::Retention::ANY, 100)
        )
        .await?,
        None
    );
    // A queued recording may have the same epoch as the new group.
    assert_eq!(db.room_epoch(&r).await?, Some(old.epoch()));
    assert!(
        db.store_turn_from(
            crate::db::NewTurn {
                room: &r,
                owner: None,
                at: 100,
                note: b"late",
                frames: &[vec![7; 24]],
                epoch: old.epoch(),
                millis: 1000,
            },
            &old,
            Window::voice(hermod_proto::Retention::ANY, 100)
        )
        .await?
        .is_none()
    );
    assert_eq!(db.last_seq(&r).await?, 0);
    assert!(db.refreshes_due(i64::MAX, 0).await?.is_empty());
    db.note_said(&fresh, 100).await?;
    assert_eq!(db.refreshes_due(160, 60).await?, [(r, Some(2))]);
    Ok(())
}
