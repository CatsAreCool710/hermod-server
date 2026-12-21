//! Connections over QUIC (quinn), the clients' first choice: one stream
//! carries the same messages as the WebSocket, and audio goes as datagrams,
//! so a lost frame is skipped instead of holding up the ones behind it, and
//! a phone that moves from Wi-Fi to mobile data keeps its connection.
//!
//! QUIC reaches the server directly on its own UDP port, not through
//! nginx, so the server does its TLS itself, with either:
//! - certificate files, such as Let's Encrypt's (`quic.cert`, `quic.key`):
//!   clients check them against the system's roots like any HTTPS site,
//!   and renewed files are picked up without a restart; or
//! - with none set, a certificate the server makes for itself and keeps in
//!   the database. Clients learn its SHA-256 from the discovery document
//!   (served over HTTPS) and accept only that certificate.
//!
//! Everything said is end-to-end encrypted inside this anyway.
//!
//! Before anything else, every new connection is sent a QUIC Retry, which
//! costs one round trip: the client must show it receives packets at the
//! address it claims, so a forged address cannot make the server do a
//! handshake or count against someone else. Connections not logged in yet
//! are capped per address (an IPv6 /64 counts as one) and in all, and must
//! finish the handshake and log in within [`LOGIN_TIMEOUT`].

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use std::time::{Duration, SystemTime};

use anyhow::Context;
use base64::Engine;
use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use hermod_proto::{FRAME_BINARY, FRAME_TEXT, MAX_FRAME, QUIC_ALPN};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_util::codec::{FramedRead, FramedWrite, LengthDelimitedCodec};
use tracing::Instrument;

use crate::hub::{Outbound, out_queue};
use crate::voice_timing::{Stage, Start};
use crate::{AppState, INBOUND_QUEUE, Inbound, LOGIN_TIMEOUT, QuicConfig, run_session};

/// The settings the certificate and its key are kept under (DER, base64).
const CERT_SETTING: &str = "quic_cert";
const KEY_SETTING: &str = "quic_key";
/// A connection that has sent nothing, not even a keep-alive, this long is
/// gone.
const IDLE: Duration = Duration::from_secs(90);
const KEEP_ALIVE: Duration = Duration::from_secs(25);
/// The code a stopping server closes QUIC connections with, as a
/// WebSocket's 1001 (going away).
const GOING_AWAY: u32 = 1001;
/// Connections that have not logged in yet, from one address (an IPv6
/// /64), and from everywhere together.
pub(crate) const PRE_LOGIN_PER_ADDRESS: usize = 16;
pub(crate) const PRE_LOGIN_TOTAL: usize = 256;
/// Bytes a client may send ahead on its stream, and on the connection,
/// before the server has taken them. The largest message (1 MiB) still
/// gets through, a window at a time.
const STREAM_WINDOW: u32 = 256 * 1024;
const RECEIVE_WINDOW: u32 = 1024 * 1024;
/// Bytes quinn may hold unacknowledged for one connection.
const SEND_WINDOW: u64 = 1024 * 1024;
/// How often certificate files are checked for a renewal.
const RELOAD_CHECK: Duration = Duration::from_secs(10 * 60);

/// What the discovery document says about QUIC.
#[derive(Debug, Clone)]
pub(crate) struct QuicInfo {
    pub(crate) port: u16,
    /// The self-made certificate's SHA-256, lowercase hex, for clients to
    /// pin. None with certificate files: clients check those normally.
    pub(crate) cert_sha256: Option<String>,
}

/// Hands out the current certificate, which a renewal replaces.
#[derive(Debug)]
struct Current(RwLock<Arc<CertifiedKey>>);

impl ResolvesServerCert for Current {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.read().clone())
    }
}

/// A certificate chain and key from PEM files, as Let's Encrypt writes them
/// (`fullchain.pem`, `privkey.pem`).
fn load_files(cert: &Path, key: &Path, provider: &CryptoProvider) -> anyhow::Result<CertifiedKey> {
    let chain = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("reading {}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("reading {}", cert.display()))?;
    anyhow::ensure!(!chain.is_empty(), "{} holds no certificate", cert.display());
    let key =
        PrivateKeyDer::from_pem_file(key).with_context(|| format!("reading {}", key.display()))?;
    CertifiedKey::from_der(chain, key, provider).context("the key does not fit the certificate")
}

fn modified(paths: &[&PathBuf]) -> Vec<Option<SystemTime>> {
    paths
        .iter()
        .map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok())
        .collect()
}

/// Reloads the certificate files whenever they change.
fn watch_files(current: Arc<Current>, cert: PathBuf, key: PathBuf, provider: Arc<CryptoProvider>) {
    tokio::spawn(async move {
        let mut seen = modified(&[&cert, &key]);
        let mut tick = tokio::time::interval(RELOAD_CHECK);
        loop {
            tick.tick().await;
            let now = modified(&[&cert, &key]);
            if now == seen {
                continue;
            }
            match load_files(&cert, &key, &provider) {
                Ok(fresh) => {
                    *current.0.write() = Arc::new(fresh);
                    seen = now;
                    tracing::info!("loaded the renewed QUIC certificate");
                }
                // Halfway through a renewal, say: try again next time.
                Err(e) => tracing::warn!("reloading the QUIC certificate: {e:#}"),
            }
        }
    });
}

/// The server's own certificate and key, made on first start.
async fn self_made(
    state: &AppState,
) -> anyhow::Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let (cert, key) = match (
        state.db.setting(CERT_SETTING).await?,
        state.db.setting(KEY_SETTING).await?,
    ) {
        (Some(cert), Some(key)) => (b64.decode(cert)?, b64.decode(key)?),
        _ => {
            let made = rcgen::generate_simple_self_signed(vec![state.config.domain.clone()])?;
            let (cert, key) = (made.cert.der().to_vec(), made.signing_key.serialize_der());
            state.db.set_setting(KEY_SETTING, &b64.encode(&key)).await?;
            state
                .db
                .set_setting(CERT_SETTING, &b64.encode(&cert))
                .await?;
            tracing::info!("made a new QUIC certificate");
            (cert, key)
        }
    };
    Ok((
        CertificateDer::from(cert),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
    ))
}

impl QuicConfig {
    /// Validate configured credentials without binding the running service's UDP port.
    pub fn check_files(&self) -> anyhow::Result<()> {
        if let (Some(cert), Some(key)) = (&self.cert, &self.key) {
            load_files(cert, key, &rustls::crypto::aws_lc_rs::default_provider())?;
        }
        Ok(())
    }

    /// Check a proposed setup, including whether the UDP port is available.
    pub fn check(&self) -> anyhow::Result<()> {
        self.check_files()?;
        bind_udp(self.bind).with_context(|| format!("binding UDP on {}", self.bind))?;
        Ok(())
    }
}

/// Starts listening (UDP). Returns what clients need to know.
pub(crate) async fn start(state: AppState, quic: &QuicConfig) -> anyhow::Result<QuicInfo> {
    use sha2::Digest;
    let bind = quic.bind;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let (certified, cert_sha256) = match (&quic.cert, &quic.key) {
        (Some(cert), Some(key)) => (load_files(cert, key, &provider)?, None),
        _ => {
            let (cert, key) = self_made(&state).await?;
            let sha = hex::encode(sha2::Sha256::digest(&cert));
            (
                CertifiedKey::from_der(vec![cert], key, &provider)?,
                Some(sha),
            )
        }
    };
    let current = Arc::new(Current(RwLock::new(Arc::new(certified))));
    if let (Some(cert), Some(key)) = (&quic.cert, &quic.key) {
        watch_files(current.clone(), cert.clone(), key.clone(), provider.clone());
    }
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(current);
    tls.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    if state.federation.is_some() {
        // Other servers open their voice links here.
        tls.alpn_protocols
            .push(hermod_proto::federation::S2S_ALPN.to_vec());
    }
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_idle_timeout(Some(IDLE.try_into()?))
        .keep_alive_interval(Some(KEEP_ALIVE))
        .max_concurrent_bidi_streams(1u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .stream_receive_window(STREAM_WINDOW.into())
        .receive_window(RECEIVE_WINDOW.into())
        .datagram_receive_buffer_size(Some(64 * 1024))
        // What quinn itself holds for a client beyond the connection's
        // queue, which the send budgets count: kept small, so a client
        // that stops reading cannot make it hold megabytes.
        .send_window(SEND_WINDOW)
        .datagram_send_buffer_size(64 * 1024);
    config.transport_config(Arc::new(transport));
    // Handshakes waiting to be taken: the accept loop answers each at
    // once, so these only fill under a flood.
    config
        .max_incoming(2 * state.config.limits.quic_waiting)
        .incoming_buffer_size_total(16 * 1024 * 1024);
    let socket = bind_udp(bind).with_context(|| format!("listening for QUIC on UDP {bind}"))?;
    let runtime = quinn::default_runtime().context("no async runtime for QUIC")?;
    let endpoint = quinn::Endpoint::new(Default::default(), Some(config), socket, runtime)
        .with_context(|| format!("listening for QUIC on UDP {bind}"))?;
    let port = endpoint.local_addr()?.port();
    tracing::info!("QUIC on UDP {}", endpoint.local_addr()?);
    let gate = state.pre_login.clone();
    let stopping = state.stop.stopping.clone();
    tokio::spawn(async move {
        loop {
            let incoming = tokio::select! {
                incoming = endpoint.accept() => incoming,
                // Stopping: nothing new is taken. The endpoint lives on
                // while its connections close.
                _ = stopping.cancelled() => {
                    endpoint.set_server_config(None);
                    stopping_endpoint(endpoint).await;
                    return;
                }
            };
            let Some(incoming) = incoming else { return };
            // First prove the address: a Retry, which the client answers
            // from it with the token it carries.
            if !incoming.remote_address_validated() && incoming.may_retry() {
                if let Err(e) = incoming.retry() {
                    e.into_incoming().ignore();
                }
                continue;
            }
            let addr = incoming.remote_address().ip().to_canonical().to_string();
            match gate.admit(&addr) {
                Some(slot) => {
                    let span = tracing::info_span!("conn", id = %crate::log_id());
                    tokio::spawn(connection(state.clone(), incoming, addr, slot).instrument(span));
                }
                None => {
                    tracing::debug!(
                        addr = state.config.log_addr(&addr, true),
                        "too many QUIC connections not logged in"
                    );
                    incoming.refuse();
                }
            }
        }
    });
    Ok(QuicInfo { port, cert_sha256 })
}

/// A UDP socket on `addr`. The IPv6 "any" address (the default) takes
/// IPv4 as well, whatever the system's default for that; where IPv6 is
/// turned off, it falls back to IPv4's "any" address on the same port.
fn bind_udp(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let dual_stack = || {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_only_v6(false)?;
        socket.bind(&addr.into())?;
        std::io::Result::Ok(socket.into())
    };
    match addr {
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => dual_stack().or_else(|e| {
            let v4 = SocketAddr::from(([0, 0, 0, 0], addr.port()));
            tracing::warn!("cannot listen on UDP {addr} ({e}), so IPv4 only: {v4}");
            std::net::UdpSocket::bind(v4)
        }),
        _ => std::net::UdpSocket::bind(addr),
    }
}

fn codec() -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder()
        .length_field_type::<u32>()
        .max_frame_length(MAX_FRAME + 1)
        .new_codec()
}

fn frame(kind: u8, body: &[u8]) -> Bytes {
    let mut f = BytesMut::with_capacity(body.len() + 1);
    f.put_u8(kind);
    f.put_slice(body);
    f.freeze()
}

/// A frame from the stream, as what came in.
fn inbound(frame: &[u8]) -> Option<Inbound> {
    let (&kind, body) = frame.split_first()?;
    match kind {
        FRAME_TEXT => String::from_utf8(body.to_vec()).ok().map(Inbound::Text),
        FRAME_BINARY => Some(Inbound::Binary(body.to_vec(), std::time::Instant::now())),
        _ => None,
    }
}

/// Connections not logged in yet, counted per address and in all.
pub(crate) struct PreLogin {
    total: Arc<Semaphore>,
    per_address: Mutex<HashMap<String, usize>>,
    most_per_address: usize,
    upgrades: Semaphore,
    released: tokio::sync::Notify,
}

impl Default for PreLogin {
    fn default() -> Self {
        PreLogin::new(PRE_LOGIN_TOTAL, PRE_LOGIN_PER_ADDRESS)
    }
}

impl PreLogin {
    pub(crate) fn new(total: usize, per_address: usize) -> Self {
        PreLogin {
            total: Arc::new(Semaphore::new(total)),
            per_address: Mutex::new(HashMap::new()),
            most_per_address: per_address,
            upgrades: Semaphore::new(per_address.min(total)),
            released: tokio::sync::Notify::new(),
        }
    }
}

impl PreLogin {
    /// A place for a new connection from `addr`, or None if there are
    /// too many waiting to log in.
    fn admit(self: &Arc<Self>, addr: &str) -> Option<PreLoginSlot> {
        let permit = self.total.clone().try_acquire_owned().ok()?;
        let key = crate::login_limits::limit_key(addr);
        self.claim(&key).then(|| self.slot(permit, key))
    }

    // A burst of saved logins behind one NAT can finish in waves.
    // Wait *before* upgrading, without reading any WebSocket frames.
    // Waiters count against the global ceiling and a smaller queue.
    pub(crate) async fn upgrade(self: &Arc<Self>, addr: &str) -> Option<PreLoginSlot> {
        let permit = self.total.clone().try_acquire_owned().ok()?;
        let key = crate::login_limits::limit_key(addr);
        if !self.claim(&key) {
            let _waiting = self.upgrades.try_acquire().ok()?;
            tokio::time::timeout(LOGIN_TIMEOUT, async {
                loop {
                    let released = self.released.notified();
                    if self.claim(&key) {
                        break;
                    }
                    released.await;
                }
            })
            .await
            .ok()?;
        }
        Some(self.slot(permit, key))
    }

    fn claim(&self, key: &str) -> bool {
        let mut counts = self.per_address.lock();
        let count = counts.entry(key.to_owned()).or_default();
        if *count >= self.most_per_address {
            return false;
        }
        *count += 1;
        true
    }

    fn slot(self: &Arc<Self>, permit: OwnedSemaphorePermit, key: String) -> PreLoginSlot {
        PreLoginSlot {
            _permit: permit,
            reader: Reader::default(),
            gate: self.clone(),
            key,
        }
    }
}

/// Held by a connection until it has logged in (or gone).
pub(crate) struct PreLoginSlot {
    _permit: OwnedSemaphorePermit,
    reader: Reader,
    gate: Arc<PreLogin>,
    key: String,
}

impl PreLoginSlot {
    pub(crate) fn reader(&self) -> Reader {
        self.reader.clone()
    }
    pub(crate) fn logged_in(self) {
        self.reader
            .0
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

#[derive(Clone, Default)]
pub(crate) struct Reader(Arc<std::sync::atomic::AtomicBool>);
impl Reader {
    // Before login wait for the previous frame to leave the queue
    // before even reading the next one. After login use normal buffering.
    pub(crate) async fn reserve<'a>(
        &self,
        tx: &'a mpsc::Sender<Inbound>,
    ) -> Option<mpsc::Permit<'a, Inbound>> {
        let slots = if self.0.load(std::sync::atomic::Ordering::Acquire) {
            1
        } else {
            tx.max_capacity()
        };
        tx.reserve_many(slots).await.ok()?.next()
    }
}

impl Drop for PreLoginSlot {
    fn drop(&mut self) {
        let mut per_address = self.gate.per_address.lock();
        if let Some(count) = per_address.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                per_address.remove(&self.key);
            }
        }
        drop(per_address);
        self.gate.released.notify_waiters();
    }
}

/// Keeps a stopping server's endpoint until its connections have closed.
async fn stopping_endpoint(endpoint: quinn::Endpoint) {
    let _ = tokio::time::timeout(crate::STOP_WAIT, endpoint.wait_idle()).await;
}

/// Keep one owner of the ordered stream. A blocked history or ordinary
/// message write still gives Quinn a chance to send live datagrams.
/// Poll the same write and its original deadline first every time.
async fn write_to_device(
    rx: &mut crate::hub::OutRx,
    frames: &mut FramedWrite<impl tokio::io::AsyncWrite + Unpin, LengthDelimitedCodec>,
    datagram: impl Fn(Bytes) -> bool,
    write_timeout: Duration,
) -> bool {
    let closed = rx.closed();
    while let Some((out, mut independent)) = rx.next_write().await {
        let (packet, fallback) = match out {
            Outbound::Text(text) => (frame(FRAME_TEXT, text.as_bytes()), None),
            Outbound::Binary(ref audio) | Outbound::EchoLast(ref audio, _) => {
                let handoff = Start::now();
                if datagram(audio.clone()) {
                    handoff.record(Stage::Datagram);
                    if let Outbound::EchoLast(_, sent) = out {
                        let _ = sent.send(tokio::time::Instant::now());
                    }
                    continue;
                }
                (frame(FRAME_BINARY, audio), Some(handoff))
            }
            Outbound::Close => return false,
            Outbound::GoingAway => return true,
        };
        let write = tokio::time::timeout(write_timeout, frames.send(packet));
        tokio::pin!(write);
        loop {
            tokio::select! {
                biased;
                _ = closed.cancelled() => return false,
                sent = &mut write => {
                    if !sent.is_ok_and(|result| result.is_ok()) {
                        if fallback.is_some() {
                            Stage::SendFailed.count();
                        }
                        return false;
                    }
                    if let Some(start) = fallback {
                        start.record(Stage::StreamFallback);
                    }
                    break;
                }
                Some((order, audio)) = rx.datagram(), if independent => {
                    let handoff = Start::now();
                    if datagram(audio) {
                        handoff.record(Stage::Datagram);
                        rx.handed_off(order, handoff);
                    } else {
                        // Leave this frame and its successors for the
                        // ordered path. Never interrupt a partial write.
                        independent = false;
                    }
                }
            }
        }
    }
    false
}

async fn connection(state: AppState, incoming: quinn::Incoming, addr: String, slot: PreLoginSlot) {
    // A stopping server waits for this connection to close.
    let _serving = state.stop.connections.token();
    // The handshake and opening the stream share the login's time limit.
    let deadline = tokio::time::Instant::now() + LOGIN_TIMEOUT;
    let conn = match tokio::time::timeout_at(deadline, incoming).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => {
            tracing::debug!("QUIC handshake failed: {e}");
            return;
        }
        Err(_) => {
            tracing::debug!("QUIC handshake timed out");
            return;
        }
    };
    // Another server's voice link, not a device.
    let between_servers = conn
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.protocol)
        .is_some_and(|protocol| protocol == hermod_proto::federation::S2S_ALPN);
    if between_servers {
        return crate::federation::accept_voice(state, conn, deadline, slot).await;
    }
    let (send, recv) = match tokio::time::timeout_at(deadline, conn.accept_bi()).await {
        Ok(Ok(streams)) => streams,
        _ => {
            conn.close(0u32.into(), b"no stream");
            return;
        }
    };

    let (tx, mut rx) = out_queue(state.config.send_budget, &state.send_budget);
    let out_conn = conn.clone();
    let write_timeout = state.config.write_timeout;
    let writer = async move {
        let mut frames = FramedWrite::new(send, codec());
        let going_away = write_to_device(
            &mut rx,
            &mut frames,
            |audio| out_conn.send_datagram(audio).is_ok(),
            write_timeout,
        )
        .await;
        if rx.over_budget() {
            tracing::info!("closing a QUIC connection that stopped reading");
            out_conn.close(1u32.into(), b"too slow");
            return;
        }
        // Let the client read everything before the connection goes: it
        // closes the connection once it has read to the stream's end. Its
        // acknowledging the bytes is not its having read them.
        let mut send = frames.into_inner();
        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_secs(2), out_conn.closed()).await;
        if going_away {
            out_conn.close(GOING_AWAY.into(), b"the server is restarting");
        } else {
            out_conn.close(0u32.into(), b"bye");
        }
    };
    let writer = tokio::spawn(writer.in_current_span());

    let (in_tx, from_client) = mpsc::channel::<Inbound>(INBOUND_QUEUE);
    let session_conn = conn.clone();
    let admission = slot.reader();
    let reader = tokio::spawn(async move {
        let mut frames = FramedRead::new(recv, codec());
        while let Some(permit) = admission.reserve(&in_tx).await {
            let item = tokio::select! {
                // Audio that has arrived goes first: the message ending a
                // turn is sent after its audio, and must not overtake it.
                biased;
                d = conn.read_datagram() => match d {
                    Ok(audio) => Inbound::Binary(audio.to_vec(), std::time::Instant::now()),
                    Err(_) => break,
                },
                f = frames.next() => match f.and_then(Result::ok).as_deref().and_then(inbound) {
                    Some(item) => item,
                    None => break,
                },
            };
            permit.send(item);
        }
    });

    run_session(state, addr, from_client, tx, writer, None, slot).await;
    // The session is over: stop reading, and close the connection if the
    // writer did not get to (it may have been cut short).
    reader.abort();
    session_conn.close(0u32.into(), b"bye");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn live_audio_passes_a_blocked_history_write() {
        use crate::hub::SendBudget;
        use tokio::io::AsyncReadExt;

        let global = SendBudget::new(4096);
        let (tx, mut rx) = out_queue(2048, &global);
        let (send, mut peer) = tokio::io::duplex(1);
        let mut frames = FramedWrite::new(send, codec());
        let (sent, mut audio) = mpsc::unbounded_channel();
        let writing = write_to_device(
            &mut rx,
            &mut frames,
            |b| sent.send(b).is_ok(),
            Duration::from_secs(5),
        );
        tokio::pin!(writing);
        let history = hermod_proto::RoomEvent::History {
            room: "Lobby".into(),
            messages: Vec::new(),
            more: false,
        };
        tx.room(&history, "history".into()).unwrap();
        assert!(futures_util::poll!(&mut writing).is_pending());
        // One byte of the length prefix filled the stream. No further
        // reliable bytes can pass until the reader makes space.
        assert_eq!(peer.read_u8().await.unwrap(), 0);
        tx.live(7, Bytes::from_static(b"voice"));
        assert!(futures_util::poll!(&mut writing).is_pending());
        assert_eq!(
            audio.try_recv().expect("datagram during history"),
            b"voice"[..]
        );
        tx.send(Outbound::Close).unwrap();
        let mut rest = [0; 11];
        let (away, read) = tokio::join!(&mut writing, peer.read_exact(&mut rest));
        read.unwrap();
        assert!(!away);
        assert_eq!(&rest[3..], frame(FRAME_TEXT, b"history"));
        assert_eq!(global.queued(), 0);
    }

    #[tokio::test]
    async fn stream_fallback_never_splits_a_page_or_overtakes_an_earlier_frame() {
        use crate::hub::SendBudget;
        use hermod_proto::RoomEvent;
        let global = SendBudget::new(4096);
        let (tx, mut rx) = out_queue(2048, &global);
        let (send, peer) = tokio::io::duplex(1);
        let mut frames = FramedWrite::new(send, codec());
        let mut read = FramedRead::new(peer, codec());
        let (sent, mut audio) = mpsc::unbounded_channel();
        let writing = write_to_device(
            &mut rx,
            &mut frames,
            |b| {
                if b == b"large"[..] {
                    return false;
                }
                sent.send(b).unwrap();
                true
            },
            Duration::from_secs(5),
        );
        tokio::pin!(writing);
        let page = RoomEvent::Missed {
            room: "Den".into(),
            turns: Vec::new(),
            more: false,
        };
        tx.room(&page, "page".into()).unwrap();
        assert!(futures_util::poll!(&mut writing).is_pending());
        tx.live(3, Bytes::from_static(b"large"));
        tx.live(3, Bytes::from_static(b"small"));
        tx.send(Outbound::GoingAway).unwrap();
        let charged = global.queued();
        assert!(futures_util::poll!(&mut writing).is_pending());
        assert!(audio.try_recv().is_err());
        assert_eq!(global.queued(), charged);
        let drain = async {
            for expected in [frame(FRAME_TEXT, b"page"), frame(FRAME_BINARY, b"large")] {
                assert_eq!(read.next().await.unwrap().unwrap(), expected);
            }
        };
        let (away, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(&mut writing, drain)
        })
        .await
        .unwrap();
        assert!(away);
        assert_eq!(audio.try_recv().unwrap(), b"small"[..]);
        assert!(audio.try_recv().is_err());
        assert_eq!(global.queued(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn datagrams_cannot_extend_the_write_timeout() {
        use crate::hub::SendBudget;
        let global = SendBudget::new(4096);
        let (tx, mut rx) = out_queue(2048, &global);
        let (send, _peer) = tokio::io::duplex(1);
        let mut frames = FramedWrite::new(send, codec());
        let writing = write_to_device(&mut rx, &mut frames, |_| true, Duration::from_secs(5));
        tokio::pin!(writing);
        let page = hermod_proto::RoomEvent::Missed {
            room: "Den".into(),
            turns: Vec::new(),
            more: false,
        };
        tx.room(&page, "page".into()).unwrap();
        for _ in 0..5 {
            assert!(futures_util::poll!(&mut writing).is_pending());
            tokio::time::advance(Duration::from_secs(1)).await;
            tx.live(3, Bytes::from_static(b"voice"));
        }
        assert_eq!(
            futures_util::poll!(&mut writing),
            std::task::Poll::Ready(false)
        );
    }

    #[tokio::test]
    async fn a_stream_start_is_a_barrier_even_when_its_write_blocks() {
        use crate::hub::SendBudget;
        let global = SendBudget::new(4096);
        let (tx, mut rx) = out_queue(1024, &global);
        let (send, _peer) = tokio::io::duplex(1);
        let mut frames = FramedWrite::new(send, codec());
        let writing = write_to_device(
            &mut rx,
            &mut frames,
            |_| panic!("overtook the start"),
            Duration::from_secs(5),
        );
        tokio::pin!(writing);
        let start = hermod_proto::RoomEvent::TalkStarted {
            room: "Den".into(),
            stream: 7,
            from: 1,
            note: Vec::new(),
        };
        tx.room(&start, "start".into()).unwrap();
        tx.live(7, Bytes::from_static(b"voice"));
        assert!(futures_util::poll!(&mut writing).is_pending());
        assert!(tx.send(Outbound::Text("x".repeat(1024))).is_err());
        assert!(!writing.await);
        assert_eq!(global.queued(), 0);
    }

    #[test]
    fn frames_carry_their_kind() {
        let f = frame(FRAME_TEXT, b"{}");
        assert!(matches!(inbound(&f), Some(Inbound::Text(t)) if t == "{}"));
        let f = frame(FRAME_BINARY, &[1, 2]);
        assert!(matches!(inbound(&f), Some(Inbound::Binary(b, _)) if b == [1, 2]));
        assert!(inbound(&[9, 1]).is_none());
        assert!(inbound(&[]).is_none());
    }

    #[tokio::test]
    async fn pending_websocket_upgrades_are_bounded_and_wake_on_login() {
        let gate = Arc::new(PreLogin::new(4, 1));
        let first = gate.admit("192.0.2.1").unwrap();
        let mut waiting = Box::pin(gate.upgrade("192.0.2.1"));
        assert!(futures_util::poll!(&mut waiting).is_pending());
        assert!(gate.upgrade("192.0.2.1").await.is_none());
        assert!(gate.upgrade("192.0.2.2").await.is_some());
        first.logged_in();
        let next = waiting.await.unwrap();
        assert!(gate.admit("192.0.2.1").is_none());
        drop(next);
        assert!(gate.per_address.lock().is_empty());
    }

    #[tokio::test]
    async fn both_transports_share_admission_and_read_one_frame_before_login() {
        let gate = Arc::new(PreLogin::new(1, 1));
        let slot = gate.admit("192.0.2.1").unwrap();
        assert!(gate.admit("192.0.2.2").is_none());
        assert_eq!(gate.per_address.lock().len(), 1);
        let (tx, mut rx) = mpsc::channel(crate::INBOUND_QUEUE);
        let reader = slot.reader();
        reader.reserve(&tx).await.unwrap().send(Inbound::Alive);
        assert!(futures_util::poll!(Box::pin(reader.reserve(&tx))).is_pending());
        slot.logged_in();
        assert!(gate.admit("192.0.2.2").is_some());
        reader.reserve(&tx).await.unwrap().send(Inbound::Alive);
        assert_eq!(rx.len(), 2);
        rx.close();
        assert!(reader.reserve(&tx).await.is_none());
    }

    #[test]
    fn connections_not_logged_in_are_capped() {
        let gate = Arc::new(PreLogin::default());
        // One IPv6 host picks addresses from its whole /64.
        let mut held: Vec<PreLoginSlot> = (0..PRE_LOGIN_PER_ADDRESS)
            .map(|i| gate.admit(&format!("2001:db8:1:2::{i:x}")).unwrap())
            .collect();
        assert!(gate.admit("2001:db8:1:2::ffff").is_none());
        assert!(gate.admit("2001:db8:1:3::1").is_some(), "another /64");
        held.pop();
        assert!(
            gate.admit("2001:db8:1:2::ffff").is_some(),
            "a place came free"
        );
        drop(held);
        assert!(gate.per_address.lock().is_empty());
        // And in all, from any number of addresses.
        let held: Vec<PreLoginSlot> = (0..PRE_LOGIN_TOTAL)
            .map(|i| {
                gate.admit(&format!("10.0.{}.{}", i / 256, i % 256))
                    .unwrap()
            })
            .collect();
        assert!(gate.admit("192.0.2.1").is_none());
        drop(held);
        assert!(gate.admit("192.0.2.1").is_some());
    }

    #[test]
    fn the_ipv6_any_address_takes_ipv4_too() {
        let socket = bind_udp("[::]:0".parse().unwrap()).unwrap();
        let port = socket.local_addr().unwrap().port();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client.send_to(b"hi", ("127.0.0.1", port)).unwrap();
        let mut buf = [0; 8];
        let (n, _) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"hi");
    }

    #[test]
    fn certificate_files_load_and_must_match() {
        let dir = tempfile::tempdir().unwrap();
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let write = |name: &str| {
            let made =
                rcgen::generate_simple_self_signed(vec!["hermod.example.org".into()]).unwrap();
            let cert = dir.path().join(format!("{name}-fullchain.pem"));
            let key = dir.path().join(format!("{name}-privkey.pem"));
            std::fs::write(&cert, made.cert.pem()).unwrap();
            std::fs::write(&key, made.signing_key.serialize_pem()).unwrap();
            (cert, key)
        };
        let (cert, key) = write("a");
        let (_, other_key) = write("b");
        assert!(load_files(&cert, &key, &provider).is_ok());
        assert!(load_files(&cert, &other_key, &provider).is_err());
        assert!(load_files(&dir.path().join("missing.pem"), &key, &provider).is_err());
    }
}
