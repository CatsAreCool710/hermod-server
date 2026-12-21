//! The only place that receives a typed mailbox for delivery. Never
//! format an envelope, a raw SMTP reply or a parser error for a caller.
use anyhow::{Context, ensure};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use hermod_proto::email::{DEFAULT_WAIT_SECONDS, MAX_WAIT_SECONDS};
use hmac::{Hmac, KeyInit, Mac};
use lettre::{
    Address, AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, header::ContentType},
    transport::smtp::{
        authentication::Credentials,
        client::{Tls, TlsParameters},
    },
};
use serde::Deserialize;
use sha2::Sha256;
use std::{
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

pub const SEND_ERROR: &str = "The code could not be sent. Try again later.";
pub const INVALID: &str = "Enter a valid email address.";
pub const LIMITED: &str = "Too many codes. Wait before trying again.";
pub const NOT_READY: &str = "Email is not set up on this server.";

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Starttls,
    Tls,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    #[cfg(any(test, feature = "test-mail"))]
    #[serde(skip)]
    stub: Option<(
        lettre::transport::stub::AsyncStubTransport,
        Zeroizing<Vec<u8>>,
    )>,
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub tls: Mode,
    pub username: String,
    pub password_file: PathBuf,
    pub key_file: PathBuf,
    pub from: String,
    pub accounts_per_address: u32,
    pub password_reset: bool,
    pub wait_seconds: u32,
}

/// Changes made together with the rest of server setup. An explicit
/// reset choice replaces any previous database override with the file's
/// setting. An omitted choice leaves the override alone.
#[derive(Clone, Copy)]
pub struct SetupPolicy {
    pub require: bool,
    pub reset: Option<bool>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            #[cfg(any(test, feature = "test-mail"))]
            stub: None,
            enabled: false,
            host: String::new(),
            port: 587,
            tls: Mode::Starttls,
            username: String::new(),
            password_file: "smtp-password".into(),
            key_file: "email-key".into(),
            from: String::new(),
            accounts_per_address: 1,
            password_reset: false,
            wait_seconds: DEFAULT_WAIT_SECONDS,
        }
    }
}
impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Email")
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

impl Settings {
    #[cfg(any(test, feature = "test-mail"))]
    pub fn for_test() -> (Self, lettre::transport::stub::AsyncStubTransport) {
        let stub = lettre::transport::stub::AsyncStubTransport::new_ok();
        (
            Self {
                enabled: true,
                password_reset: true,
                stub: Some((
                    stub.clone(),
                    Zeroizing::new(rand::random::<[u8; 32]>().to_vec()),
                )),
                ..Self::default()
            },
            stub,
        )
    }
    pub(crate) fn place(&mut self, base: &Path) {
        self.key_file = base.join(&self.key_file);
        self.password_file = base.join(&self.password_file);
    }
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.accounts_per_address > 0 && self.wait_seconds <= MAX_WAIT_SECONDS,
            "Invalid email account limit or reset wait."
        );
        if self.enabled {
            ensure!(
                !self.host.trim().is_empty()
                    && self.port != 0
                    && !self.username.is_empty()
                    && self.from.parse::<Mailbox>().is_ok()
                    && self.key_file != self.password_file,
                "Check the email sender, SMTP settings and separate secret files."
            );
        }
        Ok(())
    }
}

#[cfg(any(unix, test))]
fn check_permissions(owner: u32, mode: u32, service: u32, password: bool) -> anyhow::Result<()> {
    let kind = if password {
        "SMTP password"
    } else {
        "email key"
    };
    ensure!(
        owner == service,
        "The {kind} file must be owned by the service user."
    );
    let permissions = mode & 0o7777;
    if password {
        ensure!(
            permissions == 0o600,
            "The SMTP password file must be private to the service user (mode 0600)."
        );
    } else {
        ensure!(
            matches!(permissions, 0o400 | 0o600),
            "The email key file must be private to the service user."
        );
    }
    Ok(())
}

fn current_uid() -> u32 {
    #[cfg(unix)]
    {
        rustix::process::geteuid().as_raw()
    }
    #[cfg(not(unix))]
    {
        0
    }
}

fn secret(path: &Path, password: bool, _uid: u32) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let description = if password {
        "Cannot open the SMTP password file. Check the service user and mode 0600."
    } else {
        "Cannot open the private email key file."
    };
    let f = std::fs::File::open(path).context(description)?;
    let metadata = f.metadata()?;
    ensure!(
        metadata.is_file(),
        "An email secret must be a regular file."
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        check_permissions(metadata.uid(), metadata.mode(), _uid, password)?;
    }
    use std::io::Read;
    let mut bytes = Zeroizing::new(Vec::new());
    f.take(8193).read_to_end(&mut bytes)?;
    ensure!(
        !bytes.is_empty() && bytes.len() <= 8192,
        "Invalid email secret file length."
    );
    Ok(bytes)
}

/// Read a private provisioning file as the operator running setup.
pub fn password_input(path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    secret(path, true, current_uid()).map_err(|_| anyhow::anyhow!(
        "Check password_source. Use a private, nonempty file owned by the account running setup with mode 0600."
    ))
}

/// A new address key is needed once, before first enabling email.
pub fn new_address_key() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(rand::random::<[u8; 32]>().to_vec())
}

type Keyed = Hmac<Sha256>;
type Answer = Result<String, &'static str>;
struct Delivery {
    message: Message,
    reply: oneshot::Sender<Answer>,
}

enum Transport {
    Smtp(AsyncSmtpTransport<Tokio1Executor>),
    #[cfg(any(test, feature = "test-mail"))]
    Stub(lettre::transport::stub::AsyncStubTransport),
}

impl Transport {
    async fn send(&self, message: Message) -> Answer {
        match self {
            Self::Smtp(smtp) => smtp
                .send(message)
                .await
                .map(|r| format!("SMTP {}", r.code()))
                .map_err(|e| {
                    if e.is_tls() {
                        "SMTP certificate or TLS negotiation failed"
                    } else if e.is_timeout() {
                        "SMTP timed out"
                    } else if e.is_permanent() {
                        "SMTP rejected the message"
                    } else {
                        "SMTP delivery failed"
                    }
                }),
            #[cfg(any(test, feature = "test-mail"))]
            Self::Stub(stub) => stub
                .send(message)
                .await
                .map(|_| "Sent".to_string())
                .map_err(|_| "SMTP delivery failed"),
        }
    }
}

struct Limits {
    minute: DefaultKeyedRateLimiter<Vec<u8>>,
    address: DefaultKeyedRateLimiter<([u8; 32], i64)>,
    network: DefaultKeyedRateLimiter<(String, i64)>,
}

impl Default for Limits {
    fn default() -> Self {
        // A day's allowance in one burst. There is no refill within the
        // same UTC day. A separate quota spaces attempts one minute apart.
        let daily = Quota::with_period(Duration::from_secs(86400)).unwrap();
        Self {
            minute: RateLimiter::keyed(Quota::per_minute(NonZeroU32::MIN)),
            address: RateLimiter::keyed(daily.allow_burst(NonZeroU32::new(5).unwrap())),
            network: RateLimiter::keyed(daily.allow_burst(NonZeroU32::new(20).unwrap())),
        }
    }
}

pub struct Mailer {
    key: Zeroizing<Vec<u8>>,
    from: Mailbox,
    queue: mpsc::Sender<Delivery>,
    limits: Limits,
}

pub(crate) struct Code {
    pub mailbox: [u8; 32],
    pub proof: Vec<u8>,
    pub operation: String,
    delivery: Delivery,
    answer: oneshot::Receiver<Answer>,
    slot: mpsc::OwnedPermit<Delivery>,
}

impl Code {
    pub fn submit(self) -> oneshot::Receiver<Answer> {
        self.slot.send(self.delivery);
        self.answer
    }
}

type PreparedMail = (Transport, Zeroizing<Vec<u8>>, Mailbox);

impl Mailer {
    pub fn open(settings: &Settings) -> anyhow::Result<Option<Arc<Self>>> {
        #[cfg(any(test, feature = "test-mail"))]
        if let Some((stub, key)) = &settings.stub {
            return Ok(Some(Self::stub(stub.clone(), key.clone())));
        }
        Ok(Self::prepare(settings)?
            .map(|(transport, key, from)| Self::worker(transport, key, from)))
    }

    /// Use the same file, sender and TLS preparation as startup, without
    /// creating a worker, contacting the relay or sending anything.
    pub fn check(settings: &Settings) -> anyhow::Result<()> {
        Self::prepare(settings).map(drop)
    }

    fn prepare(settings: &Settings) -> anyhow::Result<Option<PreparedMail>> {
        Self::prepare_inputs(settings, None, None, current_uid())
    }

    /// Validate a proposed first setup in memory. Existing files must
    /// belong to the service user even if setup is being run by root.
    /// The actual files are checked again as that user before publication.
    pub fn check_setup(
        settings: &Settings,
        password: Option<&[u8]>,
        key: Option<&[u8]>,
        service_uid: u32,
    ) -> anyhow::Result<()> {
        if let Some(bytes) = password
            && settings.password_file.try_exists()?
        {
            let stored = secret(&settings.password_file, true, service_uid)?;
            ensure!(
                stored.as_slice() == bytes,
                "Choose a new password_file path to replace an existing SMTP password."
            );
        }
        Self::prepare_inputs(settings, password, key, service_uid).map(drop)
    }

    fn prepare_inputs(
        settings: &Settings,
        new_password: Option<&[u8]>,
        new_key: Option<&[u8]>,
        service_uid: u32,
    ) -> anyhow::Result<Option<PreparedMail>> {
        settings.validate()?;
        if !settings.enabled {
            return Ok(None);
        }
        let key = match new_key {
            Some(bytes) => Zeroizing::new(bytes.to_vec()),
            None => secret(&settings.key_file, false, service_uid)?,
        };
        ensure!(
            key.len() == 32,
            "The email key must be exactly 32 random bytes."
        );
        let password = match new_password {
            Some(bytes) => Zeroizing::new(bytes.to_vec()),
            None => secret(&settings.password_file, true, service_uid)?,
        };
        ensure!(password.len() <= 8192, "Invalid SMTP password file length.");
        let password = std::str::from_utf8(&password)
            .ok()
            .context("Invalid SMTP password file")?
            .trim_end_matches(['\r', '\n']);
        ensure!(
            !password.is_empty() && !password.contains(['\r', '\n', '\0']),
            "The SMTP password must be one nonempty line."
        );
        let parameters = TlsParameters::new(settings.host.clone())
            .ok()
            .context("SMTP certificate verifier is unavailable")?;
        let tls = match settings.tls {
            Mode::Tls => Tls::Wrapper(parameters),
            Mode::Starttls => Tls::Required(parameters),
        };
        let smtp = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&settings.host)
            .port(settings.port)
            .tls(tls)
            .credentials(Credentials::new(settings.username.clone(), password.into()))
            .timeout(Some(Duration::from_secs(15)))
            .build();
        let from = settings.from.parse().ok().context("Invalid SMTP sender")?;
        Ok(Some((Transport::Smtp(smtp), key, from)))
    }

    fn worker(transport: Transport, key: Zeroizing<Vec<u8>>, from: Mailbox) -> Arc<Self> {
        let (queue, mut jobs) = mpsc::channel::<Delivery>(32);
        tokio::spawn(async move {
            while let Some(job) = jobs.recv().await {
                let sent =
                    tokio::time::timeout(Duration::from_secs(20), transport.send(job.message))
                        .await
                        .unwrap_or(Err("SMTP timed out"));
                match &sent {
                    Ok(_) => tracing::info!("email code sent"),
                    Err(why) => tracing::warn!(reason = *why, "email code could not be sent"),
                }
                let _ = job.reply.send(sent);
            }
        });
        Arc::new(Self {
            key,
            from,
            queue,
            limits: Limits::default(),
        })
    }

    #[cfg(any(test, feature = "test-mail"))]
    pub(crate) fn stub(
        transport: lettre::transport::stub::AsyncStubTransport,
        key: Zeroizing<Vec<u8>>,
    ) -> Arc<Self> {
        Self::worker(
            Transport::Stub(transport),
            key,
            "bo@example.org".parse().unwrap(),
        )
    }

    pub(crate) fn tidy(&self) {
        self.limits.minute.retain_recent();
        self.limits.network.retain_recent();
        self.limits.address.retain_recent();
    }

    fn mac(&self, label: &[u8], bytes: &[u8]) -> Keyed {
        let mut mac = Keyed::new_from_slice(&self.key).expect("HMAC accepts a 32-byte key");
        mac.update(label);
        mac.update(bytes);
        mac
    }

    pub(crate) fn parse(&self, typed: &str) -> Result<(Address, [u8; 32]), &'static str> {
        let address: Address = typed.trim().parse().map_err(|_| INVALID)?;
        let address =
            Address::new(address.user(), address.domain().to_lowercase()).map_err(|_| INVALID)?;
        let digest = self
            .mac(
                b"hermod mailbox v1\0",
                AsRef::<str>::as_ref(&address).as_bytes(),
            )
            .finalize()
            .into_bytes()
            .into();
        Ok((address, digest))
    }

    fn code_mac(&self, operation: &str, digits: &str) -> Keyed {
        let mut mac = self.mac(b"hermod email code v1\0", operation.as_bytes());
        mac.update(digits.as_bytes());
        mac
    }

    pub(crate) fn matches(&self, operation: &str, digits: &str, proof: &[u8]) -> bool {
        self.code_mac(operation, digits.trim())
            .verify_slice(proof)
            .is_ok()
    }

    pub(crate) fn code(&self, typed: &str, peer: &str) -> Result<Code, &'static str> {
        let (address, mailbox) = self.parse(typed)?;
        let network = crate::login_limits::limit_key(peer);
        let day = crate::history::now() / 86400;
        if self.limits.minute.check_key(&mailbox.to_vec()).is_err()
            || self
                .limits
                .minute
                .check_key(&network.as_bytes().to_vec())
                .is_err()
            || self.limits.address.check_key(&(mailbox, day)).is_err()
            || self.limits.network.check_key(&(network, day)).is_err()
        {
            return Err(LIMITED);
        }
        let slot = self
            .queue
            .clone()
            .try_reserve_owned()
            .map_err(|_| SEND_ERROR)?;
        let operation = crate::db::new_secret();
        let digits = Zeroizing::new(format!("{:06}", rand::random_range(0..1_000_000u32)));
        let proof = self
            .code_mac(&operation, &digits)
            .finalize()
            .into_bytes()
            .to_vec();
        let message = Message::builder()
            .from(self.from.clone())
            .to(Mailbox::new(None, address))
            .subject("Hermod")
            .header(ContentType::TEXT_PLAIN)
            .body(digits.to_string())
            .map_err(|_| SEND_ERROR)?;
        let (reply, answer) = oneshot::channel();
        Ok(Code {
            mailbox,
            proof,
            operation,
            delivery: Delivery { message, reply },
            answer,
            slot,
        })
    }

    pub async fn test(&self, typed: &str, peer: &str) -> Answer {
        self.code(typed, peer)?
            .submit()
            .await
            .unwrap_or(Err(SEND_ERROR))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lettre::transport::stub::AsyncStubTransport;

    #[test]
    fn smtp_password_requires_the_service_owner_and_exactly_0600() {
        assert!(check_permissions(10, 0o100600, 10, true).is_ok());
        assert!(check_permissions(11, 0o100600, 10, true).is_err());
        for mode in [0o400, 0o640, 0o644, 0o700, 0o1600, 0o2600, 0o4600] {
            assert!(check_permissions(10, mode, 10, true).is_err());
        }
        assert!(check_permissions(10, 0o400, 10, false).is_ok());
    }

    #[tokio::test]
    async fn only_domains_fold_and_the_queue_does_not_block_on_delivery() {
        let stub = AsyncStubTransport::new_error();
        let mail = Mailer::stub(stub, Zeroizing::new(rand::random::<[u8; 32]>().to_vec()));
        let peer = "192.0.2.1";
        let (_, kim) = mail.parse("Kim@EXAMPLE.ORG").unwrap();
        assert!(kim == mail.parse("Kim@example.org").unwrap().1);
        assert!(kim != mail.parse("kim@example.org").unwrap().1);
        assert!(mail.parse("Kim").is_err());
        let held = mail.code("Kim@example.org", peer).unwrap();
        assert!(matches!(
            mail.code("Kim@example.org", "192.0.2.2"),
            Err(LIMITED)
        ));
        assert!(matches!(mail.code("Sam@example.org", peer), Err(LIMITED)));
        assert!(held.submit().await.unwrap().is_err());
        let permits = mail.queue.try_reserve_many(32).unwrap();
        assert!(matches!(
            mail.code("Bo@example.org", "192.0.2.3"),
            Err(SEND_ERROR)
        ));
        drop(permits);
    }

    #[derive(Default, Clone)]
    struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn delivery_logs_outcomes_without_the_envelope_or_body() {
        let capture = Capture::default();
        let writer = capture.clone();
        let _other = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .without_time()
                .with_ansi(false)
                .with_target(false)
                .with_max_level(tracing::Level::TRACE)
                .with_writer(move || writer.clone())
                .finish(),
        );
        let (settings, stub) = Settings::for_test();
        let mail = Mailer::open(&settings).unwrap().unwrap();
        let typed = "kim@example.org";
        let peer = "192.0.2.1";
        assert!(mail.test(typed, peer).await.is_ok());
        let letters = stub.messages().await;
        let body = letters[0].1.split_once("\r\n\r\n").unwrap().1.trim();
        assert!(body.len() == 6 && body.bytes().all(|b| b.is_ascii_digit()));
        let failed = Mailer::stub(
            AsyncStubTransport::new_error(),
            Zeroizing::new(rand::random::<[u8; 32]>().to_vec()),
        );
        assert!(failed.test(typed, peer).await.is_err());
        let output = capture.0.lock().unwrap();
        let lines = std::str::from_utf8(&output).unwrap();
        assert!(lines.contains("email code sent") && lines.contains("SMTP delivery failed"));
        assert!(
            !lines.contains(typed) && !lines.contains(body) && !lines.contains("bo@example.org")
        );
    }

    #[test]
    fn daily_quotas_have_no_refill_within_the_same_day() {
        let limits = Limits::default();
        for i in 0..6 {
            assert_eq!(limits.address.check_key(&([1; 32], 0)).is_ok(), i < 5)
        }
        for i in 0..21 {
            assert_eq!(
                limits.network.check_key(&("192.0.2.1".into(), 0)).is_ok(),
                i < 20
            )
        }
        assert!(limits.address.check_key(&([1; 32], 1)).is_ok());
    }
}
