//! Email setup. The reviewable plan never holds a password, recipient
//! or address key. Keep those inputs separate and short lived.

use super::{ask_checked, ask_choice, ask_text, ask_yes, folder, set_bool, set_str, table};
use anyhow::{Context, ensure};
use hermod_server::email::{self, Mailer, Mode, Settings};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use toml_edit::{DocumentMut, Item, value};
use zeroize::Zeroizing;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Answers {
    enabled: Option<bool>,
    host: Option<String>,
    port: Option<u16>,
    tls: Option<Mode>,
    username: Option<String>,
    from: Option<String>,
    password_file: Option<PathBuf>,
    key_file: Option<PathBuf>,
    password_source: Option<PathBuf>,
    require: Option<bool>,
    password_reset: Option<bool>,
    send_test: Option<bool>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Plan {
    pub settings: Settings,
    pub require: bool,
    pub reset: bool,
    pub send_test: bool,
    edited: bool,
    set_reset: bool,
    source: Option<PathBuf>,
}

impl Plan {
    pub fn ask(&mut self) -> anyhow::Result<()> {
        let s = &self.settings;
        if !ask_yes("Step 7: Enable email verification and delivery?", s.enabled)? {
            return self.apply(Answers {
                enabled: Some(false),
                ..Default::default()
            });
        }
        let host = ask_text("SMTP host", &s.host)?;
        let port = ask_checked(
            || ask_text("SMTP port", &s.port.to_string()),
            |text| {
                text.parse::<u16>()
                    .ok()
                    .filter(|v| *v != 0)
                    .ok_or_else(|| "enter a port from 1 to 65535".to_owned())
            },
        )?;
        let tls = match ask_choice(
            "Encryption for SMTP",
            &["Require STARTTLS", "Use implicit TLS"],
            usize::from(matches!(s.tls, Mode::Tls)),
        )? {
            0 => Mode::Starttls,
            _ => Mode::Tls,
        };
        let username = ask_text("SMTP login", &s.username)?;
        let from = ask_text("Sender name and address", &s.from)?;
        let password_file = ask_text(
            "SMTP password file (keep an existing file or choose a new path to set a password)",
            &s.password_file.to_string_lossy(),
        )?;
        let key_file = ask_text(
            "Address key file (keep the same key across updates)",
            &s.key_file.to_string_lossy(),
        )?;
        let require = ask_yes(
            "Require a verified email address for sign-up?",
            self.require,
        )?;
        let reset = ask_yes("Allow password reset by email?", self.reset)?;
        let test = ask_yes("Send a test email after confirmation?", false)?;
        self.apply(Answers {
            enabled: Some(true),
            host: Some(host),
            port: Some(port),
            tls: Some(tls),
            username: Some(username),
            from: Some(from),
            password_file: Some(password_file.into()),
            key_file: Some(key_file.into()),
            require: Some(require),
            password_reset: Some(reset),
            send_test: Some(test),
            password_source: None,
        })
    }

    pub fn apply(&mut self, a: Answers) -> anyhow::Result<()> {
        let s = &mut self.settings;
        self.edited = true;
        s.enabled = a.enabled.unwrap_or(s.enabled);
        self.source = a.password_source;
        self.send_test = a.send_test.unwrap_or(false);
        ensure!(
            s.enabled
                || !(self.send_test
                    || self.source.is_some()
                    || a.require == Some(true)
                    || a.password_reset == Some(true)),
            "Enable email before requiring verification, reset or delivery."
        );
        if let Some(host) = a.host {
            s.host = host;
        }
        if let Some(port) = a.port {
            s.port = port;
        }
        if let Some(tls) = a.tls {
            s.tls = tls;
        }
        if let Some(login) = a.username {
            s.username = login;
        }
        if let Some(from) = a.from {
            s.from = from;
        }
        if let Some(path) = a.password_file {
            s.password_file = path;
        }
        if let Some(path) = a.key_file {
            s.key_file = path;
        }
        self.require = s.enabled && a.require.unwrap_or(self.require);
        self.reset = s.enabled && a.password_reset.unwrap_or(self.reset);
        self.set_reset = a.password_reset.is_some() || !s.enabled;
        if self.set_reset {
            s.password_reset = self.reset;
        }
        Ok(())
    }

    pub fn policy(&self) -> Option<email::SetupPolicy> {
        self.edited.then_some(email::SetupPolicy {
            require: self.require,
            reset: self.set_reset.then_some(self.reset),
        })
    }

    pub fn write(&self, doc: &mut DocumentMut) -> anyhow::Result<()> {
        if !self.edited {
            return Ok(());
        }
        let s = &self.settings;
        set_bool(doc, "email", "enabled", s.enabled, false);
        set_bool(doc, "email", "password_reset", s.password_reset, false);
        if !s.enabled {
            return Ok(());
        }
        let section = table(doc, "email");
        if section.get("port").and_then(Item::as_integer) != Some(i64::from(s.port)) {
            section["port"] = value(i64::from(s.port));
        }
        for (key, text) in [
            ("host", s.host.as_str()),
            (
                "tls",
                match s.tls {
                    Mode::Starttls => "starttls",
                    Mode::Tls => "tls",
                },
            ),
            ("username", s.username.as_str()),
            ("from", s.from.as_str()),
            (
                "password_file",
                s.password_file.to_str().context("Invalid SMTP file path")?,
            ),
            (
                "key_file",
                s.key_file.to_str().context("Invalid address key path")?,
            ),
        ] {
            ensure!(!text.trim().is_empty(), "Missing email setting: {key}.");
            set_str(doc, "email", key, Some(text));
        }
        Ok(())
    }
}

/// Inputs for files that don't exist yet. Drop and wipe these as
/// soon as setup has checked or installed them.
#[derive(Default)]
pub(super) struct Inputs {
    password: Option<Zeroizing<Vec<u8>>>,
    key: Option<Zeroizing<Vec<u8>>>,
}

fn destination(path: &Path) -> anyhow::Result<PathBuf> {
    let dir = folder(path)
        .canonicalize()
        .context("Check the folder for each email file.")?;
    Ok(dir.join(
        path.file_name()
            .context("Give a file name for each email secret.")?,
    ))
}

impl Inputs {
    pub fn prepare(
        plan: &Plan,
        path: &Path,
        file: &hermod_server::config::FileConfig,
        interactive: bool,
        keep_key: bool,
        uid: u32,
    ) -> anyhow::Result<Self> {
        let s = &file.email;
        if !s.enabled {
            return Ok(Self::default());
        }
        let password_file = destination(&s.password_file)?;
        let key_file = destination(&s.key_file)?;
        for other in [destination(path)?, destination(&file.database.path)?] {
            ensure!(
                password_file != other && key_file != other,
                "Use separate files for the configuration, database and email secrets."
            );
        }
        ensure!(
            password_file != key_file,
            "Use separate files for the SMTP password and address key."
        );
        let key = if s.key_file.try_exists()? {
            None
        } else {
            ensure!(
                !keep_key,
                "Restore the existing address key. Creating another would invalidate existing addresses."
            );
            Some(email::new_address_key())
        };
        let password = if let Some(source) = &plan.source {
            Some(email::password_input(source)?)
        } else if s.password_file.try_exists()? {
            None
        } else {
            ensure!(
                interactive,
                "Supply a private password_source file or provision the SMTP password file first."
            );
            let first = Zeroizing::new(rpassword::prompt_password("SMTP password: ")?);
            let again = Zeroizing::new(rpassword::prompt_password("Confirm SMTP password: ")?);
            ensure!(
                !first.is_empty() && first == again,
                "Enter the same nonempty SMTP password twice."
            );
            Some(Zeroizing::new(first.as_bytes().to_vec()))
        };
        let mut inputs = Self { password, key };
        Mailer::check_setup(
            s,
            inputs.password.as_deref().map(Vec::as_slice),
            inputs.key.as_deref().map(Vec::as_slice),
            uid,
        )?;
        // A matching preexisting destination is already provisioned.
        if s.password_file.try_exists()? {
            inputs.password = None;
        }
        Ok(inputs)
    }

    pub fn pending(&self) -> bool {
        self.password.is_some() || self.key.is_some()
    }

    /// Never replace either live file. A new password uses a fresh
    /// destination so a failed setup leaves the old config usable.
    pub fn install(self, settings: &Settings, service: Service) -> anyhow::Result<Installed> {
        let mut files = Installed::default();
        for (data, path) in [
            (self.password, &settings.password_file),
            (self.key, &settings.key_file),
        ] {
            let Some(data) = data else { continue };
            use std::io::Write;
            let mut file = tempfile::NamedTempFile::new_in(folder(path))?;
            file.write_all(&data)?;
            service.protect(file.as_file())?;
            file.as_file().sync_all()?;
            file.into_temp_path()
                .persist_noclobber(path)
                .context("Creating a private email file")?;
            files.0.push(tempfile::TempPath::try_from_path(path)?);
        }
        Ok(files)
    }
}

/// Uncommitted files disappear if any later validation or write fails.
#[derive(Default)]
pub(super) struct Installed(Vec<tempfile::TempPath>);
impl Installed {
    pub fn commit(self) -> anyhow::Result<()> {
        for file in self.0 {
            file.keep()?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) struct Service {
    pub uid: u32,
    #[cfg(unix)]
    pub gid: u32,
}
impl Service {
    // The package makes the service account the owner of the database
    // directory. The config directory belongs to root.
    pub fn for_database(_database: &Path) -> anyhow::Result<Self> {
        #[cfg(unix)]
        {
            use rustix::process::{getegid, geteuid};
            if geteuid().is_root() && crate::not_root().is_err() {
                let st = rustix::fs::stat(folder(_database))?;
                ensure!(
                    st.st_uid != 0,
                    "The database folder must belong to the service user. Check the database path."
                );
                return Ok(Self {
                    uid: st.st_uid,
                    gid: st.st_gid,
                });
            }
            Ok(Self {
                uid: geteuid().as_raw(),
                gid: getegid().as_raw(),
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self { uid: 0 })
        }
    }

    fn protect(self, _file: &std::fs::File) -> anyhow::Result<()> {
        #[cfg(unix)]
        {
            use rustix::fs::{Gid, Mode, Uid, fchmod, fchown};
            if rustix::process::geteuid().is_root() {
                fchown(
                    _file,
                    Some(Uid::from_raw(self.uid)),
                    Some(Gid::from_raw(self.gid)),
                )?;
            }
            fchmod(_file, Mode::from_raw_mode(0o600))?;
        }
        Ok(())
    }
}
