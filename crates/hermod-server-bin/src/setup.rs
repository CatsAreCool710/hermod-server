//! `hermod-server setup`: a guided first setup that can be run again.
//!
//! Setup can write the config, private mail files, settings and server
//! information in the database, and the first Owner account. It can
//! send a requested test message. It never writes an nginx site, runs certbot, starts or
//! enables a service, or opens a firewall: it ends with those as commands
//! for the operator to run.
//!
//! Run again, it takes the current config and settings as its defaults.
//! It edits the config with `toml_edit`, so comments and order stay, shows
//! the change line by line (`similar`), copies the old file first, then
//! runs `config check`.
//!
//! The questions are plain lines, one at a time (dialoguer's `Input` and
//! `Confirm`, never its arrow-key `Select`): choices are numbered, and
//! Enter takes the default in brackets. `--answers FILE` answers them from
//! a TOML file instead, and `--dry-run` writes nothing.
//!
//! The steps, in order:
//! 1. checks, 2. domain, 3. where apps connect, 4. web pages,
//! 5. sign-ups, 6. federation, 7. email (see [`mail`]),
//! 8. database backup, 9. how the server presents itself, 10. review and write,
//! 11. the Owner account, 12. what is left to do.

use std::io::IsTerminal;
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use dialoguer::theme::SimpleTheme;
use dialoguer::{Confirm, Input};
use hermod_proto::{ServerRole, SettingsChange, SignupMode};
use hermod_server::about::Info;
use hermod_server::brand::{self, Theme};
use hermod_server::config::{self, FileConfig};
use hermod_server::db::{DATABASE_CONNECTIONS, Db};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use toml_edit::{DocumentMut, Item, Table, value};

use crate::output;

mod mail;

/// The setup command's options.
#[derive(clap::Args)]
pub struct SetupArgs {
    /// Answer from this TOML file instead of asking. Passwords come from
    /// a file (`password_file`) or the environment (`password_env`), never
    /// the command line. See "Setup" in docs/install.md.
    #[arg(long, value_name = "FILE")]
    answers: Option<PathBuf>,
    /// Show what would be written and changed, and write nothing.
    #[arg(long)]
    dry_run: bool,
}

/// Answers from a file: each left out keeps what is there now.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answers {
    domain: Option<String>,
    /// Empty for none: wss:// plus the host that serves the discovery
    /// document.
    websocket_url: Option<String>,
    web: Option<bool>,
    signups: Option<SignupMode>,
    federation: Option<bool>,
    quic: Option<QuicAnswers>,
    email: Option<mail::Answers>,
    database: Option<DatabaseAnswers>,
    about: Option<AboutAnswers>,
    owner: Option<OwnerAnswers>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuicAnswers {
    enabled: Option<bool>,
    /// Empty for none: the server makes its own certificate.
    cert: Option<String>,
    key: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DatabaseAnswers {
    path: Option<String>,
    backup_before_migrate: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AboutAnswers {
    name: Option<String>,
    description: Option<String>,
    accent: Option<String>,
    accent_dark: Option<String>,
    languages: Option<Vec<String>>,
    location: Option<String>,
    contact_email: Option<String>,
    contact_account: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerAnswers {
    name: String,
    /// A file whose first line is the password.
    password_file: Option<PathBuf>,
    /// An environment variable holding the password.
    password_env: Option<String>,
}

/// Everything setup decided: what the config and the database will hold.
#[derive(Debug, Clone)]
struct Plan {
    mail: mail::Plan,
    domain: String,
    websocket_url: Option<String>,
    quic: bool,
    quic_cert: Option<String>,
    quic_key: Option<String>,
    web: bool,
    signups: SignupMode,
    federation: bool,
    database: String,
    backup_before_migrate: bool,
    name: Option<String>,
    description: Option<String>,
    accent: Option<String>,
    accent_dark: Option<String>,
    languages: Vec<String>,
    location: Option<String>,
    contact_email: Option<String>,
    contact_account: Option<String>,
}

/// What is there now, before setup changes anything.
struct Current {
    /// The config file's text, if it exists.
    text: Option<String>,
    plan: Plan,
    /// The Owners, if the database has any.
    owners: Vec<String>,
    /// The rest of the server information, kept as it is.
    info: Info,
}

/// The database's path as the config gives it, relative to the config
/// file's folder.
fn placed(config: &Path, database: &str) -> PathBuf {
    let path = PathBuf::from(database);
    if path.is_relative() {
        config.parent().unwrap_or(Path::new(".")).join(path)
    } else {
        path
    }
}

/// Opens the database without changing it, if it exists.
async fn existing_db(path: &Path) -> anyhow::Result<Option<Db>> {
    if !crate::initialized_database(path).await? {
        return Ok(None);
    }
    Ok(Some(Db::open_read_only(path).await?))
}

/// The defaults: the config file, or a fresh one's values, and the
/// database's settings.
async fn current(path: &Path, answers: Option<&Answers>) -> anyhow::Result<Current> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let file = match &text {
        Some(text) => Some(
            FileConfig::parse(text)
                .with_context(|| format!("in config file {}", path.display()))?,
        ),
        None => None,
    };
    let mut plan = Plan {
        mail: mail::Plan::default(),
        domain: String::new(),
        websocket_url: None,
        quic: true,
        quic_cert: None,
        quic_key: None,
        web: true,
        signups: SignupMode::Closed,
        federation: false,
        // Packages keep the config in /etc and the database here.
        database: if path.starts_with("/etc") {
            "/var/lib/hermod/hermod.db".into()
        } else {
            "hermod.db".into()
        },
        backup_before_migrate: true,
        name: None,
        description: None,
        accent: None,
        accent_dark: None,
        languages: Vec::new(),
        location: None,
        contact_email: None,
        contact_account: None,
    };
    if let Some(f) = &file {
        plan.mail.settings = f.email.clone();
        plan.mail.reset = f.email.password_reset;
        plan.domain = f.server.domain.clone();
        plan.websocket_url = f.server.websocket_url.clone();
        plan.quic = f.quic.enabled;
        let shown = |p: &Option<PathBuf>| p.as_ref().map(|p| p.display().to_string());
        plan.quic_cert = shown(&f.quic.cert);
        plan.quic_key = shown(&f.quic.key);
        plan.web = f.web.enabled();
        plan.federation = f.federation.enabled;
        plan.database = f.database.path.display().to_string();
        plan.backup_before_migrate = f.database.backup_before_migrate;
    }
    let target = match answers {
        Some(a) => a
            .database
            .as_ref()
            .and_then(|d| d.path.clone())
            .unwrap_or_else(|| plan.database.clone()),
        None => ask_text(
            "Database file (choosing another does not move the old one)",
            &plan.database,
        )?,
    };
    if target.trim().is_empty() {
        bail!("Give the target database file.");
    }
    if target != plan.database {
        say!("Switching databases. No accounts or settings will be copied from the old one.");
    }
    plan.database = target;
    let mut owners = Vec::new();
    let mut info = Info::default();
    if let Some(db) = existing_db(&placed(path, &plan.database)).await? {
        plan.signups = db.signup_mode().await?;
        let policy = db.email_policy(&plan.mail.settings).await?;
        plan.mail.require = policy.require;
        plan.mail.reset = policy.password_reset;
        let runtime = match &file {
            Some(f) => f.runtime(),
            None => hermod_server::Config::default(),
        };
        let settings = hermod_server::settings::load(&db, &runtime).await?;
        plan.name = settings.name;
        plan.description = settings.description;
        plan.accent = settings.accent;
        plan.accent_dark = settings.accent_dark;
        info = hermod_server::about::load(&db).await?;
        plan.languages = info.languages.clone();
        plan.location = info.location.clone();
        plan.contact_email = info.contact_email.clone();
        plan.contact_account = info.contact_account.clone();
        owners = db
            .account_list()
            .await?
            .into_iter()
            .filter(|a| a.role == Some(ServerRole::Owner))
            .map(|a| a.name)
            .collect();
        db.close().await;
    }
    Ok(Current {
        text,
        plan,
        owners,
        info,
    })
}

// --- questions --------------------------------------------------------------

/// Asks for one line; Enter takes `default`. For optional answers, `-`
/// means none.
fn ask_text(prompt: &str, default: &str) -> anyhow::Result<String> {
    let mut input = Input::<String>::with_theme(&SimpleTheme)
        .with_prompt(prompt)
        .allow_empty(true);
    if !default.is_empty() {
        input = input.default(default.to_string());
    }
    Ok(input.interact_text()?.trim().to_string())
}

/// An optional answer: Enter keeps `now`, `-` takes it away.
fn ask_optional(prompt: &str, now: Option<&str>) -> anyhow::Result<Option<String>> {
    let hint = if now.is_some() {
        format!("{prompt} (- for none)")
    } else {
        format!("{prompt} (Enter for none)")
    };
    let typed = ask_text(&hint, now.unwrap_or(""))?;
    Ok((!typed.is_empty() && typed != "-").then_some(typed))
}

/// Asks again until `check` takes the answer.
fn ask_checked<A, T>(
    ask: impl Fn() -> anyhow::Result<A>,
    check: impl Fn(A) -> Result<T, String>,
) -> anyhow::Result<T> {
    loop {
        let typed = ask()?;
        match check(typed) {
            Ok(v) => return Ok(v),
            Err(e) => say!("{}", hermod_server::accounts::capitalize(&e)),
        }
    }
}

fn ask_yes(prompt: &str, default: bool) -> anyhow::Result<bool> {
    Ok(Confirm::with_theme(&SimpleTheme)
        .with_prompt(prompt)
        .default(default)
        .wait_for_newline(true)
        .interact()?)
}

/// A numbered choice: the options are listed, and the number is typed.
fn ask_choice(prompt: &str, options: &[&str], default: usize) -> anyhow::Result<usize> {
    say!("{prompt}");
    for (i, option) in options.iter().enumerate() {
        say!("  {}. {option}", i + 1);
    }
    ask_checked(
        || {
            ask_text(
                &format!("Type 1 to {}", options.len()),
                &(default + 1).to_string(),
            )
        },
        |typed| match typed.parse::<usize>() {
            Ok(n) if (1..=options.len()).contains(&n) => Ok(n - 1),
            _ => Err(format!("type a number from 1 to {}", options.len())),
        },
    )
}

/// Says what the domain's name points at, so a wrong DNS record shows
/// now and not when the apps cannot connect.
fn look_up(host: &str) {
    match (host, 443).to_socket_addrs() {
        Ok(found) => {
            let mut addrs: Vec<String> = found.map(|a| a.ip().to_string()).collect();
            addrs.sort();
            addrs.dedup();
            if addrs.is_empty() {
                say!("{host} has no addresses yet.");
            } else {
                say!(
                    "{host} points at {}. Check that these are this machine's public addresses.",
                    addrs.join(", ")
                );
            }
        }
        Err(e) => {
            say!("{host} could not be looked up ({e}). Its DNS records may not be set up yet.")
        }
    }
}

/// Asks every question, with what is there now as the defaults.
fn ask_all(now: &Plan) -> anyhow::Result<Plan> {
    let mut plan = now.clone();
    say!();
    say!("Step 2: Domain. The part after @ in people's addresses, as in kim@example.org.");
    plan.domain = ask_checked(
        || ask_text("Domain", &now.domain),
        |typed| hermod_proto::validate_domain(&typed),
    )?;
    look_up(&plan.domain);

    say!();
    say!(
        "Step 3: Where apps connect. The WebSocket and web pages are plain HTTP behind nginx, which does their TLS. QUIC, on UDP port 7373, does its own TLS."
    );
    plan.websocket_url = ask_checked(
        || {
            ask_optional(
                "WebSocket address, if not on the domain itself, such as wss://hermod.example.org/ws",
                now.websocket_url.as_deref(),
            )
        },
        |typed| match typed {
            Some(url) if !(url.starts_with("wss://") || url.starts_with("ws://")) => {
                Err("the address starts with wss://".to_string())
            }
            other => Ok(other),
        },
    )?;
    if let Some(host) = plan
        .websocket_url
        .as_deref()
        .and_then(|u| url::Url::parse(u).ok())
        .and_then(|u| u.host_str().map(str::to_string))
    {
        look_up(&host);
    }
    plan.quic = ask_yes("Take QUIC connections, the apps' first choice?", now.quic)?;
    if plan.quic {
        say!(
            "QUIC can use a certificate from a certificate authority, such as Let's Encrypt's fullchain.pem and privkey.pem. Without one, the server makes its own and the apps trust it through the discovery document."
        );
        plan.quic_cert = ask_optional("Certificate chain file", now.quic_cert.as_deref())?;
        plan.quic_key = match plan.quic_cert {
            Some(_) => Some(ask_checked(
                || ask_text("Private key file", now.quic_key.as_deref().unwrap_or("")),
                |typed| {
                    if typed.is_empty() {
                        Err("give the key file that goes with the certificate".to_string())
                    } else {
                        Ok(typed)
                    }
                },
            )?),
            None => None,
        };
    }

    say!();
    say!("Step 4: Web pages, for signing up, logging in, and the admin and about pages.");
    plan.web = ask_yes("Turn the web pages on?", now.web)?;

    say!();
    let modes = [SignupMode::Closed, SignupMode::Approval, SignupMode::Open];
    let index = modes.iter().position(|m| *m == now.signups).unwrap_or(0);
    plan.signups = modes[ask_choice(
        "Step 5: Sign-ups. Who can make an account?",
        &[
            "Admins only: sign-ups are closed",
            "Anyone, once an Admin approves",
            "Anyone",
        ],
        index,
    )?];

    say!();
    say!("Step 6: Federation.");
    plan.federation = ask_yes(
        "Talk to the servers of other domains? People here can then add contacts and join channels on other servers. Those servers learn which of your accounts are in conversations with theirs and when, never what is said.",
        now.federation,
    )?;

    plan.mail.ask()?;

    say!();
    say!("Step 8: Database backup.");
    plan.backup_before_migrate = ask_yes(
        "Copy the database before an update changes its layout?",
        now.backup_before_migrate,
    )?;

    say!();
    say!(
        "Step 9: How the server presents itself, on its web pages and in the apps before people sign up. Enter keeps each as it is."
    );
    plan.name = ask_checked(
        || ask_optional("Name, such as Example Talk", now.name.as_deref()),
        |typed| hermod_proto::server_name(typed.as_deref().unwrap_or("")),
    )?;
    plan.description = ask_checked(
        || ask_optional("Description, a sentence or two", now.description.as_deref()),
        |typed| hermod_proto::about::description(typed.as_deref().unwrap_or("")),
    )?;
    plan.accent = ask_checked(
        || {
            ask_optional(
                "Accent color for links and buttons in the light theme, such as #1d4ed8",
                now.accent.as_deref(),
            )
        },
        |typed| brand::accent(typed.as_deref().unwrap_or(""), Theme::Light),
    )?;
    plan.accent_dark = ask_checked(
        || {
            ask_optional(
                "Accent color in the dark theme, such as #8db4ff",
                now.accent_dark.as_deref(),
            )
        },
        |typed| brand::accent(typed.as_deref().unwrap_or(""), Theme::Dark),
    )?;
    let languages = now
        .languages
        .iter()
        .filter_map(|c| hermod_proto::about::language_name(c))
        .collect::<Vec<_>>()
        .join(", ");
    plan.languages = ask_checked(
        || {
            ask_optional(
                "Languages people here use, separated by commas, such as English, German",
                Some(languages.as_str()).filter(|l| !l.is_empty()),
            )
        },
        |typed| hermod_proto::about::languages(typed.as_deref().unwrap_or("")),
    )?;
    plan.location = ask_checked(
        || {
            ask_optional(
                "Where the server is run from, such as Run from Germany",
                now.location.as_deref(),
            )
        },
        |typed| hermod_proto::about::location(typed.as_deref().unwrap_or("")),
    )?;
    say!(
        "A contact is optional. Without one, people reach the staff by reporting from the app, and the staff stay hidden."
    );
    plan.contact_email = ask_checked(
        || ask_optional("Contact email", now.contact_email.as_deref()),
        |typed| hermod_proto::about::contact_email(typed.as_deref().unwrap_or("")),
    )?;
    plan.contact_account = ask_optional(
        "Contact account: a staff account people can message in the app",
        now.contact_account.as_deref(),
    )?;
    Ok(plan)
}

/// The plan an answers file gives, over what is there now.
fn from_answers(now: &Plan, a: Answers) -> anyhow::Result<Plan> {
    let mut plan = now.clone();
    let none_if_empty = |s: String| Some(s.trim().to_string()).filter(|s| !s.is_empty());
    if let Some(mail) = a.email {
        plan.mail.apply(mail)?;
    }
    if let Some(d) = a.domain {
        plan.domain = hermod_proto::validate_domain(&d).map_err(anyhow::Error::msg)?;
    }
    if let Some(url) = a.websocket_url {
        plan.websocket_url = none_if_empty(url);
    }
    if let Some(web) = a.web {
        plan.web = web;
    }
    if let Some(s) = a.signups {
        plan.signups = s;
    }
    if let Some(f) = a.federation {
        plan.federation = f;
    }
    if let Some(q) = a.quic {
        if let Some(on) = q.enabled {
            plan.quic = on;
        }
        if let Some(c) = q.cert {
            plan.quic_cert = none_if_empty(c);
        }
        if let Some(k) = q.key {
            plan.quic_key = none_if_empty(k);
        }
    }
    if let Some(b) = a.database.and_then(|d| d.backup_before_migrate) {
        plan.backup_before_migrate = b;
    }
    if let Some(about) = a.about {
        let fail = |e: String| anyhow::anyhow!("about: {e}");
        if let Some(n) = about.name {
            plan.name = hermod_proto::server_name(&n).map_err(fail)?;
        }
        if let Some(d) = about.description {
            plan.description = hermod_proto::about::description(&d).map_err(fail)?;
        }
        if let Some(c) = about.accent {
            plan.accent = brand::accent(&c, Theme::Light).map_err(fail)?;
        }
        if let Some(c) = about.accent_dark {
            plan.accent_dark = brand::accent(&c, Theme::Dark).map_err(fail)?;
        }
        if let Some(l) = about.languages {
            plan.languages = hermod_proto::about::languages(&l.join(",")).map_err(fail)?;
        }
        if let Some(l) = about.location {
            plan.location = hermod_proto::about::location(&l).map_err(fail)?;
        }
        if let Some(e) = about.contact_email {
            plan.contact_email = hermod_proto::about::contact_email(&e).map_err(fail)?;
        }
        if let Some(c) = about.contact_account {
            plan.contact_account = none_if_empty(c);
        }
    }
    if plan.domain.is_empty() {
        bail!("the answers give no domain, and there is no config file to take it from");
    }
    if plan.quic && plan.quic_cert.is_some() != plan.quic_key.is_some() {
        bail!("quic: give both cert and key, or neither");
    }
    Ok(plan)
}

/// The Owner's password from an answers file: from a file's first line,
/// or from the environment. Never from the command line.
fn answers_password(owner: &OwnerAnswers) -> anyhow::Result<SecretString> {
    let password = match (&owner.password_file, &owner.password_env) {
        (Some(file), None) => {
            let text = zeroize::Zeroizing::new(
                std::fs::read_to_string(file)
                    .with_context(|| format!("reading owner.password_file {}", file.display()))?,
            );
            SecretString::from(text.lines().next().unwrap_or("").to_string())
        }
        (None, Some(var)) => SecretString::from(
            std::env::var(var).with_context(|| format!("owner.password_env {var} is not set"))?,
        ),
        _ => bail!("owner: give password_file or password_env, one of them"),
    };
    if password.expose_secret().is_empty() {
        bail!("owner: the password is empty");
    }
    Ok(password)
}

// --- the config file ----------------------------------------------------------

fn table<'a>(doc: &'a mut DocumentMut, name: &str) -> &'a mut Table {
    if !doc.contains_table(name) {
        doc.insert(name, Item::Table(Table::new()));
    }
    doc[name].as_table_mut().expect("a table")
}

/// Sets `key` in `[section]` to `v`, or takes it out for none, leaving the
/// file as it is where it already says so.
fn set_str(doc: &mut DocumentMut, section: &str, key: &str, v: Option<&str>) {
    let t = table(doc, section);
    let now = t.get(key).and_then(Item::as_str);
    match v {
        Some(v) if now != Some(v) => {
            t[key] = value(v);
        }
        None if t.contains_key(key) => {
            t.remove(key);
        }
        _ => {}
    }
}

fn set_bool(doc: &mut DocumentMut, section: &str, key: &str, v: bool, default: bool) {
    let t = table(doc, section);
    match t.get(key).and_then(Item::as_bool) {
        Some(now) if now == v => {}
        // Left out, the default holds: write it only when it differs.
        None if v == default => {}
        _ => t[key] = value(v),
    }
}

/// The config file as `plan` has it: the current file, or a fresh one,
/// with each answer set and every comment kept.
fn config_text(now: Option<&str>, plan: &Plan) -> anyhow::Result<String> {
    let base = match now {
        Some(text) => text.to_string(),
        None => config::sample(&plan.domain, plan.federation),
    };
    let mut doc: DocumentMut = base.parse().context("reading the config file as TOML")?;
    set_str(&mut doc, "server", "domain", Some(&plan.domain));
    set_str(
        &mut doc,
        "server",
        "websocket_url",
        plan.websocket_url.as_deref(),
    );
    set_bool(&mut doc, "quic", "enabled", plan.quic, true);
    set_str(&mut doc, "quic", "cert", plan.quic_cert.as_deref());
    set_str(&mut doc, "quic", "key", plan.quic_key.as_deref());
    set_bool(&mut doc, "web", "enabled", plan.web, true);
    set_bool(&mut doc, "federation", "enabled", plan.federation, false);
    plan.mail.write(&mut doc)?;
    set_str(&mut doc, "database", "path", Some(&plan.database));
    set_bool(
        &mut doc,
        "database",
        "backup_before_migrate",
        plan.backup_before_migrate,
        true,
    );
    let text = doc.to_string();
    FileConfig::parse(&text).context("the new config file")?;
    Ok(text)
}

/// The change from `before` to `after`, line by line.
fn diff(before: &str, after: &str) -> String {
    similar::TextDiff::from_lines(before, after)
        .unified_diff()
        .context_radius(2)
        .header("now", "after setup")
        .to_string()
}

/// The answers, one on each line, for the review.
fn review(plan: &Plan) -> Vec<String> {
    let or_none = |v: &Option<String>| v.clone().unwrap_or_else(|| "none".into());
    let on = |v: bool| if v { "on" } else { "off" };
    vec![
        format!("Domain: {}", plan.domain),
        format!(
            "WebSocket address: {}",
            plan.websocket_url.clone().unwrap_or_else(|| format!(
                "wss://{}/ws, from the discovery document's host",
                plan.domain
            ))
        ),
        format!(
            "QUIC: {}",
            match (plan.quic, &plan.quic_cert) {
                (false, _) => "off".to_string(),
                (true, Some(cert)) => format!("on, with the certificate {cert}"),
                (true, None) => "on, with a certificate the server makes".to_string(),
            }
        ),
        format!("Web pages: {}", on(plan.web)),
        format!(
            "Sign-ups: {}",
            hermod_server::web_api::describe_signups(plan.signups)
        ),
        format!("Federation: {}", on(plan.federation)),
        format!("Email delivery: {}", on(plan.mail.settings.enabled)),
        format!("Verified email required: {}", on(plan.mail.require)),
        format!("Password reset by email: {}", on(plan.mail.reset)),
        format!("Send a test email: {}", on(plan.mail.send_test)),
        format!("Database: {}", plan.database),
        format!(
            "Copy before a database update: {}",
            if plan.backup_before_migrate {
                "yes"
            } else {
                "no"
            }
        ),
        format!("Name: {}", or_none(&plan.name)),
        format!("Description: {}", or_none(&plan.description)),
        format!(
            "Accent colors: light {}, dark {}",
            or_none(&plan.accent),
            or_none(&plan.accent_dark)
        ),
        format!(
            "Languages: {}",
            if plan.languages.is_empty() {
                "none".to_string()
            } else {
                plan.languages
                    .iter()
                    .filter_map(|c| hermod_proto::about::language_name(c))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ),
        format!("Location: {}", or_none(&plan.location)),
        format!(
            "Contact email: {}",
            if plan.contact_email.is_some() {
                "set"
            } else {
                "none"
            }
        ),
        format!("Contact account: {}", or_none(&plan.contact_account)),
    ]
}

/// Where the old config file is copied before it is changed.
fn backup_path(path: &Path) -> PathBuf {
    let stamp = jiff::Timestamp::now()
        .strftime("%Y%m%d-%H%M%S-%fZ")
        .to_string();
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".bak-{stamp}"));
    path.with_file_name(name)
}

/// Gives `path` the group of its folder and mode 0640, as the packages
/// set the config file: root's, readable by the server.
#[cfg(unix)]
fn like_folder(path: &Path, mode: u32, owner_too: bool) -> anyhow::Result<()> {
    use rustix::fs::{Gid, Mode, Uid, chmod, chown, stat};
    let Some(folder) = path.parent() else {
        return Ok(());
    };
    let st = stat(if folder.as_os_str().is_empty() {
        Path::new(".")
    } else {
        folder
    })?;
    if rustix::process::geteuid().is_root() {
        let uid = owner_too.then(|| Uid::from_raw(st.st_uid));
        chown(path, uid, Some(Gid::from_raw(st.st_gid)))?;
    }
    chmod(path, Mode::from_raw_mode(mode as _))?;
    Ok(())
}

#[cfg(not(unix))]
fn like_folder(_path: &Path, _mode: u32, _owner_too: bool) -> anyhow::Result<()> {
    Ok(())
}

/// A privileged installer checks the files and sends any requested
/// test message with the permissions of the account that will run Hermod.
#[cfg(unix)]
fn service_command(
    path: &Path,
    service: mail::Service,
) -> anyhow::Result<Option<std::process::Command>> {
    use std::os::unix::process::CommandExt;
    if service.uid == rustix::process::geteuid().as_raw() {
        return Ok(None);
    }
    let mut cmd = std::process::Command::new(std::env::current_exe()?);
    cmd.arg("--config")
        .arg(path)
        .uid(service.uid)
        .gid(service.gid);
    Ok(Some(cmd))
}

async fn check_as_service(path: &Path, text: &str, _service: mail::Service) -> anyhow::Result<()> {
    #[cfg(unix)]
    if let Some(mut command) = service_command(path, _service)? {
        use std::io::Write;
        use std::process::Stdio;
        let mut child = command
            .args(["config", "check", "--proposed"])
            .stdin(Stdio::piped())
            .spawn()?;
        let sent = child
            .stdin
            .take()
            .context("opening the config check")?
            .write_all(text.as_bytes());
        let status = child.wait()?;
        sent?;
        anyhow::ensure!(status.success(), "Config check failed as the service user.");
        return Ok(());
    }
    crate::check_config(FileConfig::at_path(text, path)?, path, true).await
}

async fn send_test(
    _path: &Path,
    settings: &hermod_server::email::Settings,
    _service: mail::Service,
) -> anyhow::Result<()> {
    #[cfg(unix)]
    if let Some(mut command) = service_command(_path, _service)? {
        let status = command.args(["email", "test"]).status()?;
        anyhow::ensure!(status.success(), "Test email failed.");
        return Ok(());
    }
    crate::test_email(settings).await
}

// --- the command ---------------------------------------------------------------

pub async fn run(args: SetupArgs, path: &Path) -> anyhow::Result<()> {
    let interactive = args.answers.is_none();
    if interactive && !std::io::stdin().is_terminal() {
        bail!(
            "setup asks questions: run it in a terminal, or give the answers with --answers FILE"
        );
    }
    say!(
        "Hermod server setup changes the config, private mail files, database and Owner account. It does not start the service."
    );
    say!();
    say!("Step 1: Checks.");
    #[cfg(unix)]
    if !rustix::process::geteuid().is_root() {
        say!(
            "Not running as root. Setup can write only what this user may; run it with sudo to change /etc/hermod."
        );
    }
    let answers: Option<Answers> = args
        .answers
        .as_ref()
        .map(|file| -> anyhow::Result<_> {
            let text = std::fs::read_to_string(file)
                .with_context(|| format!("reading {}", file.display()))?;
            toml::from_str(&text).map_err(|e| {
                let start = e.span().map_or(0, |s| s.start.min(text.len()));
                let line = text.as_bytes()[..start]
                    .iter()
                    .filter(|&&c| c == b'\n')
                    .count()
                    + 1;
                anyhow::anyhow!(
                    "Invalid answers file at line {line}. Check the setting and its type."
                )
            })
        })
        .transpose()?;
    let now = current(path, answers.as_ref()).await?;
    match &now.text {
        Some(_) => say!(
            "Found {}: its values, and the database's settings, are the defaults.",
            path.display()
        ),
        None => say!("{} does not exist yet: setup makes it.", path.display()),
    }
    if let Some(folder) = placed(path, &now.plan.database).parent()
        && !folder.as_os_str().is_empty()
        && !folder.exists()
    {
        say!(
            "The database's folder, {}, does not exist. The packages and scripts/install.sh make it for the hermod user.",
            folder.display()
        );
    }

    let (plan, owner_answers) = match answers {
        Some(mut answers) => {
            let owner = answers.owner.take();
            (from_answers(&now.plan, answers)?, owner)
        }
        None => (ask_all(&now.plan)?, None),
    };
    let new_text = config_text(now.text.as_deref(), &plan)?;
    let file = FileConfig::at_path(&new_text, path)?;
    let service = mail::Service::for_database(&file.database.path)?;
    let mut keep_key = now.plan.mail.settings.enabled;
    if file.email.enabled
        && !keep_key
        && let Some(db) = existing_db(&file.database.path).await?
    {
        keep_key = db.has_email_addresses().await?;
        db.close().await;
    }
    let inputs =
        mail::Inputs::prepare(&plan.mail, path, &file, interactive, keep_key, service.uid)?;

    say!();
    say!("Step 10: Review.");
    for line in review(&plan) {
        say!("  {line}");
    }
    say!();
    match &now.text {
        Some(old) if old == &new_text => say!("The config file stays as it is."),
        Some(old) => {
            say!("What changes in {}:", path.display());
            output::ask(format_args!("{}", diff(old, &new_text)));
        }
        None => say!(
            "A new config file, {}, made from the commented sample with these answers.",
            path.display()
        ),
    }
    let owner_needed = now.owners.is_empty();
    let db_path = placed(path, &plan.database);
    let owner = if owner_needed {
        let (name, password) = match owner_answers.as_ref() {
            Some(o) => (o.name.clone(), answers_password(o)?),
            None if interactive => {
                say!("Step 11: The first account is the server's Owner.");
                (
                    ask_text("Owner account name", "")?,
                    crate::read_new_password(false)?,
                )
            }
            None => bail!("the answers give no [owner], and the server has none yet"),
        };
        let name =
            Db::check_setup_owner(&name, password.expose_secret()).map_err(crate::auth_error)?;
        Some((name, password))
    } else {
        None
    };
    let info = Info {
        languages: plan.languages.clone(),
        location: plan.location.clone(),
        contact_email: plan.contact_email.clone(),
        contact_account: plan.contact_account.clone(),
        ..now.info.clone()
    };
    info.check().map_err(anyhow::Error::msg)?;
    let runtime = file.runtime();
    let update = SettingsChange {
        name: Some(plan.name.clone().unwrap_or_default()),
        description: Some(plan.description.clone().unwrap_or_default()),
        accent: Some(plan.accent.clone().unwrap_or_default()),
        accent_dark: Some(plan.accent_dark.clone().unwrap_or_default()),
        signups: Some(plan.signups),
        ..SettingsChange::default()
    };
    let settings = hermod_server::settings::from_config(&runtime)
        .changed(&update)
        .map_err(anyhow::Error::msg)?;
    let target = existing_db(&db_path).await?;
    if let (Some(db), Some((name, _))) = (&target, &owner) {
        anyhow::ensure!(
            !db.name_taken(name).await? && db.account_looks_like(name).await?.is_none(),
            "Choose a distinct, unused Owner name."
        );
    }
    if let Some(name) = &info.contact_account
        && !owner
            .as_ref()
            .is_some_and(|(n, _)| hermod_proto::user_key(n) == hermod_proto::user_key(name))
    {
        let staff = match &target {
            Some(db) => db.find_user(name).await?.is_some_and(|a| a.role.is_some()),
            None => false,
        };
        anyhow::ensure!(staff, "The contact account must be on the server's staff.");
    }
    if let Some(db) = target {
        db.close().await;
    }
    if args.dry_run {
        // A dry run validates proposed mail inputs in memory. The
        // other startup checks still run as the service account.
        if inputs.pending() {
            let mut preview: DocumentMut = new_text
                .parse()
                .map_err(|_| anyhow::anyhow!("Invalid proposed config"))?;
            set_bool(&mut preview, "email", "enabled", false, false);
            check_as_service(path, &preview.to_string(), service).await?;
            say!(
                "Mail settings checked in memory. Setup will check the private files as the service user after creation."
            );
        } else {
            check_as_service(path, &new_text, service).await?;
        }
        say!();
        say!("Dry run: nothing was written.");
        if owner_needed {
            say!("A real run would also make the Owner account.");
        }
        return Ok(());
    }
    if interactive && !ask_yes("Write these changes?", true)? {
        say!("Nothing was written.");
        return Ok(());
    }

    let changed = now.text.as_deref() != Some(new_text.as_str());
    let staged = if changed {
        Some(stage_config(path, &new_text)?)
    } else {
        None
    };
    let installed = inputs.install(&file.email, service)?;
    say!("Checking the proposed config:");
    check_as_service(path, &new_text, service).await?;
    if plan.mail.send_test {
        let target = staged.as_ref().map_or(path, |file| file.path());
        send_test(target, &file.email, service).await?;
    }
    // Reserve a new file exclusively. Only this invocation's uncommitted
    // file is removed if setup fails. Never remove an existing database.
    let fresh = if db_path.try_exists()? {
        None
    } else {
        tempfile::NamedTempFile::new_in(folder(&db_path))?
            .into_temp_path()
            .persist_noclobber(&db_path)
            .context("reserving the new database file")?;
        Some(tempfile::TempPath::try_from_path(&db_path)?)
    };
    let db = Db::open_with_backup(&db_path, DATABASE_CONNECTIONS, plan.backup_before_migrate)
        .await
        .with_context(|| format!("opening the database {}", db_path.display()))?;
    let result = async {
        for suffix in ["", "-wal", "-shm"] {
            let mut name = db_path.as_os_str().to_os_string();
            name.push(suffix);
            let file = PathBuf::from(name);
            if file.try_exists()? {
                like_folder(&file, 0o600, true)?;
            }
        }
        let tx = db
            .stage_setup(
                &settings,
                &info,
                owner.as_ref().map(|(n, p)| (n.as_str(), p.expose_secret())),
                runtime.federation.new_accounts == config::NewAccounts::Local,
                plan.mail.policy(),
            )
            .await?;
        let backup = publish_config(path, now.text.as_deref(), staged)?;
        if let Err(error) = tx.commit().await {
            if let Some(copy) = backup {
                std::fs::rename(&copy, path).with_context(|| {
                    format!(
                        "Restore {} to {} before restarting.",
                        copy.display(),
                        path.display()
                    )
                })?;
            } else if changed {
                std::fs::remove_file(path).context("Rerun setup before starting the service.")?;
            }
            return Err(error.into());
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    db.close().await;
    result.context(
        "Setup was not completed. Check the error and rerun setup before starting the service.",
    )?;
    installed.commit()?;
    if let Some(fresh) = fresh {
        fresh.keep()?;
    }
    if changed {
        say!("Wrote {}.", path.display());
    }
    if let Some((name, _)) = owner {
        say!("Created {name}, the server's Owner.");
    } else {
        say!(
            "The server has an Owner already ({}): skipped.",
            now.owners.join(", ")
        );
    }

    say!();
    say!("Step 12: What is left. Setup runs none of these; run them yourself:");
    for line in what_is_left(&plan) {
        say!("  {line}");
    }
    Ok(())
}

/// Refuse a different file after interactive review. Return the copy
/// to restore if the database commit fails.
fn publish_config(
    path: &Path,
    previous: Option<&str>,
    staged: Option<tempfile::NamedTempFile>,
) -> anyhow::Result<Option<PathBuf>> {
    if let Some(old) = previous {
        anyhow::ensure!(
            std::fs::read_to_string(path)? == old,
            "The config changed. Run setup again."
        );
    } else {
        anyhow::ensure!(
            !path.try_exists()?,
            "The config was created. Run setup again."
        );
    }
    let Some(staged) = staged else {
        return Ok(None);
    };
    let backup = if let Some(old) = previous {
        let copy = backup_path(path);
        stage_config(path, old)?
            .persist_noclobber(&copy)
            .context("saving the previous config")?;
        say!("Copied the old file to {}.", copy.display());
        Some(copy)
    } else {
        None
    };
    say!("If interrupted, rerun setup with the same answers before starting the service.");
    if previous.is_some() {
        staged
            .persist(path)
            .context("publishing the checked configuration")?;
    } else {
        staged
            .persist_noclobber(path)
            .context("creating the checked configuration")?;
    }
    Ok(backup)
}

fn folder(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn stage_config(path: &Path, text: &str) -> anyhow::Result<tempfile::NamedTempFile> {
    use std::io::Write;
    let mut file = tempfile::NamedTempFile::new_in(folder(path))?;
    file.write_all(text.as_bytes())?;
    like_folder(file.path(), 0o640, false)?;
    if path.try_exists()? {
        file.as_file()
            .set_permissions(path.metadata()?.permissions())?;
    }
    file.as_file().sync_all()?;
    Ok(file)
}

/// The commands setup leaves to the operator.
fn what_is_left(plan: &Plan) -> Vec<String> {
    let host = plan
        .websocket_url
        .as_deref()
        .and_then(|u| url::Url::parse(u).ok())
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| plan.domain.clone());
    let mut left = vec![
        "Start the server, and start it at boot: sudo systemctl enable --now hermod".to_string(),
        "Or, if it runs already, restart it to read the new settings: sudo systemctl restart hermod".to_string(),
        format!(
            "Put nginx in front for TLS: copy the sample site, packaging/nginx.conf (installed as /usr/share/doc/hermod/nginx.conf), set server_name to {host}{}, and get a certificate for it, such as with: sudo certbot --nginx -d {host}",
            if host != plan.domain {
                format!(", and serve /.well-known/hermod on {} too, passed on to the server, never copied", plan.domain)
            } else {
                String::new()
            }
        ),
    ];
    if plan.quic {
        left.push(
            "Open UDP port 7373 for QUIC in the firewall, such as: sudo ufw allow 7373/udp".into(),
        );
        if plan.quic_cert.is_some() {
            left.push(
                "Let the server read the certificate and pick up renewals: see packaging/certbot-deploy-hook.sh"
                    .into(),
            );
        }
    }
    left.push("Add a logo, if you like: sudo -u hermod hermod-server brand logo FILE".into());
    left
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> Plan {
        Plan {
            mail: mail::Plan::default(),
            domain: "example.org".into(),
            websocket_url: None,
            quic: true,
            quic_cert: None,
            quic_key: None,
            web: true,
            signups: SignupMode::Closed,
            federation: false,
            database: "hermod.db".into(),
            backup_before_migrate: true,
            name: None,
            description: None,
            accent: None,
            accent_dark: None,
            languages: Vec::new(),
            location: None,
            contact_email: None,
            contact_account: None,
        }
    }

    #[test]
    fn a_rerun_keeps_comments_and_changes_only_the_answers() {
        let first = config_text(None, &plan()).unwrap();
        assert!(first.contains("# The domain users are addressed under"));
        let mine = first.replace("[database]", "# Kim's note: keep this.\n[database]");
        let mut next = plan();
        next.quic_cert = Some("/etc/hermod/tls/fullchain.pem".into());
        next.quic_key = Some("/etc/hermod/tls/privkey.pem".into());
        next.web = false;
        let second = config_text(Some(&mine), &next).unwrap();
        assert!(second.contains("# Kim's note: keep this."));
        assert!(second.contains("# The domain users are addressed under"));
        let changes = diff(&mine, &second);
        let changed: Vec<&str> = changes
            .lines()
            .filter(|l| {
                (l.starts_with('+') || l.starts_with('-'))
                    && !l.starts_with("+++")
                    && !l.starts_with("---")
            })
            .collect();
        assert_eq!(
            changed,
            vec![
                "-enabled = true",
                "+enabled = false",
                "+cert = \"/etc/hermod/tls/fullchain.pem\"",
                "+key = \"/etc/hermod/tls/privkey.pem\"",
            ],
            "{changes}"
        );
        // Nothing to change: nothing changes.
        assert_eq!(config_text(Some(&second), &next).unwrap(), second);
    }

    #[test]
    fn setup_never_replaces_another_operators_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hermod.toml");
        for previous in [None, Some("before")] {
            let staged = stage_config(&path, "ours").unwrap();
            std::fs::write(&path, "changed").unwrap();
            assert!(publish_config(&path, previous, Some(staged)).is_err());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "changed");
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn answers_files_refuse_a_password_or_a_typo() {
        let e =
            toml::from_str::<Answers>("[owner]\nname = \"kim\"\npassword = \"x\"\n").unwrap_err();
        assert!(e.to_string().contains("password"), "{e}");
        assert!(toml::from_str::<Answers>("domian = \"example.org\"").is_err());
        let a: Answers = toml::from_str("[about]\naccent = \"#8db4ff\"\n").unwrap();
        let e = from_answers(&plan(), a).unwrap_err();
        assert!(e.to_string().contains("the light background"), "{e}");
    }
}
