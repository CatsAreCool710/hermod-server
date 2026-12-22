//! What the server says about itself: `/about`, what it can and cannot
//! see (`/about/privacy`), the Owners' terms and privacy policy, the
//! logo and the sheet with the Owners' accent colors, and
//! `/admin/server`, where Owners set all of it.
//!
//! Plain text only: nothing the Owners write is taken as HTML, and the
//! accent colors reach the pages only through `/brand.css`, made from
//! colors the server checked. Nothing is loaded from anywhere else.

use axum::Router;
use axum::extract::{Form, Multipart, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum_extra::extract::CookieJar;
use hermod_proto::about::{About, MAX_DESCRIPTION, MAX_LOCATION};
use hermod_proto::{AdminRequest, MAX_SERVER_NAME, SettingsChange, SignupMode};
use hermod_server::about::{self as info, Info, MAX_POLICY};
use hermod_server::brand::{self, MAX_LOGO_BYTES, MAX_LOGO_PIXELS};
use hermod_server::web_api::describe_signups;
use hermod_server::{AppState, SERVER_NAME};
use maud::{Markup, html};
use serde::Deserialize;

use crate::web::{
    Flash, brand as site_brand, capitalize, checked, csrf_field, field, flash, internal, logo_url,
    page, page_with, session, status_page,
};

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/about", get(about))
        .route("/about/privacy", get(can_see))
        .route("/about/terms", get(terms))
        .route("/about/privacy-policy", get(privacy_policy))
        .route("/brand.css", get(brand_css))
        .route("/logo", get(logo))
        .route("/admin/server", get(admin_server).post(admin_server_save))
        .route("/admin/server/logo", post(admin_logo))
}

/// What the server publishes about itself, as in its discovery document.
async fn published(state: &AppState) -> anyhow::Result<About> {
    info::published(
        state.db(),
        state.config(),
        state.settings().description,
        Some(""),
    )
    .await
}

/// The facts about the server, as a list of terms and their values: on
/// `/about`, and in short on the home page.
pub(crate) fn facts(state: &AppState, about: &About, mode: SignupMode, short: bool) -> Markup {
    let domain = &state.config().domain;
    html! {
        dl class="facts" {
            dt { "Addresses" }
            dd { "People here have addresses like kim@" (domain) "." }
            dt { "Sign-ups" }
            dd { (capitalize(describe_signups(mode))) "." }
            @if !about.languages.is_empty() {
                dt { "Languages" }
                dd { (about.language_names()) }
            }
            @if let Some(location) = &about.location {
                dt { "Location" }
                dd { (location) }
            }
            @if !short {
                dt { "Contact" }
                dd {
                    @if let Some(email) = &about.contact.email {
                        "Email " a href=(format!("mailto:{email}")) { (email) } ". "
                    }
                    @if let Some(account) = &about.contact.account {
                        "Message " strong { (account) } " in the app. "
                    }
                    "To tell the staff about a person, a message or a channel, report it from the app: reports go to the server's staff."
                }
                @if let Some(numbers) = &about.numbers {
                    dt { "Accounts" }
                    dd { (numbers.accounts) " accounts, " (numbers.active_month) " of them active in the last 30 days." }
                }
                dt { "Version" }
                dd { (SERVER_NAME) }
            }
        }
    }
}

async fn about(State(state): State<AppState>, jar: CookieJar) -> Response {
    let s = session(&state, &jar).await;
    let (about, mode, kept) = match tokio::try_join!(
        published(&state),
        state.db().signup_mode(),
        info::load(state.db()),
    ) {
        Ok(all) => all,
        Err(e) => return internal(e),
    };
    let brand = site_brand();
    let name = brand
        .as_ref()
        .map_or_else(|| state.config().domain.clone(), |b| b.name.clone());
    page_with(
        "About",
        &format!("About {name}"),
        s.as_ref(),
        html! {
            @if let Some(logo) = brand.as_ref().and_then(logo_url) {
                img class="about-logo" src=(logo) alt=(name) width="96" height="96";
            }
            @if let Some(d) = &about.description {
                p class="lead" { (d) }
            }
            (facts(&state, &about, mode, false))
            // TODO(email verification): the server rules go here, numbered,
            // once the rules are built.
            section class="card" {
                h2 { "Privacy" }
                p { "Staff can't read or hear your conversations. If someone reports a message, staff see what that person chose to send them. " a href="/about/privacy" { "What this server can and cannot see" } "." }
                @if kept.terms.is_some() || kept.privacy_policy.is_some() {
                    ul {
                        @if kept.terms.is_some() {
                            li { a href="/about/terms" { "Terms of service" } }
                        }
                        @if kept.privacy_policy.is_some() {
                            li { a href="/about/privacy-policy" { "Privacy policy" } }
                        }
                    }
                }
            }
            @if let Some(blocked) = &about.blocked {
                section class="card" {
                    h2 { "Blocked servers (" (blocked.len()) ")" }
                    @if blocked.is_empty() {
                        p { "This server blocks no other servers." }
                    } @else {
                        p { "This server does not talk to these servers." }
                        ul {
                            @for b in blocked {
                                li {
                                    (b.domain)
                                    @if let Some(reason) = &b.reason { ": " (reason) }
                                }
                            }
                        }
                    }
                }
            }
        },
    )
    .into_response()
}

/// What the server can and cannot see, made from its settings.
async fn can_see(State(state): State<AppState>, jar: CookieJar) -> Response {
    let s = session(&state, &jar).await;
    let settings = state.settings();
    let config = state.config();
    let h = settings.history;
    let addresses = match config.log_addresses {
        hermod_server::config::LogAddresses::All => {
            "Its logs keep the network address of every log-in and sign-up."
        }
        hermod_server::config::LogAddresses::Failures => {
            "Its logs keep the network address of failed log-ins only, to slow down people guessing passwords."
        }
        hermod_server::config::LogAddresses::None => "Its logs keep no network addresses.",
    };
    page(
        "What this server can and cannot see",
        s.as_ref(),
        html! {
            p class="lead" { "This page is made from the server's own settings, so it stays true when they change." }
            section class="card" {
                h2 { "It cannot" }
                ul {
                    li { "Hear what anyone says or read what they write. Voice and text are end-to-end encrypted on the devices; the server only passes them on." }
                    li { "Learn anyone's password. Logging in uses OPAQUE: the server keeps a record that cannot be turned back into the password." }
                    li { "See anyone's contact list, profile or keys in the clear." }
                }
                p { "Staff can't read or hear your conversations. If someone reports a message, staff see what that person chose to send them." }
            }
            section class="card" {
                h2 { "It can see" }
                ul {
                    li { "Who has an account, when they log in, and how many devices they have." }
                    li { "Who is in which conversation, and when and for how long someone talks or writes." }
                    li { (addresses) }
                    li {
                        @if h == hermod_proto::Retention::NONE {
                            "It keeps no history: what is said reaches only those connected at the time."
                        } @else {
                            "It keeps encrypted history for people who were away: text for up to " (h.text_days) " days, voice for up to " (h.voice_hours) " hours. It cannot open it."
                        }
                    }
                    @if config.federation.enabled {
                        li { "Federation is on: other servers learn which of this server's accounts are in conversations with theirs, and when, never what is said." }
                    } @else {
                        li { "Federation is off: this server talks to no other server." }
                    }
                    @if config.push_enabled {
                        li { "Push notifications go through the push service each phone uses. They are encrypted to the device; the push service sees only when one is sent." }
                    }
                }
            }
        },
    )
    .into_response()
}

async fn policy_page(
    state: AppState,
    jar: CookieJar,
    title: &str,
    text: impl FnOnce(Info) -> Option<String>,
) -> Response {
    let s = session(&state, &jar).await;
    let kept = match info::load(state.db()).await {
        Ok(kept) => kept,
        Err(e) => return internal(e),
    };
    match text(kept) {
        Some(text) => {
            page(title, s.as_ref(), html! { div class="policy" { (text) } }).into_response()
        }
        None => status_page(
            StatusCode::NOT_FOUND,
            title,
            "This server's Owners have not written one. The about page says what the server can and cannot see.",
        ),
    }
}

async fn terms(State(state): State<AppState>, jar: CookieJar) -> Response {
    policy_page(state, jar, "Terms of service", |i| i.terms).await
}

async fn privacy_policy(State(state): State<AppState>, jar: CookieJar) -> Response {
    policy_page(state, jar, "Privacy policy", |i| i.privacy_policy).await
}

/// The Owners' accent colors, as custom properties over the pages' own.
async fn brand_css(State(state): State<AppState>) -> Response {
    let settings = state.settings();
    let mut css = String::from("/* The Owners' accent colors, checked for contrast. */\n");
    // The colors were checked as #rrggbb when set; nothing else is
    // written here.
    let checked = |c: &Option<String>| c.clone().filter(|c| hermod_proto::is_hex_color(c));
    if let Some(c) = checked(&settings.accent) {
        css.push_str(&format!(
            "@media (prefers-color-scheme: light) {{ :root {{ --accent: {c}; --accent-hover: {c}; --focus: {c}; }} }}\n"
        ));
    }
    if let Some(c) = checked(&settings.accent_dark) {
        css.push_str(&format!(
            "@media (prefers-color-scheme: dark) {{ :root {{ --accent: {c}; --accent-hover: {c}; --focus: {c}; }} }}\n"
        ));
    }
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        css,
    )
        .into_response()
}

/// The logo, re-encoded when it was set.
async fn logo(State(state): State<AppState>) -> Response {
    match brand::stored_logo(state.db()).await {
        Ok(Some((logo, _))) => (
            [
                (header::CONTENT_TYPE, logo.mime),
                (header::CACHE_CONTROL, "public, max-age=86400"),
            ],
            logo.bytes,
        )
            .into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => internal(e),
    }
}

// --- /admin/server ----------------------------------------------------------

fn not_owner(s: &hermod_server::db::TokenUse) -> Response {
    (
        StatusCode::FORBIDDEN,
        page(
            "Owners only",
            Some(s),
            html! { p role="alert" { "Only the server's Owners can change how it presents itself." } },
        ),
    )
        .into_response()
}

async fn admin_server(State(state): State<AppState>, jar: CookieJar) -> Response {
    match session(&state, &jar).await {
        Some(s) if s.account.is_owner() => admin_server_view(&state, &s, Flash::None).await,
        Some(s) => not_owner(&s),
        None => Redirect::to("/login").into_response(),
    }
}

#[derive(Deserialize)]
struct ServerForm {
    csrf: String,
    action: String,
    #[serde(default)]
    desktop: String,
    #[serde(default)]
    android: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    accent: String,
    #[serde(default)]
    accent_dark: String,
    #[serde(default)]
    languages: String,
    #[serde(default)]
    location: String,
    #[serde(default)]
    contact_email: String,
    #[serde(default)]
    contact_account: String,
    #[serde(default)]
    terms: String,
    #[serde(default)]
    privacy_policy: String,
    #[serde(default)]
    publish_blocked: Option<String>,
    #[serde(default)]
    publish_numbers: Option<String>,
}

async fn admin_server_save(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<ServerForm>,
) -> Response {
    let s = match checked(&state, &jar, &headers, &form.csrf).await {
        Ok(s) => s,
        Err(response) => return response,
    };
    if !s.account.is_owner() {
        return not_owner(&s);
    }
    let f = match form.action.as_str() {
        "downloads" => match crate::open::Downloads::new(form.desktop, form.android) {
            Some(downloads) => match downloads.save(&state).await {
                Ok(()) => Flash::Ok("Saved the app download links.".into()),
                Err(error) => return internal(error),
            },
            None => Flash::Problem(
                "Use public HTTPS download addresses without a login, query or fragment.".into(),
            ),
        },
        "brand" => {
            let request = AdminRequest::SetSettings {
                change: SettingsChange {
                    name: Some(form.name),
                    description: Some(form.description),
                    accent: Some(form.accent),
                    accent_dark: Some(form.accent_dark),
                    ..SettingsChange::default()
                },
            };
            match state.admin_apply(s.account.id, request).await {
                Ok(done) => {
                    state.broadcast_admin_state().await;
                    Flash::Ok(done.unwrap_or_else(|| "Saved.".into()))
                }
                Err(problem) => Flash::Problem(capitalize(&problem)),
            }
        }
        "info" => match info_from(&form) {
            Ok(kept) => match info::save(state.db(), &kept).await {
                Ok(Ok(())) => Flash::Ok("Saved the server information.".into()),
                Ok(Err(problem)) => Flash::Problem(capitalize(&problem)),
                Err(e) => return internal(e),
            },
            Err(problem) => Flash::Problem(capitalize(&problem)),
        },
        "remove_logo" => match state.db().remove_brand_logo().await {
            Ok(true) => Flash::Ok("Removed the logo.".into()),
            Ok(false) => Flash::Ok("There was no logo.".into()),
            Err(e) => return internal(e),
        },
        _ => Flash::Problem("Something went wrong. Reload the page and try again.".into()),
    };
    admin_server_view(&state, &s, f).await
}

/// The server information as the form gives it.
fn info_from(form: &ServerForm) -> Result<Info, String> {
    Ok(Info {
        languages: info::languages(&form.languages)?,
        location: hermod_proto::about::location(&form.location)?,
        contact_email: hermod_proto::about::contact_email(&form.contact_email)?,
        contact_account: Some(form.contact_account.trim().to_string()).filter(|a| !a.is_empty()),
        terms: info::policy(&form.terms, "terms")?,
        privacy_policy: info::policy(&form.privacy_policy, "privacy policy")?,
        publish_blocked: form.publish_blocked.is_some(),
        publish_numbers: form.publish_numbers.is_some(),
    })
}

/// A new logo, sent as a file from the form.
async fn admin_logo(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    mut multipart: Multipart,
) -> Response {
    let mut csrf = String::new();
    let mut file: Option<Vec<u8>> = None;
    loop {
        match multipart.next_field().await {
            Ok(Some(part)) => match part.name() {
                Some("csrf") => csrf = part.text().await.unwrap_or_default(),
                Some("logo") => match part.bytes().await {
                    Ok(bytes) => file = Some(bytes.to_vec()),
                    Err(_) => file = Some(vec![0; MAX_LOGO_BYTES + 1]),
                },
                _ => {}
            },
            Ok(None) => break,
            Err(_) => {
                return status_page(
                    StatusCode::BAD_REQUEST,
                    "Logo not sent",
                    "The logo could not be read from the form. Choose a PNG or WebP file of at most 256 KB.",
                );
            }
        }
    }
    let s = match checked(&state, &jar, &headers, &csrf).await {
        Ok(s) => s,
        Err(response) => return response,
    };
    if !s.account.is_owner() {
        return not_owner(&s);
    }
    let f = match file.filter(|f| !f.is_empty()) {
        None => Flash::Field("logo", "Choose a PNG or WebP file.".into()),
        Some(file) => match brand::set_logo(state.db(), &file).await {
            Ok(Ok(_)) => Flash::Ok("Saved the logo.".into()),
            Ok(Err(problem)) => Flash::Field("logo", problem),
            Err(e) => return internal(e),
        },
    };
    admin_server_view(&state, &s, f).await
}

async fn admin_server_view(
    state: &AppState,
    s: &hermod_server::db::TokenUse,
    f: Flash,
) -> Response {
    let settings = match state.reload_settings().await {
        Ok(settings) => settings,
        Err(e) => return internal(e),
    };
    let kept = match info::load(state.db()).await {
        Ok(kept) => kept,
        Err(e) => return internal(e),
    };
    let downloads = crate::open::Downloads::load(state).await;
    let has_logo = site_brand().is_some_and(|b| b.logo.is_some())
        || state
            .db()
            .brand_logo_changed()
            .await
            .ok()
            .flatten()
            .is_some();
    let csrf = csrf_field(s);
    let text = |id: &'static str, label: &str, hint: Option<Markup>, value: &str, most: usize| {
        field(&f, id, label, hint, |described, invalid| {
            html! {
                input type="text" id=(id) name=(id) value=(value) maxlength=(most)
                    aria-describedby=[described] aria-invalid=[invalid];
            }
        })
    };
    let area = |id: &'static str, label: &str, hint: Markup, value: &str| {
        field(&f, id, label, Some(hint), |described, invalid| {
            html! {
                textarea id=(id) name=(id) rows="8" maxlength=(MAX_POLICY)
                    aria-describedby=[described] aria-invalid=[invalid] { (value) }
            }
        })
    };
    let check = |id: &'static str, label: &str, on: bool| {
        html! {
            div class="choice" {
                input type="checkbox" id=(id) name=(id) value="on" checked[on];
                label for=(id) { (label) }
            }
        }
    };
    page(
        "Server branding and information",
        Some(s),
        html! {
            (flash(&f))
            p { "How the server presents itself on its pages and to the apps before people sign up. " a href="/about" { "See the about page" } "." }
            section class="card" {
                h2 { "App downloads" }
                p { "Public HTTPS addresses for the home and link pages. Leave a field empty to hide that download." }
                form method="post" action="/admin/server" {
                    (csrf)
                    input type="hidden" name="action" value="downloads";
                    (text("desktop", "Desktop download", None, &downloads.desktop, 2048))
                    (text("android", "Android download", None, &downloads.android, 2048))
                    button type="submit" { "Save app downloads" }
                }
            }
            section class="card" {
                h2 { "Name, description and colors" }
                form method="post" action="/admin/server" {
                    (csrf)
                    input type="hidden" name="action" value="brand";
                    (text("name", "Name", Some(html! { "Shown as Welcome to NAME and in every page's title. Empty uses the domain." }), settings.name.as_deref().unwrap_or(""), MAX_SERVER_NAME))
                    (text("description", "Description", Some(html! { "A sentence or two, plain text, at most " (MAX_DESCRIPTION) " characters." }), settings.description.as_deref().unwrap_or(""), MAX_DESCRIPTION))
                    (text("accent", "Accent color, light theme", Some(html! { "For links and buttons, such as #1d4ed8. It needs 4.5 to 1 contrast with the light background. Empty uses Hermod's." }), settings.accent.as_deref().unwrap_or(""), 64))
                    (text("accent_dark", "Accent color, dark theme", Some(html! { "Such as #8db4ff. It needs 4.5 to 1 contrast with the dark background. Empty uses Hermod's." }), settings.accent_dark.as_deref().unwrap_or(""), 64))
                    button type="submit" class="primary" { "Save" }
                }
            }
            section class="card" {
                h2 { "Logo" }
                p { "A PNG or WebP image, at most " (MAX_LOGO_BYTES / 1024) " KB and " (MAX_LOGO_PIXELS) " by " (MAX_LOGO_PIXELS) " pixels. It is shown beside the name, with the name as its text, and is the pages' icon. It is never shown in the apps." }
                form method="post" action="/admin/server/logo" enctype="multipart/form-data" {
                    (csrf)
                    (field(&f, "logo", "Logo file", None, |described, invalid| html! {
                        input type="file" id="logo" name="logo" accept="image/png,image/webp"
                            aria-describedby=[described] aria-invalid=[invalid];
                    }))
                    button type="submit" class="primary" { "Upload logo" }
                }
                @if has_logo {
                    form method="post" action="/admin/server" {
                        (csrf)
                        input type="hidden" name="action" value="remove_logo";
                        button type="submit" class="danger" { "Remove the logo" }
                    }
                }
            }
            section class="card" {
                h2 { "Server information" }
                form method="post" action="/admin/server" {
                    (csrf)
                    input type="hidden" name="action" value="info";
                    (text("languages", "Languages", Some(html! { "The languages people here use, separated by commas, such as English, German." }), &kept.languages.iter().filter_map(|c| hermod_proto::about::language_name(c)).collect::<Vec<_>>().join(", "), 400))
                    (text("location", "Location", Some(html! { "Where the server is run from, which says whose laws apply, such as Run from Germany. Optional." }), kept.location.as_deref().unwrap_or(""), MAX_LOCATION))
                    (text("contact_email", "Contact email", Some(html! { "Optional. Without a contact, people reach the staff by reporting from the app." }), kept.contact_email.as_deref().unwrap_or(""), 254))
                    (text("contact_account", "Contact account", Some(html! { "Optional: a staff account here people can message in the app. Other staff stay hidden." }), kept.contact_account.as_deref().unwrap_or(""), 64))
                    (area("terms", "Terms of service", html! { "Optional plain text, shown on its own page." }, kept.terms.as_deref().unwrap_or("")))
                    (area("privacy_policy", "Privacy policy", html! { "Optional plain text, shown on its own page." }, kept.privacy_policy.as_deref().unwrap_or("")))
                    fieldset {
                        legend { "Publish" }
                        (check("publish_blocked", "The servers this one blocks, and why", kept.publish_blocked))
                        (check("publish_numbers", "How many accounts there are, and how many were active in the last 30 days", kept.publish_numbers))
                    }
                    button type="submit" class="primary" { "Save" }
                }
            }
        },
    )
    .into_response()
}
