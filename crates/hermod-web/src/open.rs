//! A share page never receives the fragment or starts a session.
use crate::{password::Asset, web};
use axum::{
    extract::State,
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
};
use hermod_server::AppState;
use maud::{Markup, html};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

static SCRIPT: LazyLock<Asset> = LazyLock::new(|| {
    Asset::new(
        "/assets/open.js",
        include_bytes!("open.js"),
        "text/javascript; charset=utf-8",
    )
});

pub(crate) async fn script() -> Response {
    SCRIPT.response()
}

pub(crate) async fn page(State(state): State<AppState>) -> Response {
    let downloads = Downloads::load(&state).await;
    let mut response = web::page("Open a Hermod link", None, html! {
        noscript { p { "Copy the original link and paste it into Hermod. This page needs JavaScript to open the app." } }
        button type="button" id="open-app" disabled { "Open in Hermod" }
        p { "If nothing happens, open Hermod and paste the link. Portable copies need this step." }
        button type="button" id="copy-link" disabled { "Copy link" }
        p role="status" id="link-status" {}
        p { a id="signup-here" data-domain=(state.config().domain) hidden { "Create an account here" } }
        (downloads.links())
        script src=(SCRIPT.url) integrity=(SCRIPT.integrity) defer {}
    }).into_response();
    let policy = format!(
        "default-src 'none'; script-src '{}'; style-src 'self'; img-src 'self' data:; form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
        SCRIPT.integrity
    );
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&policy).expect("base64 digest"),
    );
    response
}

const DOWNLOADS: &str = "app_downloads";

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Downloads {
    pub desktop: String,
    pub android: String,
}

impl Downloads {
    pub fn new(desktop: String, android: String) -> Option<Self> {
        fn public(address: String) -> Option<String> {
            let address = address.trim();
            if address.is_empty() {
                return Some(String::new());
            }
            let url = url::Url::parse(address).ok()?;
            (address.len() <= 2048
                && url.scheme() == "https"
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none())
            .then(|| url.into())
        }
        Some(Self {
            desktop: public(desktop)?,
            android: public(android)?,
        })
    }

    pub async fn load(state: &AppState) -> Self {
        state
            .db()
            .setting(DOWNLOADS)
            .await
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_str::<Self>(&v).ok())
            .and_then(|d| Self::new(d.desktop, d.android))
            .unwrap_or_default()
    }

    pub async fn save(&self, state: &AppState) -> anyhow::Result<()> {
        if self.desktop.is_empty() && self.android.is_empty() {
            state.db().delete_setting(DOWNLOADS).await
        } else {
            state
                .db()
                .set_setting(DOWNLOADS, &serde_json::to_string(self)?)
                .await
        }
    }

    pub fn links(&self) -> Markup {
        html! {
            @if !self.desktop.is_empty() || !self.android.is_empty() {
                section {
                    h2 { "Download Hermod" }
                    @if !self.desktop.is_empty() { p { a href=(self.desktop) rel="noreferrer" { "Download Hermod for desktop" } } }
                    @if !self.android.is_empty() { p { a href=(self.android) rel="noreferrer" { "Download Hermod for Android" } } }
                }
            }
        }
    }
}
