//! Plain forms for mail. Only the two pages that actually need a
//! password load the existing integrity-checked OPAQUE assets.
use super::*;
use hermod_proto::email::{Change, Event, Kind, Policy, Request as Action};
use hermod_server::clock::{day, utc_words};

fn text(title: &str, message: &str) -> Response {
    page(title,None,html!{
        p role="status" {(message)}
        p {a href="/login" {"Log in"} " · " a href="/reset" {"Forgot password"} " · " a href="/signup" {"Sign up"}}
    }).into_response()
}

pub(super) async fn resume() -> Response {
    code("", false, None, "")
}

pub(super) fn code(username: &str, reset: bool, issue: Option<&str>, step: &str) -> Response {
    let action = if reset { "/reset" } else { "/signup/code" };
    page("Enter the code we emailed to you",None,html!{
        @if reset {p {"If that address belongs to the account, a code is on its way."}}
        @if let Some(problem)=issue {p role="alert" {(problem)}}
        form class="card" method="post" action=(action) {
            @if !step.is_empty(){input type="hidden" name="continuation" value=(step);}
            @if username.is_empty(){
                label for="check-username" {"Account name"}
                input id="check-username" name="username" required autocomplete="username";
            } @else {
                input type="hidden" name="username" value=(username);
            }
            input type="hidden" name="action" value="check";
            label for="code" {"Six-digit code"}
            input id="code" name="code" required autofocus inputmode="numeric" autocomplete="one-time-code" maxlength="6";
            button type="submit" {"Verify code"}
        }
        form class="card" method="post" action=(action) {
            @if !step.is_empty(){input type="hidden" name="continuation" value=(step);}
            @if username.is_empty(){
                label for="send-username" {"Account name"}
                input id="send-username" name="username" required autocomplete="username";
            } @else {
                input type="hidden" name="username" value=(username);
            }
            input type="hidden" name="action" value="send";
            label for="email" {"Email address"}
            input id="email" type="email" name="email" required autocomplete="email";
            button type="submit" {"Send again"}
        }
    }).into_response()
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct MailForm {
    continuation: String,
    action: String,
    username: String,
    email: String,
    code: String,
    csrf: String,
    operation: String,
    signup_id: String,
    record: String,
    rules: String,
    require: Option<String>,
    reset: Option<String>,
    wait_seconds: Option<u32>,
    accounts_per_address: Option<u32>,
    login_id: String,
    finalization: String,
    review: String,
    second: String,
}

pub(super) async fn signup_code(
    State(state): State<AppState>,
    jar: CookieJar,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<MailForm>,
) -> Response {
    if !same_site(&headers) {
        return forbidden();
    }
    let name = form.username;
    let action = match form.action.as_str() {
        "send" => Action::ResendSignup {
            username: name.clone(),
            email: form.email,
        },
        "check" => Action::VerifySignup {
            username: name.clone(),
            code: form.code,
        },
        _ => return forbidden(),
    };
    match state
        .email_public(&state.client_addr(peer, &headers), action)
        .await
    {
        Event::SignupVerified { pending } if !form.continuation.is_empty() => {
            if let Some((user, next)) = accounts::signup_verified(&state, &form.continuation, &name)
                && let Some(app) = crate::oauth::app_signup(&state, &next).await
            {
                if pending {
                    return waiting_for_admin(app);
                }
                if let Ok(Some(account)) = state.db().find_user(&name).await
                    && account.id == user
                    && !account.disabled
                {
                    return security::logged_in(
                        &state,
                        &state.client_addr(peer, &headers),
                        jar,
                        &account,
                        &app.next,
                        "web sign-up",
                    )
                    .await;
                }
            }
            if pending {
                text(
                    "Request sent",
                    "Your request is waiting for an Admin. Log in after it is approved.",
                )
            } else {
                text(
                    "Account created",
                    "Email verified. The app request expired. Log in from Hermod.",
                )
            }
        }
        Event::SignupVerified { pending: true } => text(
            "Request sent",
            "Email verified. Your request is waiting for an Admin.",
        ),
        Event::SignupVerified { pending: false } => {
            text("Account created", "Email verified. You can log in now.")
        }
        Event::SignupCode { .. } => code(&name, false, None, &form.continuation),
        Event::Problem { message } => code(&name, false, Some(&message), &form.continuation),
        _ => forbidden(),
    }
}

pub(super) async fn reset_page(State(state): State<AppState>) -> Response {
    if !state.email_policy().await.is_ok_and(|p| p.password_reset) {
        return forbidden();
    }
    page("Forgot password",None,html!{
        p {"A reset gives you a login only. Link another device or use recovery words for your keys."}
        form class="card" method="post" action="/reset" {
            input type="hidden" name="action" value="send";
            label for="name" {"Account name"}
            input id="name" name="username" required autocomplete="username";
            label for="email" {"Email address"}
            input id="email" name="email" type="email" required autocomplete="email";
            button type="submit" {"Send code"}
        }
    }).into_response()
}

pub(super) async fn reset(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<MailForm>,
) -> Response {
    if !same_site(&headers) || !state.email_policy().await.is_ok_and(|p| p.password_reset) {
        return forbidden();
    }
    let name = form.username;
    let action = match form.action.as_str() {
        "send" => Action::Reset {
            username: name.clone(),
            email: form.email,
        },
        "check" => Action::CheckReset {
            username: name.clone(),
            code: form.code,
        },
        "finish" => {
            let Some(record) = hermod_proto::from_b64(&form.record) else {
                return forbidden();
            };
            Action::FinishPassword {
                step: form.signup_id,
                record,
            }
        }
        _ => return forbidden(),
    };
    match state
        .email_public(&state.client_addr(peer, &headers), action)
        .await
    {
        Event::ResetRequested => code(&name, true, None, ""),
        Event::ResetVerified { ticket, second } => password::with_scripts(page(
            "Set a new password",
            None,
            html! {
                (password::needs_script("Setting a new password",html!{"Use Forgot password in the Hermod app instead."}))
                (password::script_problem())
                form class="card" method="post" action="/reset" data-opaque="reset"{
                    input type="hidden" name="action" value="finish";
                    input type="hidden" name="ticket" value=(ticket);
                    input type="hidden" name="signup_id";
                    input type="hidden" name="record";
                    @if second {
                        label for="second" {"Authenticator code or backup code"}
                        input name="second" id="second" autocomplete="one-time-code" required;
                    }
                    label for="password" {"New password"}
                    input id="password" type="password" autocomplete="new-password" required minlength="8" maxlength="256";
                    label for="confirm" {"Confirm password"}
                    input id="confirm" type="password" autocomplete="new-password" required;
                    button type="submit" {"Set password"}
                }
                (password::scripts())
            },
        )),
        Event::PasswordScheduled { applies_at } => text(
            "Password reset requested",
            &format!(
                "Unless stopped, the new password works at {}. A logged-in device can approve it sooner.",
                utc_words(applies_at)
            ),
        ),
        Event::Problem { message } => code(&name, true, Some(&message), ""),
        _ => forbidden(),
    }
}

#[derive(Deserialize)]
pub(super) struct PasswordStart {
    ticket: String,
    second: Option<String>,
    request: String,
}
pub(super) async fn reset_start(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    axum::Json(input): axum::Json<PasswordStart>,
) -> Response {
    if !same_site(&headers) {
        return password::refused();
    }
    let Some(request) = hermod_proto::from_b64(&input.request) else {
        return password::refused();
    };
    match state
        .email_public(
            &state.client_addr(peer, &headers),
            Action::StartPassword {
                ticket: input.ticket,
                second: input.second,
                request,
            },
        )
        .await
    {
        Event::PasswordChallenge { step, response } => {
            axum::Json(serde_json::json!({"id":step,"response":hermod_proto::to_b64(&response)}))
                .into_response()
        }
        Event::Problem { message } => password::problem(StatusCode::BAD_REQUEST, &message, None),
        _ => password::refused(),
    }
}

pub(super) async fn section(state: &AppState, s: &TokenUse) -> anyhow::Result<Markup> {
    let status = state.db().email_status(s.account.id).await?;
    let ready = state.email_policy().await?.ready;
    Ok(html! {
        @for item in status.pending {
            section class="card" {
                h2 { @if item.kind==Kind::Closure {"Account deletion requested"} @else {"Someone asked to reset your password by email."} }
                @if let Some(at)=item.applies_at {p {"Scheduled for " (utc_words(at)) "."}}
                form method="post" action="/account/email" {
                    (csrf_field(s))
                    input type="hidden" name="operation" value=(item.id);
                    button type="submit" name="action" value=(if item.kind==Kind::Closure {"stop_closure"}else{"stop_reset"}) {"Stop it"}
                    @if item.kind==Kind::Reset && item.applies_at.is_some(){
                        button type="submit" name="action" value="approve" {"Approve it now"}
                    }
                }
            }
        }
        section class="card" {
            h2 {"Email address"}
            @if let Some(at)=status.verified_at {
                p {"Verified on " (day(at)) "."}
                form method="post" action="/account/email" {
                    (csrf_field(s))
                    button type="submit" name="action" value="remove" {"Remove email address"}
                }
            } @else {p {"No email address."}}
            @if ready {
                form method="post" action="/account/email" {
                    (csrf_field(s))
                    label for="email" {"New email address"}
                    input id="email" name="email" type="email" required autocomplete="email";
                    button type="submit" name="action" value="change" {"Change email address"}
                }
            }
        }
        section class="card" {
            h2 {"Delete your account"}
            p {"Review your channels first. Once the account is deleted, this cannot be undone."}
            form method="post" action="/account/delete" {
                (csrf_field(s))
                button name="action" value="review" type="submit" {"Review deletion"}
            }
        }
    })
}

pub(super) async fn account_email(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<MailForm>,
) -> Response {
    let Some(s) = session(&state, &jar).await else {
        return forbidden();
    };
    if !csrf_ok(&s, &form.csrf) {
        return forbidden();
    }
    let action = match form.action.as_str() {
        "change" => Action::Change { email: form.email },
        "check" => Action::VerifyChange { code: form.code },
        "remove" => Action::Remove,
        "stop_reset" => Action::Stop {
            kind: Kind::Reset,
            id: form.operation,
        },
        "stop_closure" => Action::Stop {
            kind: Kind::Closure,
            id: form.operation,
        },
        "approve" => Action::ApproveReset { id: form.operation },
        _ => return forbidden(),
    };
    let event = state
        .email_account(s.account.id, &state.client_addr(peer, &headers), action)
        .await;
    if matches!(event, Event::ChangeCode)
        || (form.action == "check" && matches!(event, Event::Problem { .. }))
    {
        return page("Enter the code we emailed to you",Some(&s),html!{
            @if let Event::Problem{message}=event {p role="alert"{(message)}}
            form method="post" action="/account/email"{
                (csrf_field(&s))
                label for="code" {"Six-digit code"}
                input name="code" id="code" required autofocus autocomplete="one-time-code" maxlength="6" inputmode="numeric";
                button type="submit" name="action" value="check" {"Verify code"}
            }
            form method="post" action="/account/email" {
                (csrf_field(&s))
                label for="email" {"New email address"}
                input id="email" name="email" type="email" required autocomplete="email";
                button type="submit" name="action" value="change" {"Send again"}
            }
        }).into_response();
    }
    let f = match event {
        Event::Problem { message } => Flash::Problem(message),
        _ => Flash::Ok("Account updated.".into()),
    };
    account_page(&state, &s, f).await
}

pub(super) async fn delete(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<MailForm>,
) -> Response {
    let Some(s) = session(&state, &jar).await else {
        return forbidden();
    };
    if !csrf_ok(&s, &form.csrf) {
        return forbidden();
    }
    if form.action == "review" {
        let Ok(review) = state.web_review(&s).await else {
            return account_page(
                &state,
                &s,
                Flash::Problem("Your channels could not be reviewed. Nothing was deleted.".into()),
            )
            .await;
        };
        let Ok(status) = state.db().security_status(s.account.id).await else {
            return forbidden();
        };
        return password::with_scripts(page(
            "Delete your account",
            Some(&s),
            html! {
                p {"You will lose access on every device. Once deleted, your account cannot be restored."}
                h2 {"Your channels"}
                @if review.outcomes.is_empty(){p {"You own no channels."}}
                @else {ul {@for line in review.outcomes {li {(line)}}}}
                @if review.wait_seconds==0 {p {"This deletion takes effect immediately."}}
                @else {p {"Deletion takes effect after " (review.wait_seconds) " seconds. You can stop it on a logged-in device until then."}}
                (password::needs_script("Deleting an account",html!{"Use the Hermod app to review and delete your account instead."}))
                (password::script_problem())
                form method="post" action="/account/delete" data-opaque="login" {
                    (csrf_field(&s))
                    input type="hidden" name="action" value="delete";
                    input type="hidden" name="review" value=(review.ticket);
                    input type="hidden" name="login_id";
                    input type="hidden" name="finalization";
                    label for="username" {"Type your account name"}
                    input id="username" name="username" autocomplete="off" required;
                    label for="password" {"Current password"}
                    input type="password" id="password" autocomplete="current-password" required;
                    @if status.second_factor(){
                        label for="second" {"Authenticator code or backup code"}
                        input id="second" name="second" required autocomplete="one-time-code";
                    }
                    button type="submit" {"Delete your account"}
                }
                a href="/account" {"Cancel"}
                (password::scripts())
            },
        ));
    }
    if form.action != "delete" {
        return forbidden();
    }
    let Some(proof) = hermod_proto::from_b64(&form.finalization) else {
        return forbidden();
    };
    let peer = state.client_addr(peer, &headers);
    match state
        .schedule_closure(
            &s,
            &form.review,
            hermod_server::db::WebProof {
                name: &form.username,
                peer: &peer,
                login: &form.login_id,
                finalization: &proof,
                second: &form.second,
            },
        )
        .await
    {
        Ok(at) if at <= hermod_server::history::now() => {
            text("Account deletion", "Your deletion request was processed.")
        }
        Ok(at) => {
            account_page(
                &state,
                &s,
                Flash::Ok(format!(
                    "Deletion requested for {}. You can still stop it.",
                    utc_words(at)
                )),
            )
            .await
        }
        Err(_) => account_page(
            &state,
            &s,
            Flash::Problem(
                "Check your account name, password and second step. Review your channels again."
                    .into(),
            ),
        )
        .await,
    }
}

pub(super) fn settings(s: &TokenUse, p: &Policy) -> Markup {
    html! {
        @if s.account.is_owner(){
            section class="card" {
                h2 {"Email and sign-ups"}
                p {@if p.ready {"Email sending is set up."} @else {"Email sending is off."}}
                form method="post" action="/admin/email" {
                    (csrf_field(s))
                    label {input type="checkbox" name="require" checked[p.require]; " Require a verified email address"}
                    label {input type="checkbox" name="reset" checked[p.password_reset]; " Password reset by email"}
                    label for="wait" {"Wait before a reset or web deletion works (seconds)"}
                    input id="wait" type="number" min="0" max="604800" required name="wait_seconds" value=(p.wait_seconds);
                    label for="accounts" {"Accounts per email address"}
                    input id="accounts" type="number" min="1" name="accounts_per_address" required value=(p.accounts_per_address);
                    button type="submit" name="action" value="settings" {"Save email settings"}
                }
                @if p.ready {
                    form method="post" action="/admin/email" {
                        (csrf_field(s))
                        label for="destination" {"Test email address"}
                        input id="destination" type="email" name="email" required;
                        button type="submit" name="action" value="test" {"Send a test email"}
                    }
                }
            }
            section class="card" {
                h2 {"Server rules"}
                form method="post" action="/admin/email" {
                    (csrf_field(s))
                    label for="rules" {"Server rules shown at sign-up. Leave empty to clear them."}
                    textarea name="rules" id="rules" rows="8" {(p.rules)}
                    button type="submit" name="action" value="rules" {"Save server rules"}
                }
            }
        }
    }
}

pub(super) async fn admin_email(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<MailForm>,
) -> Response {
    let Some(s) = session(&state, &jar).await else {
        return forbidden();
    };
    if !s.account.is_owner() || !csrf_ok(&s, &form.csrf) {
        return forbidden();
    }
    let action = match form.action.as_str() {
        "rules" => Action::Set {
            change: Change {
                rules: Some(form.rules),
                ..Change::default()
            },
        },
        "settings" => Action::Set {
            change: Change {
                require: Some(form.require.is_some()),
                password_reset: Some(form.reset.is_some()),
                wait_seconds: form.wait_seconds,
                accounts_per_address: form.accounts_per_address,
                rules: None,
            },
        },
        "test" => Action::Test { email: form.email },
        _ => return forbidden(),
    };
    let event = state
        .email_account(s.account.id, &state.client_addr(peer, &headers), action)
        .await;
    let f = match event {
        Event::Problem { message } => Flash::Problem(message),
        Event::Sent => Flash::Ok("Test email sent.".into()),
        _ => Flash::Ok("Settings saved.".into()),
    };
    admin_view(&state, &s, f).await
}
