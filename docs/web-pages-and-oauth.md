# Web pages and logging in through the browser

The server can serve a few web pages, for signing up, logging in,
managing an account and running the server, and OAuth 2 endpoints, so
other apps can log people in without seeing their password. The Hermod
apps do everything over their own connection, so a server can run with
the pages off.

Every page shows a note under its header: "Experimental. Hermod is new
and very experimental. Expect bugs and breaking changes, and do not rely
on it for anything that matters yet." It stays while Hermod is
experimental; no setting hides it.

## Turning them on or off

They are on to start with. The `[web]` section of the config changes that
(see [`[web]`](configuration.md#web)):

```toml
[web]
enabled = true
# bind = "127.0.0.1:7374"
```

- `enabled = false` turns them off, OAuth included, and their addresses
  are not found. Accounts are then made in the apps or with
  `hermod-server user add`, and apps cannot log in through the browser.
- `bind` serves the pages and the OAuth endpoints on an address of their
  own instead of beside the WebSocket. `/ws` and `/.well-known/hermod`
  stay on `[server] bind`, which then answers "not found" for the pages.
  Point nginx's page locations at the new address.

The discovery document says which: `web_login` is `true` when the pages
are served, and `false` when they are not, with `web` and `oauth` null,
so the apps leave out logging in through the browser. With the pages on
their own address, `web` still names the WebSocket's host over HTTPS,
since nginx serves both there.

A server built with `--no-default-features` has no web code at all and
ignores `[web]`.

## The pages

Each page's title is in bold. The pages are plain HTML forms. Every page
has links to **Home**, and either **Your account** (and **Admin**, for
Admins and Owners) or **Log in** and **Sign up**.

Every page's title in the browser is the page's name, a dash and the
server's name (or its domain), such as "Log in - Example Talk". The
header shows the server's logo, if it has one, and its name, linked to
the home page; a screen reader says the name once, from the logo's text.
Every page ends with **About this server** and "Powered by Hermod", a
link to the project, which Owners cannot take away. See
[how the server presents itself](configuration.md#how-the-server-presents-itself).

- `/`, **Welcome to** and the server's name: its logo, its description,
  where people's addresses are, how sign-ups work, its languages and
  location, a link to **More about this server**, and links to log in
  and, as the sign-up mode allows, to **Sign up** or **Ask for an
  account**. With sign-ups closed it says "Sign-ups are closed. Ask an
  Admin of this server for an account or an invite."
- `/about`, **About** and the name: the logo, the description, then
  **Addresses**, **Sign-ups**, **Languages**, **Location**, **Contact**
  (the contact, if any, and that reports from the app go to the staff),
  **Accounts** (only when the Owners publish the numbers) and
  **Version**; a **Privacy** section linking to what the server can and
  cannot see and to the Owners' terms and privacy policy; and **Blocked
  servers**, with reasons, only when the Owners publish them.
- `/about/privacy`, **What this server can and cannot see**, made from
  its settings: the history it keeps, which network addresses its logs
  keep, whether federation and push are on.
- `/about/terms` and `/about/privacy-policy`: the Owners' text, when they
  wrote one.
- `/admin/server`, **Server branding and information**, for Owners: the
  name, description and accent colors; the logo (**Upload logo**,
  **Remove the logo**); and the server information (languages, location,
  contact, terms, privacy policy, and what to publish). A refused color
  or logo says why by its field.
- `/signup`, **Sign up**, or **Ask for an account** when sign-ups need
  approval: **Username**, **Password** and **Confirm password**, and with
  approval, **Note to the Admins (optional)**. Runs a script.
- `/login`, **Log in**: **Address** and **Password**, then two-step
  verification if it is on; or **Log in with a passkey**, which needs
  nothing else. Runs a script.
- `/login/app`, **Log in with the app**: for a browser without
  JavaScript, or without the password at hand. **Get a code** shows a code,
  and an app already logged in as you approves it, in its login security
  settings or with `account approve` and the code in the terminal apps.
  The code lasts 15 minutes.
- `/account`, **Your account**, in sections:
  - **Log in to the app**: **Get a login link**, a one-time link and QR
    code that logs the app in.
  - **Apps and devices**: the devices, browsers and allowed apps logged in
    to the account, each with **Log out** and its name.
  - **Login security**: **Authenticator app** (**Set up an authenticator
    app**, with its setup key as text and as a QR code, or **Turn off the
    authenticator app**), **Passkeys** (each with **Remove passkey** and
    its name), and **Backup codes** (**Create new backup codes**).
  - **Password**: a link to the password page.
  - **Log out**: **Log out of this browser**.
- `/account/password`, **Password and passkeys**: **Change password**,
  which logs out every other browser and device, and **Add a passkey**.
  Runs a script.
- `/device`, **Allow an app**: allowing an app that shows a code; see
  [the device grant](#the-device-grant).
- `/admin`, **Server admin**, for the server's Admins and Owners only;
  Moderators use the apps and the reports pages. Its sections:
  - **Sign-ups**: the mode, and for Owners, **Who can sign up**: **Admins
    only (invites still work)**, **Anyone, with Admin approval** or
    **Anyone**, then **Save**.
  - **Announcement**: **Send to everyone**.
  - **Message of the day**: **Save**; leave it empty for none.
  - **Waiting for approval**: each request, with its note, and **Approve**
    and **Reject**, each followed by the name.
  - **Bot requests**: each request, with what the bot does and who runs
    it, and **Approve NAME as a bot** and **Reject NAME as a bot**.
  - **Members per channel**: the server's numbers, then one form.
    **Channel** lists only hosted public channels with current counts
    and limits. **Most members this channel can have** takes a number.
    Use 0 for unlimited or leave it empty to follow the server setting.
  - **Accounts**: each account with its role, whether it is disabled,
    suspended and until when, or kept out of public channels, then
    **Disable** or **Enable** followed by the name (not for your own
    account), **Remove bot label from NAME** for bots, and the link
    **Warn, suspend or restrict NAME** to the account's page.
- `/admin/reports`, **Reports**, for the server's Owners, Admins and
  Moderators. The site header shows **Reports** to them. It lists the
  open cases available to that reviewer. The option to include resolved
  or withdrawn reports uses the same access checks.
- `/admin/reports/ID`, **Report about NAME**, shows one case. A verified
  private case offers actions for that channel only. Deletion requires
  an explicit confirmation. Closing a report does not lift a suspension.
  - **The report**: who sent it, about whom, what happened, its items
    and its note, the reporter's earlier reports, how old both accounts
    are, and what the staff did before about the same person or
    channel. Under **Recordings**, **Download the recording of item N**
    saves a voice message's recording as an Ogg Opus file. The page
    plays nothing.
  - **Resolve**, for an open report: **The staff acted on it**, **No
    action is needed** or **The report is false: this counts against
    its reporter**, then **Resolve the report**.
  - **Pass on**, when the reporter allowed it and the report concerns
    another server: **Pass the report on to DOMAIN**.
  - **Act on ADDRESS**, when the report is about a person: the forms of
    the account's page, below. What they do is recorded with the
    report's id.
  - **Delete**: tick **Delete this report**, then **Delete the report**.
- `/admin/accounts/NAME`, **Account NAME**, for the same staff. It says
  how an account of this server stands (its role, whether it is
  disabled, suspended or kept out of public channels, whether it is
  local to this server and who set that, and how many private
  channels it has created and may have), lists what the
  staff did about it before, and has these forms:
  - **Warning for NAME**, then **Send the warning**.
  - **Suspend NAME**, for Admins and Owners: **For how long**, **Unit**
    (**Minutes**, **Hours** or **Days**, 7 days to start with) and
    **Reason, told to them (optional)**, then **Suspend NAME**. **Lift
    the suspension of NAME** ends it early.
  - **Reason for keeping NAME out of public channels, for the record
    (optional)**, then **Keep NAME out of public channels**. **Let NAME
    into public channels again** undoes it.
  - **Make NAME local to this server**, for Admins and Owners: other
    servers get the answer for an account that does not exist, the
    account reaches no other server, and the person cannot undo it.
    **Let NAME reach other servers again** undoes it. See
    [local accounts](accounts.md#local-accounts).
  - **Private channels NAME can have**, for Admins and Owners: a
    number, with 0 for no limit, then **Set the number of private
    channels**. Leave the field empty to put the account back on the
    server's number, `[channels] private_per_account`.

The reports pages and the account page run no script. They do what the
apps' Admin menu and the `report` and `user` commands do, through the
same checks: a Moderator who sends the form to suspend an account is
told "Only server Admins and Owners can do that." Staff act on nobody
at their own role or above, and not on themselves. See
[reports](accounts.md#reports) and
[warnings, suspensions and public channels](accounts.md#warnings-suspensions-and-public-channels).

The pages show what each reporter chose to send and nothing else of any
conversation. The server cannot read conversations, so there is nothing
else to show. Opening a report's page and downloading a recording are
written to the record of what the staff did, with the staff member's
address.

A login link from the account page works once, within ten minutes, and
logs the app in as a password would; the apps ask before using one.

Passkeys are tied to the host name of the web pages' address, so they
need a name, not an IP address.

A web login lasts 12 hours, or until the person logs out of that browser.

## Scripts and security headers

The logo is served from `/logo` and the Owners' accent colors from
`/brand.css`, a sheet the server makes from colors it checked; both come
from the server itself, so the policy below stays as strict with a brand
as without.

Only password pages (**Log in**, **Sign up**, **Password and passkeys**,
**Set a new password** and **Delete your account**) run the site’s OPAQUE script,
compiled from the protocol's Rust to WebAssembly, so the password is
checked in the browser and never sent. Without JavaScript, those pages
say so and offer the app instead: logging in with it, or on the sign-up
page, signing up in it.

Every page is sent with:

- A Content-Security-Policy that allows no scripts at all, no framing, no
  base URL, and forms only to this site:
  `default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`.
- On the link page, only the script with its pinned SHA-384 digest may run. It has no network access through script requests.
- On password pages, the same with `script-src 'self'
  'wasm-unsafe-eval'` and `connect-src 'self'` added, and the scripts
  checked by Subresource Integrity.
- `Referrer-Policy: no-referrer`, since login links carry a token.
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Cache-Control: no-store`, `Cross-Origin-Opener-Policy: same-origin`
  and `Strict-Transport-Security`.

Web logins are random 256-bit tokens, kept only as hashes, in a
`__Host-` cookie that is `Secure`, `HttpOnly` and `SameSite=Strict`. Every
form a logged-in person sends carries a CSRF token, and every POST must
come from this site. Log-in and sign-up attempts are limited per address
(see [limits](operating.md#limits)), and the sample nginx site adds its
own limits in front.

Because the cookie is `Secure` and `__Host-`, the pages work only over
HTTPS, through nginx.

## OAuth for other apps

Other apps log people in with OAuth 2, so they never see a password.
`/.well-known/oauth-authorization-server` lists the endpoints, and the
discovery document points to it.

1. The app registers: `POST /api/v1/apps` with `client_name` (1 to 100
   characters), `redirect_uris` (up to 5) and `scopes`, as JSON or a form.
   It gets a `client_id` and a `client_secret`. With
   `"token_endpoint_auth_method": "none"` it is a public app with no
   secret. Without `scopes`, it gets `read`.
2. It sends the person to `/oauth/authorize`, the authorization code
   grant, with PKCE (S256) required. They log in if needed, see what the
   app asks for under **Permissions**, and choose **Allow** and the app's
   name, or **Deny**.
3. It trades the code at `/oauth/token` for a token, and can give the
   token back at `/oauth/revoke`.

A redirect URI may be HTTPS; plain HTTP to `127.0.0.1`, `[::1]` or
`localhost`, which the app may come back to on any port, as RFC 8252
describes; or an app's own scheme with a dot in it, such as
`org.example.app:/callback`. The out-of-band
`urn:ietf:wg:oauth:2.0:oob` is not supported.

### Creating an account from an app

Desktop and Android discover the server before opening these pages.
A `login_hint` fills in the name only. The account that approves the
request determines which profile the app opens. Android registers
`fail.terrible.dev.hermod:/callback` and supplies PKCE S256 like desktop.

With `prompt=create` the app opens sign-up. The usual rules, invite and
email checks apply. An active account continues to **Allow** without a
second login. The email form carries a one-use reference to the same
account and request in memory for five minutes. If the step expires,
finish verifying the address and log in from the app. An account awaiting
Admin approval returns a status to the app without granting access.
Existing accounts still complete any required second factor before consent.

### The device grant

Apps with no browser at hand, such as the terminal apps, use the device
authorization grant (RFC 8628):

1. The app asks `/oauth/device` for a code.
2. It shows the code and the address `/device`. The person opens that on
   any device, logs in, types the code, and allows or denies the app.
   Codes are eight letters, such as `BCDF-GHJK`, and last 15 minutes.
3. Meanwhile the app asks `/oauth/token` with
   `grant_type=urn:ietf:params:oauth:grant-type:device_code` every 5
   seconds until it is answered.

An app that only does this registers with no redirect URIs.

### Scopes

- `read`: `GET /api/v1/accounts/verify_credentials`, the account's name,
  address, and whether it is an Admin.
- `talk`: logging in to the WebSocket with the token and using
  conversations, Echo and push. Unlike the Hermod apps' own logins, such
  an app cannot change the account: its keys, devices, saved data, key
  backup and inbox, and linking devices, stay with apps the person logged
  in to themselves.
- `admin`: server administration over the WebSocket, for the server's
  staff, each as their role allows. Without it, a staff member's app sees
  a plain account.
- `account`: for the person's own Hermod apps logging in through the
  browser. The approval page says plainly that it gives the app everything
  the password does. The first WebSocket login with the token uses it up,
  as a one-time login link is used up, and gets a device token instead:
  the app becomes one of the account's devices, with its keys, as if it
  had logged in with the password. It is a staff device only if `admin`
  was approved with it. Only an app with no secret whose redirect URIs are
  all loopback addresses or private app schemes with a single slash
  can register for it. A device-code app can register with no redirects.
  Web addresses on other computers cannot receive this scope. The **Allow an app** page at `/device` gives
  the same warning.

App tokens last a year from their last use, as device tokens do, and show
on the account page under the app's name, where they can be logged out.
None of `read`, `talk` or `admin` reaches what is said: an app with such a
token is not one of the person's devices, cannot be linked as one, and so
cannot decrypt anything. Only `account` makes an app a device, and the
approval page says so.

## Verification and leaving a server

On `/signup`, paste an invite into **Invite code**. Even a closed server accepts invites. The form ignores URL parameters. Agree to any rules and, if asked, verify your email on the code page. An invite skips approval only. Use **Send again** to request another code. When reset is enabled, **Forgot password** on `/login` leads to `/reset`. Only the final password form needs a script. On `/account`, verify or remove your address, stop a request, or approve a waiting password reset.

**Delete your account** lists which channels will end, pass to a successor or stay with other Owners. Enter your account name, password and any second step. Logged-in devices can stop deletion during the shared reset wait. The server checks the review again at execution. A changed review cancels deletion. Completed deletion cannot be undone. App deletion still requires the device signature and prior ownership settlement.

Staff can close an account from `/admin`. They see the verification date on the account page. Owners can change verification, reset, wait, address limit and server rules and send test mail. SMTP credentials stay on the host.

## Shared links

Only `/open` goes to the server. The shared information follows the hash.
The heading names the destination from the fragment. The script clears
the address bar and tries once to open the app. **Open in Hermod** tries
again. **Copy link** copies the app form for a portable copy. For a
server invite, **Create an account here** takes the code to `/signup`
in a fragment. Neither page uses the query string for link details.

Owners can set **App downloads** under **Branding** on `/admin/server`.
Use public HTTPS addresses without a login, query or fragment. Both are
empty at first. A saved address appears here and on the home page.
