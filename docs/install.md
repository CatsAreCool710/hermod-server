# Installing the server

The server is one program, `hermod-server`. It is made for Linux with
systemd, and runs there as a service under its own user, behind nginx.
Linux is the only system it is made and tested for.

However you install it, you then run `sudo hermod-server setup`
([below](#setup)), which writes the config, makes your Owner account and
lists what is left: starting the service, nginx in front for TLS (see
[TLS and the reverse proxy](tls-and-nginx.md)) and the firewall. The
[by-hand steps](#by-hand) do the same without it.

## Setup

```sh
sudo hermod-server setup
```

Setup asks one question at a time, on plain lines: no menus moved with
arrow keys, no screen redraws, and nothing told by color alone. Each
question shows its default in brackets, and Enter takes it. Choices are
numbered: type the number. For an optional answer, Enter keeps what is
there and `-` takes it away. Every question has a section in
[Configuration](configuration.md).

Setup can write the config file, private email files, server settings
and the first Owner account. It can also send a test email if you ask.
It leaves nginx, certificates, service startup and firewall changes
to you and prints the commands at the end.

Run it again whenever you like: it loads the current config file and the
database's settings as its defaults, so running setup again is how you
change them.

The steps:

1. **Checks.** Whether it runs as root, whether the config file exists
   (then its values are the defaults), and the database file to use.
   Choosing another file switches databases. It copies no accounts,
   preferences or server information. The chosen file supplies all
   database defaults and determines whether setup needs a new Owner.
2. **Domain**, the part after @ in people's addresses. Setup looks the
   name up and says which addresses it points at.
3. **Where apps connect.** The WebSocket address, if not on the domain
   itself, such as `wss://hermod.example.org/ws`; whether to take QUIC;
   and the certificate and key files QUIC uses, or none, so the server
   makes its own. The WebSocket and web pages always sit behind nginx,
   which does their TLS.
4. **Web pages**: on or off.
5. **Sign-ups**: 1, Admins only; 2, anyone, once an Admin approves; or
   3, anyone.
6. **Federation**: on or off.
7. **Email.** Choose whether to enable delivery. Enter the SMTP host,
   port, TLS mode, login, sender and paths for the private files.
   Choose whether to require verification at sign-up and allow password
   reset by email. You can request a test message. For a new password
   file, enter the password twice at hidden prompts before review.
   See [Email delivery](configuration.md#email-delivery).
8. **Database backup** asks whether to copy it before an update.
9. **How the server presents itself**: its name, description, accent
   colors, languages, location, and an optional contact. See
   [how the server presents itself](configuration.md#how-the-server-presents-itself).
10. **Review.** Every answer, one per line, then what changes in the
    config file, line by line, as a unified diff. "Write these changes?"
    Nothing is written before a yes. The old file is copied to
    `hermod.toml.bak-DATE` first, comments and order are kept, and
    the proposed configuration is checked before publication.
11. **The Owner account** is created with its role in one transaction.
    On a first setup, its name, then its password
    twice at hidden prompts, as `user add --owner` asks. Skipped, with
    "The server has an Owner already", when there is one.
12. **What is left**: the commands to start the service, set up nginx and
    the certificate from the sample site, and open UDP port 7373.

Setup runs as root, to write `/etc/hermod`. A new config file gets the
group of its folder and mode 0640, and the database files the owner of
theirs, as the packages set them.

### Answers from a file

```sh
sudo hermod-server setup --answers answers.toml
```

Setup reads the answers from a TOML file. Omitted settings keep
their current values. Use a file or environment variable for the
Owner password. Setup refuses inline passwords and password arguments.

```toml
domain = "example.org"
websocket_url = "wss://hermod.example.org/ws"   # "" for none
web = true
signups = "approval"                            # "closed", "approval" or "open"
federation = false

[quic]
enabled = true
cert = "/etc/hermod/tls/fullchain.pem"           # "" for none
key = "/etc/hermod/tls/privkey.pem"

[database]
path = "/var/lib/hermod/hermod.db"
backup_before_migrate = true

[about]
name = "Example Talk"
description = "A server for the Kim family and friends."
accent = "#1d4ed8"
accent_dark = "#8db4ff"
languages = ["English", "de"]
location = "Run from Germany"
contact_email = "staff@example.org"
contact_account = "kim"

[owner]
name = "kim"
password_file = "/root/kim-password"            # its first line
# password_env = "HERMOD_OWNER_PASSWORD"
```

`[owner]` is needed on a first setup, and ignored when the server has an
Owner. An unknown key is an error, so a typo is caught.

To enable email during setup, add a section like this to the answers.

```toml
[email]
enabled = true
host = "smtp.example.org"
port = 587
tls = "starttls"
username = "hermod@example.org"
from = "Hermod <hermod@example.org>"
password_file = "smtp-password"
key_file = "email-key"
password_source = "/root/hermod-smtp-input"
require = true
password_reset = false
send_test = false
```

The optional `password_source` points to one private input file owned by
the account running setup, mode 0600. A relative source path starts in
the current working directory. Setup copies the password to a new
`password_file` and leaves the source alone. Omit the source if you
already installed the password file. Both destination paths are
relative to the config file unless absolute. Setup keeps existing files.
Choose an unused password file name to change the password.

`require` sets the verification rule in the database. An explicit
`password_reset` updates the config and clears any database override.
Turning delivery off in setup disables both policies. Turning off reset
cancels pending resets.

`send_test = true` requests one delivery for this run. After checking
the proposed config, setup reads the recipient at a hidden prompt or
from one line on standard input. It never saves the recipient. Test
delivery happens before the database transaction. A failed test stops
setup. A later failure cannot recall a message already sent.

Stop the service before setup. A dry run also validates Owner input
and checks any staff contact against the chosen database or proposed
Owner. Setup writes the Owner and settings in one transaction. It
stages the configuration beside the old file and restores the old
configuration if the database commit fails. If power is lost during
publication, rerun setup with the same answers before starting the
service. Keep the dated backup until you have checked the result.

### A dry run

```sh
sudo hermod-server setup --dry-run
```

A dry run asks the questions or reads `--answers` and shows the review.
It validates proposed email files in memory, writes nothing and sends
no email, even with `send_test = true`. A real run checks the installed
files as the service user before publishing the config. If setup fails,
it removes the private files it created during that run.

## What you need

- A Linux machine with systemd, of 2 cores and 2 GB of memory or more.
  Hermod hasn't been tested with many people yet; the defaults leave room
  for about 1,000. See
  [what a server needs](operating.md#what-a-server-needs).
- A domain for people's addresses, such as `example.org` in
  `kim@example.org`, and a host name for the server itself, which may be
  the same or another, such as `hermod.example.org`.
- To build it: Rust 1.95 or later, git and a C compiler.
  - Arch: `pacman -S rust git base-devel`
  - Debian or Ubuntu: `apt install cargo git build-essential pkg-config`

## Getting the source

The protocol is a git submodule, so clone with it:

```sh
git clone --recursive https://github.com/CatsAreCool710/hermod-server.git
cd hermod-server
```

In a clone made without `--recursive`, fetch the submodule with:

```sh
git submodule update --init
```

## The Arch Linux packages

The Arch packages live in their own repository,
[hermod-pkgbuilds](https://github.com/CatsAreCool710/hermod-pkgbuilds),
for x86_64 and 64-bit ARM (aarch64, such as a Raspberry Pi):

| Package | What it installs |
|---------|------------------|
| `hermod-server` | built from the source of the newest stable release |
| `hermod-server-git` | built from the newest commit on the dev branch |
| `hermod-server-bin` | the newest stable release's Linux download |
| `hermod-server-dev-bin` | the newest dev pre-release's Linux download |

They do not need a clone of this repository. To build and install one:

```sh
git clone https://github.com/CatsAreCool710/hermod-pkgbuilds.git
cd hermod-pkgbuilds/hermod-server-dev-bin
makepkg -si
```

There is no stable release yet, so for now use `hermod-server-git` or
`hermod-server-dev-bin`. The repository's README has the details,
including how to check where a download was built.

Each package installs:

| What | Where |
|------|-------|
| The program | `/usr/bin/hermod-server` |
| The systemd unit | `/usr/lib/systemd/system/hermod.service` |
| The `hermod` user (sysusers) | `/usr/lib/sysusers.d/hermod.conf` |
| Its folders (tmpfiles) | `/usr/lib/tmpfiles.d/hermod.conf` |
| A config to start from | `/etc/hermod/hermod.toml` |
| The sample nginx site, the certbot deploy hook, the README, and the protocol's privacy and encryption documents | `/usr/share/doc/hermod-server/` |

The package does not run the tests; the project's own checks run them on
every change.

The config it installs has the domain `example.org` and keeps the
database at `/var/lib/hermod/hermod.db`. Pacman treats it as a backup
file, so your changes are kept across upgrades. The packaged program reads
`/etc/hermod/hermod.toml` when no other config is named.

After installing, the package prints the first steps:

1. Set your domain in `/etc/hermod/hermod.toml`, then run
   `sudo -u hermod hermod-server config check`.
2. Add yourself as the Owner, as the server's own user:
   `sudo -u hermod hermod-server user add yourname --owner`
3. `sudo systemctl enable --now hermod`
4. Put nginx in front for TLS, from
   `/usr/share/doc/hermod-server/nginx.conf`.
5. Open UDP port 7373 for QUIC, and set up the certbot deploy hook for
   your certificate.

The Owner also changes the server's settings and chooses its staff from
the apps; use `--admin` instead for an Admin who is not the Owner. See
[server roles](accounts.md#server-roles).

After an upgrade, while the server runs, the package says to restart it
to use the new version:

```sh
sudo systemctl restart hermod
```

## Other systemd Linux: the install script

```sh
scripts/install.sh hermod.example.org
```

Run it as yourself; it asks for `sudo` when it installs. The argument is
the domain people are addressed under. The script:

1. Fetches the protocol submodule if it is missing, and builds the server
   to read `/etc/hermod/hermod.toml` when no config is named.
2. Installs the program to `/usr/bin/hermod-server`, and the sysusers,
   tmpfiles and systemd files under `/usr/lib`.
3. Creates the `hermod` user and its folders.
4. Writes `/etc/hermod/hermod.toml` for your domain, with the database
   at `/var/lib/hermod/hermod.db`. If that file exists, it says
   "Keeping the existing /etc/hermod/hermod.toml." and leaves it.
5. Reloads systemd. Run in a terminal, it then runs
   `sudo hermod-server setup`; otherwise it says "Next, run: sudo
   hermod-server setup".

`scripts/package-linux.sh` makes a release archive,
`dist/hermod-server-VERSION-linux-ARCH.tar.gz`, with a `.sha256` file
beside it; ARCH is `x86_64` or `aarch64`. The archive holds the built
program, the install script, the packaging files and the protocol's
privacy and encryption documents. Each release on GitHub has one for
both, built by CI with a build attestation you can check:
`gh attestation verify FILE --repo CatsAreCool710/hermod-server`. Unpack it on the server and run `scripts/install.sh
DOMAIN` from inside: it installs the program in the archive instead of
building one.

## By hand

Without setup, the same steps are at the top of
`packaging/systemd/hermod.service`:

```sh
cargo build --release -p hermod-server-bin
sudo install -m 755 target/release/hermod-server /usr/bin/
sudo install -m 644 packaging/systemd/hermod.sysusers /usr/lib/sysusers.d/hermod.conf
sudo install -m 644 packaging/systemd/hermod.tmpfiles /usr/lib/tmpfiles.d/hermod.conf
sudo systemd-sysusers
sudo systemd-tmpfiles --create
sudo hermod-server --config /etc/hermod/hermod.toml config init --domain example.org
sudo install -m 644 packaging/systemd/hermod.service /etc/systemd/system/
```

Then set `path = "/var/lib/hermod/hermod.db"` in the `[database]`
section of `/etc/hermod/hermod.toml`, add yourself and start the
service:

```sh
sudo -u hermod hermod-server --config /etc/hermod/hermod.toml user add yourname --owner
sudo systemctl enable --now hermod
```

A program built this way reads `hermod.toml` in the current folder
unless told otherwise, so give it `--config`, or set `HERMOD_CONFIG`.
The unit sets `HERMOD_CONFIG=/etc/hermod/hermod.toml` for the
service. To build the program to read that file, as the package and the
install script do, set `HERMOD_DEFAULT_CONFIG` at build time:

```sh
HERMOD_DEFAULT_CONFIG=/etc/hermod/hermod.toml cargo build --release -p hermod-server-bin
```

## Trying it out without installing

From a folder of your choice:

```sh
hermod-server config init --domain hermod.test
hermod-server user add yourname --owner
hermod-server
```

`config init` writes a commented `hermod.toml` in the current folder,
and the database is made beside it. The server then speaks plain HTTP on
`127.0.0.1:7373` and QUIC on UDP port 7373. The apps connect without TLS
to `localhost`, a name ending in `.localhost` or `.test`, or a private IP
address, which is what makes a test server like this one usable.

## The `hermod` user and where files go

The server runs as its own system user, `hermod`, which owns only the
database and log folders. The config belongs to root, and the server's
group can read it.

| Path | Owner and mode | Holds |
|------|----------------|-------|
| `/etc/hermod/` | root, group hermod, 0750 | The config folder |
| `/etc/hermod/hermod.toml` | root, group hermod, 0640 | The config |
| `/etc/hermod/tls/` | root, group hermod, 0750 | The QUIC certificate the certbot deploy hook copies, if you use it |
| `/var/lib/hermod/` | hermod, 0700 | The database, `hermod.db`, and its `-wal` and `-shm` files |
| `/var/log/hermod/` | hermod, 0700 | Log files, if `[logging] directory` points here |

The server, and every command that opens the database for writing, refuse
to run as root, with "refusing to run as root. Run it as the server's own
user, such as `sudo -u hermod hermod-server ...`". A server running
as root could do far more harm if broken into, and a database file made by
root would lock the service out of it. Run the commands as the server's
user:

```sh
sudo -u hermod hermod-server user list
```

`HERMOD_ALLOW_ROOT=1` lifts this, for containers that have no other
user. Run `config check` as the service user to test the real permissions.
It works before startup and while the service is running. `config init`
and `server status` may also be run as root.

## The service

The unit, `hermod.service`, runs `hermod-server serve` as the
`hermod` user. Logs go to the journal:

```sh
journalctl -u hermod -f
```

The unit is locked down: the file system is read-only apart from the
database and log folders, the service has no privileges, and it may make
only the system calls an ordinary service needs. To see what is left:

```sh
systemd-analyze security hermod
```

Its limits are 1 GiB of memory (`MemoryMax=1G`), 512 tasks and 65,536
open files. The unit is `Type=notify` with `WatchdogSec=30`: the server
tells systemd when it is ready, and pings it while it runs. If the server
is stopped for going over its memory, crashes or hangs for 30 seconds,
systemd starts it again, waiting longer each time, from 2 seconds up to a
minute on systemd 254 and later, and never gives up. Change these with
`systemctl edit hermod`; see [what a server needs](operating.md#what-a-server-needs).

Stopping or restarting the service tells connected apps the server is
restarting; they keep their sessions and reconnect by themselves.
`systemctl reload hermod` makes the server read its log level again.
See [stopping and restarting](operating.md#stopping-and-restarting) and
[logs](operating.md#logs).

To listen on a port below 1024 without nginx, the unit's comments name
the two capability lines to add. With nginx in front, the server needs
none.

## Ports to open

| Port | Protocol | For |
|------|----------|-----|
| 443 | TCP | nginx: the WebSocket, the web pages and the discovery document |
| 443 | UDP | Only if your nginx serves HTTP/3 |
| 7373 | UDP | QUIC, which the apps try first |

The server's own TCP port, 7373 on `127.0.0.1` to start with, stays closed
to the outside: nginx reaches it on the same machine.

## Building without the web pages

The web pages and OAuth are built in unless you leave them out. For a
server with no web code at all:

```sh
cargo build --release -p hermod-server-bin --no-default-features
```

Such a server ignores the `[web]` section. See
[Web pages and logging in through the browser](web-pages-and-oauth.md).

## The password script for the web pages

The web pages check passwords with OPAQUE in the browser, using the
protocol's Rust code compiled to WebAssembly. The built files are kept in
the repository, in `crates/hermod-web/assets`, so building the server
needs nothing more. Only after changing `hermod-opaque` or
`hermod-opaque-wasm`, run `scripts/build-wasm.sh`. It adds the
`wasm32-unknown-unknown` target, installs the `wasm-bindgen-cli` version
that `hermod-opaque-wasm` pins into the build folder if it is missing,
and writes `opaque.js` and `opaque_bg.wasm` to
`crates/hermod-web/assets`. Commit what it writes.

## Running the tests

```sh
cargo test --workspace
```

The tests start a real server on a free port with an in-memory database,
and talk to it as the apps do. To check that the server builds without its
web pages:

```sh
cargo clippy -p hermod-server-bin --no-default-features
```
