# Changelog

All notable changes to this project are documented here. Format loosely
follows [Keep a Changelog](https://keepachangelog.com/); versions will
follow [SemVer](https://semver.org/) once something is tagged/released.

## [Unreleased]

## [0.3.30] - 2026-12-01

### Security

- **High: a server you enrolled with by key could enroll a device into your
  account on another server** (security scan F1, F2). Key-based `enroll` signed
  the server's bare nonce, with nothing naming the server, so a hostile server,
  or one behind a look-alike link, could pass your client another server's
  nonce and redeem your signature there. The client now signs the host it
  dialled next to the nonce, in the `frp-jump-enroll-v2` namespace, and sends
  that host; the server refuses any host that is not its `public_base_url` host
  or `relay_public_addr`, and any signature made the old way. Enrolling by key
  needs both sides on this version: an old client is told to upgrade, and a new
  client refuses a server without the `enroll-v2` feature. Token enrollment and
  enrolled devices are unaffected.

### Changed

- **`./frp-jump.toml` in the current directory is no longer read** (security
  scan F6, Medium). A root command, such as `enroll` or `install-service`, run
  from a directory another account controls took its `data_dir`, and with it the
  frpc or frps binary it then ran, from that account's file. The config file is
  now `$FRP_JUMP_CONFIG_FILE`, `~/.config/frp-jump/config.toml` or
  `/etc/frp-jump/config.toml`. If you kept settings in `./frp-jump.toml`, move
  the file to one of those, or point `FRP_JUMP_CONFIG_FILE` at it.

### Fixed

- **Medium: an anonymous request could exhaust the server's memory** (security
  scan F4). FastAPI reads a whole request body into memory before validating or
  authenticating it, and uvicorn has no size limit of its own, so a
  multi-gigabyte body, declared or sent chunked, could get the server killed by
  the OOM killer. Bodies over `api_max_body_bytes` (1 MiB) now get 413: a
  declared length before any byte is read, a chunked body once it passes the
  cap. Agent requests are a few KiB, and a server behind nginx was already held
  to nginx's 1 MiB default, so nothing changes for working clients.
- `frp-jump-server` admin commands run with `sudo -u <service account>` from a
  directory that account cannot enter crashed with `PermissionError:
  'frp-jump.toml'` before doing anything.

## [0.3.29] - 2026-11-30

### Fixed

- **Medium: enroll tokens minted with a stolen device token outlived the
  device.** Whoever held a device's bearer token could mint any number of
  24-hour enroll tokens with `devices add-token`, and disabling or deleting
  that device left them valid, so the thief could enroll a fresh device after
  the owner revoked the stolen one. A token now records the device that minted
  it: `devices disable` and `devices delete`, by the owner or the admin, revoke
  its unredeemed tokens, and a redemption is refused while the minting device
  is disabled or gone. Re-enabling the device does not bring them back.
  Admin-issued tokens are unaffected. The server runs schema migration 2 on
  start; tokens issued before it are not tied to a device, so they keep
  working until they expire (24 hours by default) or an admin revokes them.

## [0.3.28] - 2026-11-30

### Fixed

- `frp-jump-client enroll` run as root on a fresh device, with neither
  `--user` nor `--system-user`, crashed with `TypeError: chown() got an
  unexpected keyword argument 'follow_symlinks'` before redeeming the token:
  the `.deb` bundles Python 3.12, and `shutil.chown` only takes that keyword
  from 3.13. The dedicated account's state directory is now chowned with
  `os.chown`, still without following symlinks (#3, fixes #2).

## [0.3.27] - 2026-11-30

### Changed

- The author and maintainer contact in the Python package and the `.deb` is
  now adegtyarev.ap@gmail.com.

## [0.3.26] - 2026-11-30

### Fixed

- **Medium: a signature given while enrolling could approve a `set-key`.**
  Enrolling signs whatever nonce the server sends, and `set-key` accepted
  the current key's signature over its own bare nonce in the same
  namespace. Whoever held one of your devices' bearer tokens could pass a
  `set-key` nonce through a server they run, have it signed when you
  enrolled there, and rotate your account to their key. Both keys now
  sign a message the client builds (the nonce plus the new key's
  fingerprint) under a separate `frp-jump-set-key` namespace. `client
  set-key` needs the client and the server both on this version. A new
  client checks the server's `set-key-v2` feature first and says to
  upgrade the server; a new server answers an old client's signatures
  with "this frp-jump-client is too old for set-key", which that client
  prints. `frp-jump-server users set-key` is unaffected.
- **Medium: a link planted in the server's data directory could steer root
  during `install-service`.** The service account owns that directory, and a
  rerun of `install-service` regenerated a missing CA and opened the database
  there as root, following any symlink the account had put in place. The
  bootstrap now runs with the service account's effective uid, gid and groups,
  so such a link reaches only files the account could already write.
- **Medium: one device could make every later request load an unbounded
  `agent_version`.** Heartbeats and enrollments stored the string as sent, and
  every lookup of the device read the whole row back. A value over 256
  characters is no longer stored: an enrollment stores none, a heartbeat keeps
  the one before. Oversized values already stored are cleared when
  `frp-jump-server run` starts.
- **Low: frps's admin API on `127.0.0.1:7500` had no password.** Any local
  account on the server could read every user's grants, ports and device
  addresses through it, and remove proxies. Its only user was the "relayed
  today" figure in `devices list` and `users show`, so frps now runs without an
  admin API: the figure and the `frps_admin_port` setting are gone. A leftover
  `FRP_JUMP_FRPS_ADMIN_PORT` or `frps_admin_port` is ignored.
- **Low: root's `enroll` could be made to chmod any file to 0600.** `save()`
  set its temp file's mode by path after writing it, in a directory the
  service account controls, so a symlink swapped in meanwhile redirected the
  chmod. The mode is now set on the open file.
- **Low: any local account could freeze the agent by holding its lock.**
  `state.lock` was created world-readable, and `flock` needs only a readable
  file. The lock is now `state.json.lock`, created 0600 and opened without
  following links. An agent still running an older version locks the old file
  until it restarts; a `.deb` upgrade restarts it, a pip install or a
  foreground `run` needs a manual restart. The old `state.lock` can be deleted.

## [0.3.25] - 2026-11-20

### Fixed

- **Every tunnel of a device dropped at once when the server's disk was
  busy.** frps asks the control plane to authorize each client ping. On a
  slow commit the database answered "database is locked", the ping was
  rejected ("relay operation not authorized") and frps closed the client's
  control connection with all its tunnels. Seen several times a week on a
  shared VPS, and seven times in one night during a Docker build. The server
  database now uses SQLite's WAL journal, in which reads never wait for a
  write; the first start of this release switches the file over. Admin
  commands still run as the service account: a WAL reader needs to write its
  index file next to the database.

## [0.3.24] - 2026-11-13

### Fixed

- **An SSH connection hung for good once its peer-to-peer tunnel went
  silent.** A punched tunnel is reused for every new connection, and frpc
  falls back to the relay only when a tunnel fails to open, not when it
  opens and then carries nothing. Behind a full-tunnel WireGuard VPN nearly
  every connection to two controllers hung this way. The agent now checks
  each SSH connection's tunnel once a minute by waiting for the SSH banner;
  a silent one goes through the relay for 30 minutes (doubling up to 4 hours
  on repeat stalls), then peer-to-peer is tried again.

## [0.3.23] - 2026-11-06

### Fixed

- **The armhf release build failed whenever snapshot.debian.org had a
  bad moment.** It answers "503 No healthy backends" in bursts and apt gave
  up on the first one; apt now retries each download up to 10 times.
- **Upgrading the `.deb` left `install-service --user` agents on the old
  code.** postinst restarted only the system unit; a per-user unit lives in
  that user's own systemd manager, which the system `systemctl` can't see.
  The delayed restart now also runs `systemctl --user try-restart` for every
  user with a running manager. Still only running agents are restarted.

## [0.3.21] - 2026-11-05

### Fixed

- **Connections relayed whenever no peer-to-peer tunnel happened to be
  up.** frpc only started hole-punching when a connection found no tunnel,
  and a punch takes longer than the 500ms `fallbackTimeoutMs`, so that
  connection relayed; a punch that failed, or a tunnel lost to a network
  change, stayed down until the next connection. xtcp visitors now set
  `keepTunnelOpen`: frpc punches at startup and re-checks every 90s in the
  background (at most 8 punches an hour), so the tunnel is usually ready
  before anyone connects. Connection setup is never slower than before.

## [0.3.20] - 2026-11-04

### Fixed

- **`connect --local-port N` could still be ignored, and the new profile
  lost, while `run` was looping.** The daemon reloaded state.json before
  asking the server for desired state; `connect` creates the grant on the
  server first and saves the profile and pin after. A cycle in between saw
  the new grant, gave it a port from the automatic range, and saved over
  both -- while `connect` reported the pinned port. state.json updates are
  now serialised with a lock file (`state.lock`), and every writer reloads
  the file under that lock before changing it.
- Every command that talks to the server crashed with
  `InvalidURL: Invalid port: ':'` when `NO_PROXY`/`no_proxy` contained an
  IPv6 network such as `fc00::/7`. httpx can't parse those entries; they are
  now dropped from the process environment at startup. httpx never matched
  CIDR ranges, so which requests go through the proxy doesn't change.
- Every command that talks to the server failed with `ImportError: Using
  SOCKS proxy, but the 'socksio' package is not installed` when
  `ALL_PROXY`/`all_proxy` pointed at a SOCKS proxy. frp-jump now depends on
  `httpx[socks]`, so SOCKS proxies work.
- The `frp-jump-client` Debian package removes distribution metadata
  (`*.dist-info`) under `/opt/frp-jump-client/site-packages` that it doesn't
  ship. A leftover `frp_jump-0.3.15.dev0.dist-info`, written there outside
  dpkg, survived every upgrade and made the agent report 0.3.15.dev0 as its
  version.
- Upgrading the Debian package restarts a running agent about 30 seconds after
  the upgrade finishes, so the new version takes over without a manual
  `systemctl restart`, and an `apt upgrade` run over the agent's own tunnel
  completes before that tunnel drops. A stopped agent and per-user services are
  left alone. See [Installation](docs/install.md#apt-repository).

## [0.3.19] - 2026-11-01

### Added

- **Device labels and icons.** Each device can carry a free-text label such as
  «Щиток, гараж», up to 64 characters, shown next to its name, and an icon from
  a built-in set. Both are stored on the server, so every device of the owner
  sees the same values. `frp-jump-client devices label NAME TEXT` sets a label,
  `devices label NAME --clear` removes it, `devices icon NAME ICON` overrides
  the icon and `devices icon NAME auto` drops the override. Against an older
  server both commands say the server needs an upgrade and exit 1. See
  [How it works](docs/how-it-works.md#device-labels-and-icons).
- The agent detects what kind of machine it runs on (Wiren Board, OpenWrt
  router, server, desktop, laptop, single-board computer, or plain Linux) when
  it starts, and reports it in every heartbeat. The owner's icon override
  always wins over it.
- `frp-jump-client devices list` gains Device label and Icon columns. A
  detected icon is shown as, say, `wirenboard (auto)`. `frp-jump-server devices
  list` gains a read-only Device label column, and `users show` prints a
  device's label when it has one.
- The API's `GET /version` answer lists optional `features`; this release
  advertises `device-display`. `GET /devices` items gain `label`, `icon` and
  `kind`, a new `POST /devices/{name}/display` route sets the label and icon,
  and heartbeat accepts an optional `kind`. The protocol version stays 1, so
  older agents and apps keep working.

### Changed

- **The server database now has a schema version, and upgrades itself.** The
  first start of this release, or the first admin command, adds three columns
  to the `devices` table and records schema version 1. Back up the database
  file before upgrading the server. If the file is not writable by the user
  running the command, the command says so and exits 1; run it as the service
  account, or start the service once. A database from a newer release is
  refused rather than guessed at. Rolling back to 0.3.x still works: it ignores
  the new columns. See
  [Internals](docs/architecture.md#schema-changes-go-through-a-versioned-migration-runner).

### Security

- Device labels are owner-written text, validated on the server: control
  characters, line breaks, bidi and other invisible or formatting characters
  are refused, and so is a label with nothing visible in it. Labels are for
  display only and are printed as plain text, never as Rich markup. See
  [Security model](docs/security.md#device-labels).

## [0.3.18] - 2026-10-31

### Changed

- The `frp-jump-client` Debian package now recommends `tmux`, so the Android
  app's terminal tabs can survive a dropped connection. apt installs it by
  default; `--no-install-recommends` skips it. pip installs are not affected,
  and the app falls back to a plain shell when tmux is missing.

## [0.3.17] - 2026-10-31

### Added

- `frp-jump-client devices add-token --qr` also prints the enroll line as a QR
  code in the terminal, so the Android app can enroll by scanning it.

## [0.3.16] - 2026-10-31

### Changed

- **A new connection no longer drops a device's other connections.** The agent
  used to restart frpc on every config change, so a phone opening port 80 on a
  controller killed the ssh session already running to it over port 22. It now
  hot-reloads frpc through frpc's admin API, which stops and starts only the
  connections that changed. A change to the relay address, certificate, device
  token or other non-connection settings still restarts frpc, and so does a
  reload that fails (logged once as a warning).

### Security

- frpc's admin API, needed for the reload, runs only on a random loopback port
  with a random user name and password generated at every frpc start. Other
  devices of the same owner can reach that port through a grant, so it is never
  left unauthenticated. The credentials live only in the agent's memory and in
  `frpc.toml`. See [Security model](docs/security.md#the-local-frpc-admin-api).
- Secret files (`frpc.toml`, private keys) are now forced to `0600` on every
  write. Previously a file that already existed with looser permissions kept
  them.

## [0.3.15] - 2026-10-06

### Security

- Relay hooks now reject arbitrary proxy types and validate grants, encryption,
  and grant secrets on the server. SSH, Jump and arbitrary TCP payloads inside
  authorized tunnels keep the same names and local ports.
- Strict relay authentication checks device tokens on login, heartbeat and work
  connection creation, and restricts visitors to the grant's consumer. Existing
  installations must update clients before enabling strict mode; set
  `FRP_JUMP_RELAY_REQUIRE_DEVICE_AUTH=false` temporarily for migration.
  New connections involving disabled/deleted devices are rejected. Existing
  data streams still rely on peer polling for teardown; instant termination of
  active P2P streams is not provided.

- Enrollment challenges no longer evict older pending requests. New challenges
  carry an HMAC authenticated token, with database replay records written only
  after successful verification. Existing clients and unexpired challenges from
  the previous version remain supported; signing keys persist across restarts.
- Clients now require HTTPS for enrollment and every control-plane request,
  including URLs in existing state files. HTTP has no override. Before upgrading
  a client using HTTP, configure a trusted HTTPS endpoint and update its
  `state.json` `control_url`; existing keys and enrollment can be retained.
  TLS termination at a reverse proxy remains supported.

## [0.3.14] - 2026-09-26

### Fixed

- **`set-p2p` silently did nothing on an already-running `run` daemon.**
  `disable_p2p` was read once, at driver-construction time, instead of
  every poll cycle like `state.json`'s other agent-writable fields
  (`profiles`, `local_ports`) already were -- so toggling it while
  `run` was already looping had no effect until the daemon was
  restarted, despite `set-p2p --help` promising the next poll cycle
  picks it up. `TunnelDriver.apply()` now takes `disable_p2p` per call
  instead of at construction.

## [0.3.13] - 2026-09-26

### Added

- **`frp-jump-client set-p2p enabled|disabled`** -- lets a device opt out
  of xtcp hole-punching entirely for the connections it consumes, going
  straight to the relay. For networks where p2p can never succeed (a
  restrictive NAT, or all traffic forced through a VPN), this skips the
  per-connection `fallbackTimeoutMs` wait that punching was always going
  to lose anyway. Per-device, persisted in that device's own
  `state.json` -- doesn't affect other devices reaching it peer-to-peer.

### Changed

- **`xtcp_fallback_timeout_ms` default lowered from 1500ms to 500ms** --
  a successful punch resolves well under that; the old default mostly
  meant a *failing* punch made every new connection wait 1.5s before
  using the relay.

## [0.3.12] - 2026-09-26

Found by an Opus code-review pass over this session's own diffs.

### Added

- **`devices list`/`users show` now show relayed traffic per connection**
  directly (previously only `users show` did, and `devices list` gave no
  hint the data existed anywhere) -- plus a one-line caveat on both that
  a silent/zero entry can still be a fully active peer-to-peer
  connection, not an idle one, since frp itself never counts p2p bytes.

### Fixed

- **`devices list`/`users show` held a SQLite read transaction open
  while making up to one HTTP call per grant to frps's admin API** (5s
  timeout each). With many grants, or an unreachable/slow frps, that
  could hold the transaction open long enough for a concurrent device's
  heartbeat commit (every ~2s per device) to hit SQLite's busy-timeout
  and fail with "database is locked". Both commands now finish every DB
  query and close the session *before* querying frps.
- Traffic is now fetched with one batched `GET /api/proxy/stcp` call
  covering every grant (`fetch_all_proxy_traffic`), replacing one
  request per grant (`fetch_proxy_traffic`, removed) -- faster, and
  narrows the fix above further by not even needing N round trips.

## [0.3.11] - 2026-09-26

### Added

- **`frp-jump-server install-service` now also installs a thin wrapper at
  `/usr/local/bin/frp-jump-server`.** The dedicated system account's data
  directory is `0700` -- previously, only root (or an explicit `sudo -u
  <name> env FRP_JUMP_DATA_DIR=... <path>`) could run any admin command
  at all, even though "anyone who can `sudo` on this box is the admin
  boundary" was always the intent. The wrapper does that transparently:
  `frp-jump-server users list` (or `devices`/`enroll-tokens`/...) now
  just works for anyone with sudo rights. `install-service`/`init`/`run`
  pass straight through unwrapped, since those need to actually run as
  root or under systemd.

## [0.3.10] - 2026-09-26

### Added

- **`devices list` (both CLIs) shows an "Online" column** -- a
  heartbeat-recency heuristic (`device_online_threshold_seconds`,
  default 30s), distinct from "Status" (enabled/disabled, which is an
  administrative flag, not liveness). Previously the only way to guess
  whether a device was actually up was to eyeball a raw "Last seen"
  timestamp yourself.

## [0.3.9] - 2026-09-26

### Changed

- **Much quieter logging by default.** frpc/frps's own internal log
  level is turned down to `warn` -- previously unset (frp's own
  "info" default), which spammed every routine connection/heartbeat
  line straight into `journalctl` forever. The agent now logs its own
  meaningful lifecycle events (what's currently exposed/consumed) at
  `INFO`, once per change rather than every poll cycle, so a healthy
  agent is quiet and a real problem still shows up as a warning/error.
  The server's uvicorn access log is off too, for the same reason --
  every enrolled device's heartbeat/desired-state poll would otherwise
  log a line every `agent_poll_interval_seconds` (default 2s), for
  every device, forever.

## [0.3.8] - 2026-09-26

### Changed

- **Every CLI command group now shows full help when invoked with no
  arguments**, instead of a bare "Missing command" error -- both
  top-level commands (`frp-jump-client`, `frp-jump-server`) and every
  subcommand group (`devices`, `profiles`, `users`, `enroll-tokens`).
  Still exits non-zero (Click's own convention for this), but you now
  see every available subcommand instead of being told to go run
  `--help` yourself.

## [0.3.7] - 2026-09-26

### Added

- **`--version`** on both `frp-jump-client` and `frp-jump-server` (also
  shown in `--help`) -- prints the installed package version and exits.

### Changed

- Widened the `.deb` build's retry window for the just-published version
  to actually show up on PyPI's simple index (16 attempts, 20s apart,
  up from 6x15s) -- this had already needed a manual rerun three times
  this project's history; the propagation lag observed this time
  (several minutes) was longer than the previous window covered.

## [0.3.6] - 2026-09-26

### Added

- **`server run` refuses to bind a non-loopback `api_host` with no TLS
  configured.** Every enroll/heartbeat call carries mTLS certs and
  bearer tokens -- serving that in cleartext to the network was
  previously just a yellow warning, now it's a hard refusal (with a new
  `FRP_JUMP_ALLOW_INSECURE_BIND` escape hatch for TLS genuinely
  terminated elsewhere on a path this process can't see).
- **`frp-jump-server install-service --tls-cert/--tls-key`**: serve real
  HTTPS directly (e.g. certbot's cert), instead of the previous
  implicit "configure it yourself or get a yellow warning." Without
  either, the generated config now explicitly binds `127.0.0.1` and
  expects your own reverse proxy in front -- either path starts cleanly
  with no further config needed.
- **`frp-jump-client install-service`/`enroll` (run as root, no flags)
  now create a dedicated, unprivileged `frp-jump-client` system account
  automatically**, instead of running as root or the invoking person's
  own account. Already enrolled the traditional way? That's preserved,
  not orphaned. Can't reach the installed binary from a fresh account
  (e.g. a personal venv under a home directory other accounts can't
  traverse into)? Falls back automatically instead of failing.
- **`frp-jump-client status`'s "Exposed" table gained a "Listening"
  column** -- a live, local check of whether anything is actually
  listening on each exposed port, since `connect` never validates that a
  target port is even in use before wiring up the tunnel to it.

### Fixed

- A pre-existing test hardcoded a port in the agent's own default local
  port range, which could spuriously fail on a machine that also runs a
  real `frp-jump-client` daemon (as this project's own dev box does) --
  now picks a free ephemeral port instead.

## [0.3.5] - 2026-09-26

More findings from the same Fable security review, plus a real
compatibility bug this surfaced on our own deployment.

### Fixed

- **Protocol-version check was too strict: it hard-blocked syncing
  against ANY server that predates the check entirely (every server
  before 0.3.3), not just a genuinely incompatible one.** A missing
  `protocol_version` field was treated the same as a confirmed mismatch,
  so upgrading only the client (or only the server) past 0.3.3 broke
  syncing with the other side until both were upgraded -- the opposite
  of the actual goal. Now only an explicit, different version number
  blocks; a missing field is treated as compatible.
- **Medium: device certs carried an unnecessary `SERVER_AUTH` EKU.**
  `relay_public_addr` can't collide with a device name (dots are
  rejected in both), but there was no reason for a device cert to be
  able to present as a valid relay TLS identity at all. Only the relay's
  own cert gets `SERVER_AUTH` now.
- **Medium: a manually-run `frp-jump-server init` (as opposed to
  `install-service`) left its data directory at the default umask,** not
  the `0700` the CA key and database (grant secrets) need regardless of
  which setup path was used.
- **Low: an unregistered SSH key fingerprint skipped the signature-
  verification subprocess entirely on enroll-by-key**, making response
  timing itself distinguish a registered fingerprint from an unknown one
  -- exactly the oracle routing both cases through the same error
  response was meant to close. Now always pays the same cost.
- **Low: `chown_tree` followed symlinks**, so a planted symlink inside a
  dedicated account's own directory could get an unrelated path re-owned
  to that account on a later rerun (as root) of `install-service`.
- **Low: unauthenticated enroll routes accepted an unbounded
  `public_key`/`signature` body**, an easy way to inflate the cost of
  the `ssh-keygen` subprocess they shell out to. Capped to 8KB.

### Changed

- **`frp-jump-server` now fails with one clear line** ("needs the
  `[server]` extra ... `pip install 'frp-jump[server]'`") instead of a
  raw `ModuleNotFoundError` traceback, when run without it installed --
  pip always creates both `frp-jump-client`/`frp-jump-server` commands
  regardless of which extra was requested, since entry points aren't
  gated by extras.
- The control-plane API's root path now returns a generic placeholder
  page, and FastAPI's auto-generated `/docs`/`/redoc`/`/openapi.json` are
  disabled -- a relay box is reachable from the whole internet by
  construction, no reason to hand a scanner a readable schema of what's
  running there.

## [0.3.4] - 2026-09-26

Found by an independent Fable review focused on compromise/blast-radius
resilience, since this project brokers real network access to controller
hardware.

### Fixed

- **High: a compromised device could pivot into any sibling device (and
  its LAN) via frpc's own unauthenticated admin API.** Every client
  device's frpc enabled a `webServer` (admin API) on `127.0.0.1` with no
  password, which nothing in this codebase ever read -- but which any
  other device of the same owner could already reach through a normal
  `connect`, and use to rewrite that sibling's tunnel config or kill its
  frpc entirely. Removed: the client side never enables it now (the
  server side still does, and still needs it, for relayed-traffic
  visibility).
- **High: `set-key` let a bearer token from a single compromised device
  permanently hijack the whole account.** Self-service key rotation only
  proved possession of the *new* key; a compromised device's own bearer
  token plus a freshly-generated attacker keypair was enough to repoint
  the owner's registered key, locking the real owner out for good.
  `frp-jump-client set-key` now takes a second argument (your *current*
  private key) and the server requires proof of both before rotating --
  a breaking CLI change, but a necessary one.

### Added

- **"Ports and firewalls"** section in the README: which ports the
  server needs open inbound, what the client needs outbound, and how a
  restrictive firewall affects (but doesn't break) p2p hole-punching.

### Changed

- README and `docs/architecture.md` rewritten for clarity -- shorter
  paragraphs, and historical/superseded content (a security pass from
  the pre-0.3.0 WebUI era, an already-fixed concurrent-enrollment race)
  removed in favor of describing only current behavior.

## [0.3.3] - 2026-09-26

### Added

- **Protocol version reporting**: an unauthenticated `GET /api/agent/version` route
  on the server, and a matching `frp-jump-client doctor` check, so a
  client and server that fall out of sync (a breaking wire-protocol
  change down the line) detect the mismatch explicitly instead of
  misbehaving. On a mismatch the agent skips applying that cycle's
  desired state entirely (leaves any running tunnel untouched) and keeps
  retrying via the existing backoff loop -- it never tears down a
  working connection or crashes over a version skew.
- **apt repository**: a signed apt repo, published to GitHub Pages on
  every release, as an alternative to `pip install` -- see "Installing
  the CLI" in the README. Individual `.deb` downloads from GitHub
  Releases remain available as a fallback.
- **`--poll-interval`**: `frp-jump-client run --poll-interval SECONDS`
  overrides `agent_poll_interval_seconds` (now defaulting to 2s, down
  from 30s) for one run without touching persisted config.

### Changed

- **p2p/relay tunnel payloads are now encrypted** (`transport.useEncryption`
  on every xtcp/stcp proxy and visitor). Previously only the frpc<->frps
  control channel used mTLS; the actual tunneled traffic between two
  devices (p2p or relayed) went over the wire unencrypted unless the
  tunneled protocol encrypted itself (e.g. already-TLS'd traffic).
- Files rewritten on every poll cycle (TLS certs, the managed
  `~/.ssh/config` block, frpc/frps TOML configs) are now skipped when
  their content hasn't actually changed, to avoid unnecessary flash
  writes on embedded devices now that polling is 15x more frequent by
  default.

## [0.3.2] - 2026-09-26

Found by a second, broader independent review (security + module/class
design) run right after 0.3.1 shipped, plus real-world testing on a
second machine.

### Added

- **`--system-user`**: both `frp-jump-client enroll`/`install-service`
  and the new `frp-jump-server install-service` can now run isolated
  under a dedicated, unprivileged system account (created automatically,
  no login shell, its own `/var/lib/<name>`) instead of root or a real
  person's own account -- least-privilege, matching how this project's
  own server deployments already run.
- **`frp-jump-server install-service [--system-user NAME]
  [--relay-public-addr ADDR]`**: one-shot automated setup -- creates the
  system user, bootstraps the CA/database, writes
  `/etc/frp-jump/<name>.env`, and installs + starts a hardened systemd
  unit (`ProtectSystem=strict`, `NoNewPrivileges=yes`, a single writable
  data directory). Previously this had to be done by hand.

### Fixed

- **High: deleting a device (or its owner) crashed with a foreign-key
  `IntegrityError`** once that device had ever called `set-key` --
  `KeyRotationChallenge.device_id` is an enforced FK that `delete_device`
  never cleared. The device and its owner became permanently
  undeletable through any admin or self-service path.
- **High: `connect --local-port N` was silently ignored, and the wrong
  port was reported, whenever `run` was already looping.** `sync_once`
  only reloaded `profiles` from disk (the 0.2.1 fix), not `local_ports`
  -- a pin written by a separate `connect` invocation was invisible to
  the running daemon's in-memory copy, which allocated and saved over
  it on its very next cycle. Both fields are now reloaded together.
- **`sudo <full-path-to-frp-jump-client> install-service` could still
  fail** two different ways after the 0.3.1 fix: `resolve_exec_path`
  re-searched `PATH` (sudo's restricted `secure_path`) instead of
  trusting the exact path it was just invoked with, and
  `install-service`'s own pre-flight enrollment check used a plain
  `Settings()` instead of the same `$SUDO_USER`-aware resolution
  `install` itself already used -- both hit on a real second-machine
  install this session. `install-service --help` also now says outright
  that `--user` mode stops on logout unless `loginctl enable-linger` is
  set up.
- **The client no longer depends on `cryptography` at all.** It was
  pulled in only for `write_private_key`, a plain `os.open`/`os.write`
  helper that happened to live in the same module as the server's real
  x509/CA code (`common/pki.py`) -- moved to dependency-free
  `common/crypto.py`, and `cryptography` moved to the `[server]` extra.
  `cryptography` has no prebuilt wheel on some platforms (e.g.
  Termux/Android) and needs a Rust toolchain to build from source; a
  plain `pip install frp-jump` no longer needs either.
- `frpc.toml`/`frps.toml` (every grant's `secretKey`) were written with
  the default umask (typically world-readable); now written the same
  restrictive-from-creation way as `tls.key` already was.

## [0.3.1] - 2026-09-26

Two real-world rough edges hit within hours of 0.3.0 shipping, both around
`enroll`-unprivileged-then-`install-service`-via-`sudo`:

### Fixed

- `sudo frp-jump-client install-service` failed with "command not found"
  when installed via `pip install --user`/pipx -- `sudo`'s own
  `secure_path` never includes a per-user install location. `enroll`'s
  printed hint now substitutes the resolved absolute path for the `sudo`
  variant specifically, so copy-pasting it always works; `install-service
  --help` documents the `sudo $(which frp-jump-client) ...` workaround
  too.
- `sudo frp-jump-client install-service` (or `sudo $(which ...)`) could
  itself report "not enrolled" even right after a successful unprivileged
  `enroll` -- its own pre-flight check used a plain `Settings()`, which
  under `sudo`'s default `env_reset` resolves `$HOME` to root's, not the
  invoking person's. `install-service`'s check now shares the same
  `$SUDO_USER`-aware home resolution `service_install.install` already
  used internally (`client_cmds._settings_for_service_ops`), so the two
  agree on where state lives.
- `install-service --user`'s help text and console output now say
  outright that it stops on logout unless `sudo loginctl enable-linger
  $(whoami)` is also run once -- previously only mentioned in a
  docstring nobody reading `--help` would see.

## [0.3.0] - 2026-09-26

**Breaking.** The WebUI, email/password accounts, and device/grant
"revoke" are all gone. If you're upgrading a running server: back up its
database, then let it recreate the schema from scratch (there is no
migration path from the old `User.email`/`Session`/`LoginToken` tables) --
re-register users with `users add-key` and re-enroll every device. Config
keys `webui_host`/`webui_port` are renamed to `api_host`/`api_port`;
`login_token_ttl_minutes`/`session_ttl_days` are gone.

### Added

- **SSH-key-based identity and enrollment.** A `User` is now identified by
  an SSH public key, not an email/password account:
  `frp-jump-server users add-key <pubkey-file> [--label X]` registers
  someone once, and every device they enroll after that can prove
  possession of that key directly (`frp-jump-client enroll <url>
  <private-key-path> --name X`, a challenge/response round trip signed
  locally with `ssh-keygen -Y sign`/verified server-side with
  `ssh-keygen -Y verify` -- see `common/ssh_signing.py`) -- no token
  needed at all. The classic one-time `EnrollToken` flow still exists
  alongside it, for a device without the key on it. `frp-jump-server
  users set-key` / self-service `frp-jump-client set-key` rotate a lost
  or replaced key.
- **`frp-jump-server` admin CLI**, replacing the WebUI entirely: `users
  add-key/set-key/list/show/delete`, `devices list/delete/disable/enable`,
  `enroll-tokens create/list/revoke`. Every mutating `devices` subcommand
  requires `--user` (see "per-owner device names" below).
- **`enable`/`disable`** (`frp-jump-server devices disable/enable --user
  X`, self-service `frp-jump-client devices disable/enable`) replaces the
  old "revoke": tears down and blocks new connections, reversibly, without
  losing the device's enrollment -- it keeps polling and picks back up
  the moment it's re-enabled. `delete` is now the only irreversible
  device/grant operation.
- **`frp-jump-client install-service [--user]`**: installs and enables
  the systemd unit for `client run` (system-wide, needs root, or under
  your own account with `--user`). `enroll` runs this automatically when
  invoked as root.
- **`connect`/`disconnect` UX**: `connect` drops `--protocol` in favor of
  auto-classifying SSH by well-known port (22, 2222) or an explicit
  `--ssh` flag -- there's no other functional protocol distinction to
  make. New `--local-port` pins the local bound port instead of picking
  one automatically. `disconnect --from OTHER-DEVICE` tears down a
  connection made from a *different* one of your own devices (with a
  confirmation prompt, skippable with `-y`) -- for when you notice a
  forgotten connection on another device in `devices list`.
- **Relayed-traffic visibility**: `frp-jump-server users show`/`devices
  list` show a compact "relayed today: X in / Y out" figure per
  connection, read from frps's own admin API. Deliberately relay-only --
  a genuinely peer-to-peer (xtcp) connection's traffic is invisible to
  frp itself (verified against frp's own source, see
  `docs/architecture.md`), so this can never show a p2p connection's
  actual volume, only what really went through the relay.
- Agent hardening: `client run`'s sync loop retries a failed cycle
  (server unreachable, network down) with exponential backoff (5s up to
  90s) instead of a fixed interval, resetting to normal cadence once a
  cycle succeeds -- and never exits the process, so systemd never needs
  to restart it. The same tolerance applies to the one-time frp binary
  download at startup.

### Changed

- Device names are unique per-owner now, not globally -- two different
  people can each have a device called "laptop". Every admin CLI command
  that names a device (`devices delete/disable/enable`) requires `--user`
  for exactly this reason.
- `client devices` replaces the old bare `add-device`/`list`/
  `delete-device` commands: `devices add-token` (renamed from
  `add-device`), `devices list`, `devices delete`, plus new `devices
  disable`/`devices enable`.
- `client enroll`'s second argument is now either a one-time token or a
  private-key path (auto-detected) -- `TOKEN_OR_KEYFILE`, not just
  `TOKEN`.

### Removed

- The WebUI, entirely (`server/web.py`, `server/auth.py`,
  `server/templates/`) -- administration is 100% `frp-jump-server` CLI
  run over SSH to the box now. `server init` no longer takes
  `--admin-email`; `server login-link` is gone (nothing to log in to).
  `jinja2`/`python-multipart` dropped from the `[server]` extra.
  `packaging/scripts/frp-jump-login-link` deleted (wrapped a command that
  no longer exists).
- `revoke_device`/`revoke_grant` and the `Device.revoked_at`/
  `Grant.revoked_at` columns -- see `enable`/`disable` above.

### Security

Found and fixed by an independent Opus review of this release before it
shipped:

- **Critical: a multi-line "key" blob could enroll as someone else's
  account.** `ssh-keygen -l` only ever fingerprints the *first* key in a
  file, but `-Y verify`'s allowed-signers file matches any line in it --
  so a crafted two-line input (a victim's public key, plus an attacker's
  on a second line) fingerprinted as the victim while actually
  authenticating with the attacker's key, letting an attacker enroll a
  device into the victim's account after registering that blob via
  `set-key`. `common/ssh_signing.py` now canonicalizes (and rejects any
  embedded newline in) every key before fingerprinting *or* verifying it;
  every registry entry point that stores a key goes through the same
  check.
- **Critical: `/users/set-key` required no proof of possession of the new
  key.** A bearer token alone was enough to repoint an account at any
  public key an attacker could name (e.g. harvested from
  `github.com/<user>.keys`) -- including as a way to persist access after
  the device that leaked the token was deleted or disabled. Key rotation
  is now a signed challenge/response round trip, same shape as key-based
  enrollment (`/users/set-key/challenge` then `/users/set-key`; `client
  set-key` now takes a private-key path, not a bare public key file).
- **High: one-time enroll tokens and key challenges were redeemable
  twice under concurrent requests.** Redemption read `used_at IS NULL`
  and wrote it back separately, so two racing redemptions could both
  pass the check and each create a device before either committed.
  Consumption is now one atomic conditional `UPDATE ... WHERE used_at IS
  NULL`, sharing the same commit as the device it creates.
- **High: `install-service` run via `sudo` pointed the daemon at
  `/root`.** `sudo` sets `$HOME=/root` by default, so a system-wide
  install after an unprivileged `enroll` looked for state in the wrong
  place and restart-looped forever, finding nothing. `install`/`enroll`
  now resolve the real invoking user via `$SUDO_USER` and set `User=` on
  the generated unit accordingly (a genuine root login is unaffected).
- **Medium**: `ssh-keygen` subprocess calls (reachable from the
  unauthenticated `/enroll/challenge` route) now have a timeout, so a
  stuck invocation can't pin a request-handling thread indefinitely.
  `/enroll/challenge` now always issues a syntactically valid challenge
  regardless of whether the key is registered -- rejection only happens
  at redemption, indistinguishable from a bad signature -- since the
  200-vs-404 split was itself an enumeration oracle no matter how the
  error text read. Outstanding challenges per fingerprint are now capped
  and expired ones opportunistically purged, since that route has no
  auth to otherwise bound how many it accumulates.
- A disabled device's still-valid bearer token could call
  `/devices/{self}/enable` and re-enable itself, or `/users/set-key`,
  `/devices/{other}/delete`, `/devices/enroll-tokens`, and `connect`/
  `disconnect` -- defeating the entire point of `disable` for a
  suspected-compromised device. Every *mutating* self-service route now
  depends on a new `get_enabled_device` (not just `get_current_device`),
  which rejects a disabled device's token with 403; only heartbeat and
  desired-state (both read-only, and desired-state already goes empty
  while disabled) stay reachable with it.

## [0.2.1] - 2026-09-26

### Fixed

- `client run`'s long-lived agent process loaded `state.json` once at
  startup and kept it in memory; a separate `client connect`/`disconnect`/
  `delete-device` invocation (a different process) writing a new profile
  to `state.json` while `run` was already looping could get silently
  reverted the next time `run` had anything else to persist (e.g. a new
  local port allocation) -- found live, on real Wiren Board hardware, as
  `connect` reporting success and the tunnel actually working, but
  `client status` never showing the profile. `sync_once` now reloads
  `profiles` from disk at the start of every cycle instead of trusting
  its own possibly-stale in-memory copy.

### Added

- `.deb` packaging for `frp-jump-client` (amd64/arm64/armhf), self-contained
  under `/opt/frp-jump-client` with its own Python 3.12 -- never touches
  the device's system Python/pip/apt. Built and published automatically
  by the release workflow alongside the PyPI package.
- `client connect`/`disconnect` now wake an already-running `client run`
  immediately instead of waiting out its poll interval (up to 30s by
  default) -- `connect` also waits briefly to show the local port it
  picked, or a clear "not applied yet" message if `run` isn't active.
- `client profiles list`/`profiles delete` -- profiles are persistent
  saved shortcuts now, decoupled from whether the tunnel is currently up:
  `disconnect` only tears down the connection, it no longer deletes the
  profile; `connect <name>` reconnects a saved profile by name alone,
  with no need to retype device/port.

### Changed

- `client connect` takes a single `DEVICE:PORT` argument (e.g. `wb01:22`)
  instead of two separate positional arguments
- `client disconnect` also accepts `DEVICE:PORT` directly (not just a
  saved profile name), for when a profile is missing or was never set
- `connect`'s default profile name (the device's own name) auto-adds the
  port (`wb01-8080`) instead of refusing when you connect to a *second*
  port on the same device without `--as`

## [0.2.0] - 2026-09-26

### Added

- Self-service device/connection management from the CLI, no admin action
  needed beyond a friend's very first device:
  `client add-device` (chain-enroll one more of your own devices),
  `client list` (devices you own), `client delete-device`,
  `client connect`/`client disconnect` (wire yourself up to a port on
  another of your own devices, under a locally-named "profile" — purely
  client-side, never sent to the server)
- Enroll tokens can now defer naming to whoever redeems them
  (`client enroll ... --name`), instead of always fixing the device name
  up front at issue time
- Packaging split: `frp-jump-client` and `frp-jump-server` are now
  separate console-script entry points sharing one package, with the
  heavy server-only dependencies (fastapi, uvicorn, sqlmodel, jinja2,
  python-multipart) moved to an optional `[server]` extra — a device-only
  install (`pip install frp-jump`) no longer pulls them in
- Every CLI command now has full `--help` text with runnable examples

### Removed

- The combined `frp-jump server ...` / `frp-jump client ...` console
  script (`cli/main.py`) — superseded by the dedicated `frp-jump-server`
  and `frp-jump-client` entry points above, and keeping a third,
  role-agnostic one around (that also had to special-case hiding
  `server ...` on a device-only install) was no longer buying anything.
  If you were using it, switch to `frp-jump-server ...` / `frp-jump-client
  ...` directly

### Changed

- The WebUI is now strictly admin-only — the old non-admin "invited user"
  login/dashboard-viewing path is gone, along with `TokenPurpose.INVITE`
  and the email-based invite flow. Onboarding a friend now means the admin
  issues their first enroll token (optionally naming them as its owner via
  the "Add device" form's owner-email field); everything after that is
  self-service via their own CLI
- Server-side `Service` names are now a private, auto-generated
  implementation detail (`svc-<device-id>-<port>`), never shown to or
  typed by a user — the local "profile" name (or the device's own name, by
  default) is what shows up as the `ssh <name>` host alias instead
- Admin dashboard gained Users (with device counts, delete) and Pending
  enroll tokens (with revoke) sections, and an owner + online/offline
  column on the Devices table

### Security

An independent Opus review of the self-service surface above (see
`docs/architecture.md`) found and fixed:

- `delete_user` didn't clean up the target's `Session`/`LoginToken` rows,
  so deleting anyone who had ever logged in or been sent a login link
  raised a raw `IntegrityError` (HTTP 500) instead of succeeding, and a
  leftover unredeemed login link could silently recreate the "deleted"
  account
- `/api/agent/enroll` handed an unvalidated, potentially attacker-supplied
  `requested_name` straight to the CA before validating it, letting a
  malformed name reach a cert-signing operation (and crash it) instead of
  getting a clean 400
- `/api/agent/connect` didn't range-check `target_port`, letting a device
  push a nonsense port (0, negative, >65535) into another owned device's
  frpc config, breaking every tunnel on that device
- `/api/agent/devices/enroll-tokens` echoed registry's real conflict
  reason, letting one owner enumerate another owner's device names — now a
  generic message regardless of cause
- `find_or_create_service` silently ignored a protocol mismatch on reuse,
  so `connect`'s response could claim a protocol the server would not
  actually use, with no error and no working connection
- `/api/agent/connect` allowed connecting to an already-revoked device or
  to the calling device itself, producing grants that look successful but
  never actually work
- `find_or_create_service`/`redeem_enroll_token` could hit a raw
  `IntegrityError` on a service/device-name collision (self-service vs.
  admin-authored, or a concurrent-enroll race) instead of a clean
  `ConflictError`
- `poller.delete_device` interpolated the device name into a URL path
  unescaped
- `sync_ssh_config` could emit two `Host <alias>` blocks for the same
  alias (a `connect --as` name colliding with another grant's device-name
  fallback), making `ssh <alias>` land on an unpredictable target
- `client disconnect` left a local profile stuck forever if the
  server-side connection was already gone (grant revoked, device
  deleted) — it's pruned locally either way now
- `agent_version`'s CLI default was a literal `"0.1.0"` that had already
  drifted from the actual package version; now read from the installed
  package's own metadata

## [0.1.1] - 2026-09-25

### Added

- Device **Delete** (hard, cascades to services/grants, frees the name for
  reuse) alongside the existing **Revoke** (soft, keeps history) — a
  wiped/replaced device can now be re-enrolled under its old name
- CI: the release workflow now also publishes to PyPI (Trusted Publishing
  / OIDC, no stored token) alongside the existing GitHub Release, and
  checks the pushed tag matches `pyproject.toml`'s version before
  building anything

## [0.1.0] - 2026-09-25

First working version: server, device agent, and WebUI, verified end to
end against real `frp` binaries — including a live xtcp hole-punch
timeout falling back to stcp relay, and `ssh <alias>` reaching a real
`sshd` through the tunnel. Deployed for real on the first server the same
day (see the Security section below for what that turned up).

### Added

- `.github/workflows/release.yml`: on a `vX.Y.Z` tag, builds a wheel +
  sdist (`uv build`) and publishes them as a GitHub Release
- `packaging/scripts/frp-jump-login-link`: wrapper around
  `server login-link` for a systemd deployment, so minting a fresh
  login/invite link doesn't require hand-assembling the
  `EnvironmentFile` incantation every time
- README: an explicit "Installing the CLI" section (this isn't
  published to PyPI — install from a tagged release or `git+ssh`), and
  pointers to where the enroll token and login links actually come from

- Private CA (`common/pki.py`) issuing mTLS device certs; a single
  `Settings` source of truth for every port/TTL/version/path
  (`FRP_JUMP_*` env vars + optional TOML config file), nothing hardcoded
  elsewhere (`common/settings.py`)
- `TunnelDriver`/`RelayDriver` abstraction (`driver/base.py`) so the
  tunneling engine is swappable, with a concrete `frp` implementation:
  TOML config rendering (xtcp + stcp wired with `fallbackTo` per grant),
  pinned-release binary download with checksum verification, and
  subprocess supervision (`driver/frp/`)
- Server control-plane: SQLite-backed registry (devices, services,
  grants, users, tokens), passwordless magic-link auth (hashed at rest,
  revocable sessions), and the agent-facing API (enroll / heartbeat /
  desired-state pull) (`server/`)
- WebUI: magic-link login, a dashboard for devices/services/grants,
  forms to add a device (one-time enroll command), add a service, grant
  access, invite another user, and revoke a device or grant —
  server-rendered Jinja2, light/dark aware, no JS framework
- Device agent: enrollment, a sync loop (heartbeat → pull desired-state →
  `driver.apply()`), and automatic `~/.ssh/config` management so
  `ssh <service-name>` works for consumed SSH grants (`agent/`)
- CLI: `frp-jump server init/run/login-link`,
  `frp-jump client enroll/run/status/doctor`
- systemd unit files for both server and client (`packaging/systemd/`)
- Device and grant revocation, enforced at the control-plane
- 180 unit tests (no network) and 2 integration tests (real `frp`
  binaries over loopback), including a negative test proving `frps`
  rejects a client certificate chaining to the wrong CA

### Security

- Every fleet-mutating WebUI route (add device, add service, grant
  access, revoke) now requires `is_admin`
- Device/service names are validated against a strict charset before
  they can reach generated `ssh_config`, `frp` proxy names, or an x509
  CN/SAN — closes an `ssh_config`-injection path
- The agent survives transport-level errors (DNS failure, connection
  refused, timeout) instead of the whole daemon dying on a network blip
- `state.json` (the device's only copy of its private key/cert/API
  token) is written atomically (temp file + fsync + rename)
- Local port allocation uses a dedicated range instead of the kernel's
  ephemeral range, dedups within a sync cycle, and reclaims ports for
  grants that disappear
- SQLite foreign keys are actually enforced (`PRAGMA foreign_keys=ON`);
  private key files are opened with mode `0600` from creation, not
  `chmod`'d after the fact; the session cookie's `Secure` flag now
  accounts for a TLS-terminating reverse proxy; magic-link tokens are
  kept out of the access log (`access_log=False`)
