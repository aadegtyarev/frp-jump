# Security model

This page says what frp-jump protects, how, and where the edges are. It is
deliberately specific about the limits — a tunneling tool that oversells itself
is worse than one that doesn't.

## Trust boundaries

```mermaid
flowchart TB
    admin["admin<br/>shell on the server"] -->|SSH| server

    subgraph server["your server"]
        cli["frp-jump-server CLI"]
        api["control-plane API"]
        relay["relay · frps"]
    end

    device["enrolled device"]
    stranger["anything else on the internet"]

    device -->|"bearer token over HTTPS"| api
    device -->|"mTLS, cert from your CA"| relay
    stranger -.->|"rejected at the TLS handshake"| relay
    stranger -.->|"no valid token"| api

    linkStyle 3,4 stroke:#f85149,stroke-dasharray:4 4
```

Three separate mechanisms, each doing one job:

| Boundary | Mechanism | Protects |
| --- | --- | --- |
| Admin to server | SSH to the box | Everything. There is no other admin path |
| Device to relay | mTLS with your own CA | The channel that actually carries traffic |
| Device to control plane | A per-device bearer token over HTTPS | Metadata: enroll, heartbeat, "what should I do" |
| Device to device | A per-connection shared secret | One pair's tunnel, in frp itself |
| Owner to device labels | Server-side validation on `POST /api/agent/devices/{name}/display`; plain-text rendering | Terminals and device lists, from escapes, broken rows and reordered text in a label |

The strongest mechanism guards the traffic-carrying channel. The control plane
moves only metadata, and its compromise does not by itself let anyone read a
tunnel.

## Identity

A person is an SSH public key. There is no email, no password, no reset flow.

An admin registers a key once:

```sh
frp-jump-server users add-key alice.pub --label alice
```

From then on Alice enrolls devices herself, by signing a server-issued challenge
with her private key. Both signing and verification shell out to OpenSSH — the
same mechanism git uses for signed commits. The signature is namespaced to
`frp-jump-enroll-v2`, so it cannot be replayed in another context, and the
private key never leaves the device that holds it.

The signed message names the host the client dialled, next to the server's
nonce. Without that, a server Alice enrolled with, someone else's or one behind
a look-alike link, could hand her client another server's nonce and redeem her
signature there, getting a device in her account. Now that other server sees a
name that is not its own and refuses. It accepts only its `public_base_url` host
and `relay_public_addr`, so a client reaching the API under some other name
enrolls with a token instead. Both sides need 0.3.30 or newer to enroll by key;
each tells you which one to upgrade.

Enrollment challenges carry a server authentication code. Requesting more
challenges cannot invalidate an existing one, and anonymous requests do not
create pending database rows. Each challenge expires after its configured
lifetime and can be redeemed once. The database stores successful redemptions
to prevent replay, including across server restarts.

**There is no web interface.** Administration is CLI commands over SSH to the
server. Whoever can `sudo` on that box is an admin, which is the same boundary
you already have for everything else running there.

## What a device gets at enrollment

- A client certificate from your server's private CA, valid for client
  authentication only. It cannot be used to impersonate the relay.
- A bearer token for the control-plane API, stored hashed on the server.
- The relay's address.

All of it lands in a single JSON file in the device's data directory, along with
the private key. Treat that file as the device's credentials — anyone who can
read it is that device.

## Encryption

Two layers, and they are not the same thing:

- The frpc-to-frps control channel is mTLS.
- The tunneled payload itself is encrypted by frp (`transport.useEncryption`),
  for both the direct and the relayed path.

So the relay operator — you — cannot read the contents of a relayed connection
just by watching frps.

And of course SSH over the tunnel is still SSH. The tunnel is not what is
protecting your shell session.

## Authorization

Every self-service endpoint is scoped to the calling device's owner. Ask about a
device you don't own and you get "not found", not "forbidden" — the answer is
the same whether the name belongs to a stranger or to nobody. Since names are
unique per owner rather than globally, your own devices are the only namespace
you can observe at all.

## Device labels

A device label is free text the owner writes, so the server treats it as
untrusted input. Only the owner's own devices and the admin's CLI on the server
ever see it.

- Labels and icon overrides are set through `POST
  /api/agent/devices/{name}/display`. The caller must be an enabled device, and
  the target must belong to the same owner, or the answer is "not found". A
  disabled device's token cannot change them. The target itself may be
  disabled.
- The server validates every label before storing it. It refuses a label over
  256 characters as received, before any other work. It normalises the text to
  NFC and refuses line breaks and control characters, and invisible or
  formatting characters, the bidi controls among them; zero-width joiners stay
  allowed, for emoji. It then strips surrounding whitespace (a label of spaces
  only clears it), and refuses one left with no visible character or longer
  than 64 characters. A label is refused,
  never silently cut or cleaned.
- A label is for display only. It never reaches an frp proxy or visitor name,
  `~/.ssh/config`, `/etc/hosts`, a file path, a shell command or a URL. Device
  names keep that job, with their strict character set.
- The CLIs print labels as plain `rich.text.Text`, so Rich's markup and
  `:emoji:` codes in a label are printed literally.
- An icon override must be one of the built-in values. The kind a device
  reports in its heartbeat is stored only when it is one of those values, and
  ignored otherwise.
- The server does not log labels or label changes, and does not rate-limit
  them; see [Known weak spots](#known-weak-spots).

## The local frpc admin API

The agent hot-reloads frpc rather than restarting it, so that a new connection
to a device does not drop the connections already running to it. The reload
goes through frpc's admin API, and that API is a real attack surface: every
other device of the same owner can reach any `127.0.0.1` port of this device
through an ordinary grant, and the admin API can rewrite frpc's config and
reload it.

So the agent never runs it open:

- It listens on `127.0.0.1` only, on a random free port chosen at every frpc
  start.
- Every route except `/healthz`, which answers an empty 200, requires HTTP
  basic auth. User name and password are each 256 random bits,
  generated at every frpc start. frp compares them in constant time and delays
  each failed attempt by 200 ms.
- The credentials exist only in the agent's memory and in `frpc.toml`, which
  already holds every connection's shared secret and is kept `0600`.
- frpc reads them once at start; a reload cannot change them. New credentials
  always mean a new frpc process.

The server does not refuse grants to the admin port. It cannot know the port,
which is local, random and different after every frpc start, and connecting to
arbitrary local ports is what a grant is for. The credentials are the boundary.
They also keep out other local accounts on the device, which can reach any
loopback port too. Whoever can read `frpc.toml` runs as the agent's account and
can already read the device's `state.json`, so they gain nothing new.

The relay's frps, on the server, runs with no admin API at all. It applies a
config change by restarting, so it needs none, and a loopback admin port there
would be open to every other local account on the server.

## Turning a device off

This is the part worth reading carefully, because "disabled" means something
specific here.

```sh
frp-jump-client devices disable old-laptop       # your own
frp-jump-server devices disable wb01 --user me   # anyone's
```

**What it does, on that device's next poll:**

- Its desired state goes empty, both what it exposes and what it consumes. Its
  agent tears down every tunnel.
- Every *mutating* API route starts rejecting its token. It cannot re-enable
  itself, rotate the owner's key, delete another device, or open a connection.
- Every enroll token it minted with `devices add-token` that nobody has
  redeemed yet is revoked, and stays revoked if the device is enabled again.
  Whoever stole the device's token cannot keep a stash of tokens to enroll a
  fresh device after you turn the stolen one off. `delete` does the same.
  Devices already enrolled with such a token are ordinary devices of yours: they
  show in `devices list`, and you disable or delete them on their own. Tokens
  issued before 0.3.29 were not tied to the device that minted them; they
  expire within 24 hours, and an admin can revoke them with `enroll-tokens
  revoke`.

**Relay enforcement:** with `relay_require_device_auth = true` (the default),
frps also authenticates each login using the device token over mTLS. Disabled
or deleted devices cannot log in again. Proxy registration is limited to
existing, enabled grants and the exposing device. Visitor permissions are
assigned by the server to the grant's consuming device, blocking anonymous
visitor connections. New relayed connections check both devices' status.
Heartbeats and new work connections also recheck the device. A client that
stops sending accepted heartbeats loses its control session after 30 seconds.

Already established data streams are torn down by the cooperative peer agent
on its next successful poll. The relay hooks do not forcibly close individual
active data streams, and a direct P2P stream does not pass through the relay.
Do not interpret a disable response as proof that every existing stream has
already ended. Instant termination of all existing sessions is not provided.

**Upgrading existing installations:** update clients first, keeping
`FRP_JUMP_RELAY_REQUIRE_DEVICE_AUTH=false` on the server during migration.
This still rejects arbitrary TCP/UDP/public proxies, unknown grants, wrong
grant secrets, and new relayed connections involving disabled devices.
However, legacy certificate-only logins are still accepted, so this mode is
not full device revocation. After all clients, including offline devices,
have been updated, set it to `true` and restart the server. Existing enrollment,
local port assignments, SSH profiles and per-grant names are retained.
Server or client restarts briefly interrupt the tunnels they run. A connection
being added or removed does not: the agent hot-reloads frpc instead.

## Rotating your key

```sh
frp-jump-client set-key ~/.ssh/id_ed25519_new ~/.ssh/id_ed25519
```

The rotation needs a challenge signed by **both** keys: the new one, to prove
you hold it, and the current one, to prove you are the account's owner. A bearer
token stolen from one device is therefore not enough to take over the account.

Both keys sign a message the client builds itself, the server's nonce plus the
new key's fingerprint, namespaced to `frp-jump-set-key` rather than the
enrollment namespace. A signature you gave while enrolling, even with a hostile
server, cannot stand in for the current key's approval, and that approval only
covers the one new key it names. The server advertises this scheme as the
`set-key-v2` feature. It refuses signatures made the old way, over the bare
nonce, and tells such a client to upgrade.

Lost the current key outright? That is the admin recovery path:

```sh
frp-jump-server users set-key alice new.pub
```

## Deployment rules the software enforces

- Clients require `https://` for every control-plane request, including
  enrollment and URLs saved by an older version. There is no client-side
  HTTP override, including for loopback. If an existing device has an HTTP
  `control_url`, configure a trusted HTTPS endpoint and update that field
  in its `state.json` before upgrading the client. Keep the other identity
  fields intact; re-enrollment is unnecessary. An HTTPS reverse proxy may
  still forward to the server's local HTTP listener.
- `frp-jump-server run` refuses to serve the control-plane API in cleartext on
  an address reachable from outside the machine. Certificates and bearer tokens
  cross that wire on every call. Override with `allow_insecure_bind` only when
  TLS is genuinely terminated somewhere this process cannot see.
- The API serves a blank placeholder at `/` and disables FastAPI's automatic
  `/docs`, `/redoc`, and `/openapi.json`. A relay box is reachable from the
  whole internet by construction; there is no reason to hand a scanner a
  readable schema.
- The server's data directory is `0700`. The wrapper at
  `/usr/local/bin/frp-jump-server` runs admin commands as the service account,
  so you get that isolation without having to think about it.
- The generated server unit runs unprivileged with `ProtectSystem=strict`,
  `NoNewPrivileges=yes`, and exactly one writable directory.

## Known weak spots

Stated plainly, because you should know them before deploying this.

**The frp binary's checksum comes from the same place as the binary.** On first
run, an agent downloads the pinned frp release from GitHub and verifies it
against the checksum file published alongside it. That catches a corrupt or
truncated download. It does not catch a compromised connection or a compromised
upstream release, because whoever can tamper with one response can tamper with
both. Pinning per-architecture digests in configuration would fix this and is
not done today.

**Nothing is rate-limited.** An enrolled device can mint enroll tokens, create
connections and change device labels and icons without a cap. Given that it is spending rows in its own
owner's database, on your own server, this is accepted rather than defended
against.

**Peer-to-peer connections are invisible to the server.** That is the point of
peer-to-peer, but it does mean any notion of "what is this device doing right
now" only covers the relayed path.

**Real NAT traversal is not covered by the test suite.** The integration test
runs over loopback. It proves the configuration shape and the fallback
mechanism, not that hole-punching works across two real networks.

## Reporting a problem

There is no dedicated security contact for a project this size. Open an issue,
or reach the maintainer directly if you would rather not post it publicly.

## See also

- [How it works](how-it-works.md) — the mechanics behind these boundaries.
- [Configuration](configuration.md#why-the-server-refuses-to-start-sometimes) —
  the TLS rules in practice.
