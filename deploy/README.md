# Running a server

`gv-server` stores ciphertext, signatures and public keys, and cannot read
any of it: the binary links no decryption code, and
`scripts/check-server-linkage.sh` fails the build if it ever does. That is
what makes running one a modest undertaking — an operator who reads every
byte on the disk learns names' HMACs, sizes and times, and no secret value.
The [threat model](../docs/threat-model.md) says exactly what an operator
can and cannot do; read it before you decide what this server is worth
protecting.

> galata-vault has not been independently audited. Its formats may change
> before 1.0. Use it at your own risk.

## Your own machine

Nothing here is needed:

```sh
gv-server local        # http://127.0.0.1:8750, data in ~/.local/share/galata-vault
```

Local mode takes no configuration file, listens on loopback only, and asks
nothing of its callers. `gv-server local --print-service launchd` (or
`systemd`) prints a user service definition to adapt.

This page is for the other case: a server that machines other than yours
reach.

## What this build does not do

Read this before planning a deployment, because it decides the shape of one.

There is **one build**, with no feature that changes what it enforces. It
authenticates every request and enforces the per-vault quotas. It does not
implement proof of work, rate limiting, or idle expiry. Those controls are
specified — clients understand them, and
[docs/spec/hosted.md](../docs/spec/hosted.md) is their appendix — but no
server in this repository implements them.

So a configuration naming one is **refused at startup, by name**, rather
than started with the control silently ignored:

| Setting | Startup |
|---|---|
| `profile` (any value, `"hosted"` named specially) | refused |
| `production = true` | refused |
| `pow_difficulty` greater than 0 | refused |
| `idle_expiry_days` greater than 0 | refused |
| `[rate_limits]` | refused |
| `[journal] kind = "s3"` | refused |

Zero counts as "none" for the two numeric settings, so a configuration that
only ever switched them off still starts.

**Everything that admission control would have done, the proxy in front must
do.** Anyone who can reach the server can attempt to create vaults, limited
only by the quotas.

## The shape of a deployment

```
   clients ──TLS──▶  proxy (terminates TLS, rate-limits, IP-filters)
                       │  plain HTTP over loopback
                       ▼
                     gv-server  listen = 127.0.0.1:8750
                       │
                       ├── database  (SQLite)
                       └── journal   (a directory beside it)
```

`gv-server` serves no TLS itself. It **refuses to start on a non-loopback
address** unless `behind_tls_proxy = true` says something in front is
terminating TLS. Setting that flag while nothing does means plaintext on the
wire: the signatures still protect request integrity, but the proxy is what
makes the connection private.

## The configuration

```toml
# gv-server --config /etc/galata-vault/server.toml
# (or set GV_SERVER_CONFIG)

listen = "127.0.0.1:8750"    # default; non-loopback needs behind_tls_proxy
database = "/var/lib/galata-vault/vault.db"

# Only when a proxy really terminates TLS in front.
behind_tls_proxy = true

# Name this server and its version in GET /v1/capabilities. Off by default:
# no client needs it, and it helps anyone fingerprinting the deployment.
advertise_version = false

# Running under `litestream replicate -exec`.
litestream = false

[journal]
kind = "file"
dir = "/var/lib/galata-vault/journal"

# Optional. Unset, the quotas below are the defaults.
[limits]
max_names = 200
max_value_bytes = 16384
max_versions = 20
max_vault_bytes = 16777216
max_tokens = 128
max_configs = 64
max_config_bytes = 262144
max_config_versions = 20
```

A typo inside `[journal]` is refused rather than ignored, and so is an
unknown field anywhere in the file.

`max_body_bytes` is derived from the quotas — the largest rotation batch a
full vault can produce — and setting it below what the quotas require is
refused, naming both numbers.

## Before the first start

```sh
gv-server check --config /etc/galata-vault/server.toml
```

That validates the configuration, opens the journal and round-trips a probe
through it, then exits. Run it before the first start and after every
change: it catches a bad journal path while nothing is serving.

## The journal, and what durability you actually have

The file journal is a directory beside the database. It undoes a restored
*older copy* of the database — the rollback the protocol's audit chain lets
a client detect — but it **does not survive the loss of the disk**, because
it is on that disk. `gv-server local` says so at startup, in a warning.

If the data matters, the disk needs replication underneath: `litestream`
(set `litestream = true` when running under `litestream replicate -exec`) or
snapshots of the volume. Losing the database loses the vaults; there is no
account system and no recovery path on the server side, by design. Owners
hold their own keys, and a vault's contents cannot be reconstructed from
anything the server has.

## Data directory permissions

The data directory must be `0700`. The server and the embedded backend both
refuse a more permissive one rather than serve from it, so create it with
the mode set:

```sh
install -d -m 700 -o galata-vault -g galata-vault /var/lib/galata-vault
```

## Operating notes

- **Run it as its own unprivileged user**, owning only the data directory.
- **Back up the database and the journal together**, from the same moment. A
  journal older than the database is worse than none.
- **Watch the disk.** The quotas bound a single vault, not how many vaults
  exist; nothing here limits vault creation.
- **The logs name no secrets** — no values, no token strings, no record
  names in clear. They do carry vault ids and record name HMACs.
- **Upgrading** is replacing the binary and restarting. Formats may change
  before 1.0; read [CHANGELOG.md](../CHANGELOG.md) before upgrading, and
  check [docs/spec/stability.md](../docs/spec/stability.md) for what a
  format marker guarantees.

## On a tailnet

A tailnet gives `gv-server` what it asks of a deployment with no proxy to
run: `tailscale serve` terminates TLS on the host's `ts.net` name and
forwards to loopback, which is exactly the shape above. Clients already
require `https://` for any server that is not on loopback, and that is what
they get.

**Step 0: the vault server alone.** This needs nothing new, and it is worth
doing first even if you want the hosted UI: it proves certificates, ACLs
and clocks before a key goes anywhere near the host.

```sh
# On the host. MagicDNS and HTTPS certificates must be enabled for the tailnet.
gv-server local --data-dir /var/lib/gv-server          # listens on 127.0.0.1:8750
tailscale serve --bg --https=443 http://127.0.0.1:8750
tailscale serve status
```

```sh
# On your own machine.
gv init acme --server https://vault.example-tailnet.ts.net
```

Owner work then happens from your machine, with `gv` and `gv ui`. The host
holds ciphertext and no key.

**Step 1: the hosted UI, if you want one.** `gv-web` is a second process on
the same host, on its own port. While someone has it unsealed it can
decrypt: read [docs/hosted-ui.md](../docs/hosted-ui.md) first.

```toml
# /etc/galata-vault/web.toml
origin   = "https://vault.example-tailnet.ts.net:8443"
allow    = ["you@example.com"]
data_dir = "/var/lib/gv-web"
server   = "https://vault.example-tailnet.ts.net"
```

```sh
gv-web check --config /etc/galata-vault/web.toml
gv-web --print-service systemd --config /etc/galata-vault/web.toml \
    | sudo tee /etc/systemd/system/gv-web.service
sudo systemctl daemon-reload && sudo systemctl enable --now gv-web
tailscale serve --bg --https=8443 http://127.0.0.1:8751
```

**Step 2.** Open `https://vault.example-tailnet.ts.net:8443`. As a login on
`allow` with no keyring yet, you are asked to create one: a passphrase,
twice. Then add a delegation kit (`gv key export <path>` on your machine) on
the keys page. Each login on `allow` has a keyring of its own, and reaches
no other.

To create a login's keyring before it first arrives, at a terminal on the
host: `gv-web init --login you@example.com --config /etc/galata-vault/web.toml`.

**Step 3: enrolment, if application hosts should fetch their own tokens.**
Application hosts are usually tagged devices, and should not reach the UI.
Enrolment therefore has a port of its own, which they are allowed:

```toml
# /etc/galata-vault/web.toml, added
enroll_origin = "https://vault.example-tailnet.ts.net:8444"
```

```sh
gv-web check --config /etc/galata-vault/web.toml       # enrolment   ok: …
sudo systemctl restart gv-web
tailscale serve --bg --https=8444 http://127.0.0.1:8752
```

In the tailnet policy, allow the application hosts the vault server's port
and the enrolment port, and not the UI's. For example:

```jsonc
"acls": [
  // People: the UI, and the vault server for `gv` on their own machines.
  {"action": "accept", "src": ["autogroup:member"], "dst": ["tag:vault:443,8443"]},
  // Application hosts: read with a token, and enrol for one. Not 8443.
  {"action": "accept", "src": ["tag:app"],          "dst": ["tag:vault:443,8444"]},
],
```

Then, on an application host:

```sh
gv enroll --at https://vault.example-tailnet.ts.net:8444 \
          --name datawatch --out /etc/datawatch/vault.gvt
```

and approve it on the UI's Apps page after comparing the code. The enrolment
port has no identity of its own: the ACL is what says who may ask, and the
code is what says who you are answering
([docs/hosted-ui.md](../docs/hosted-ui.md#enrolling-an-application)).

**Upgrading from a release with one keyring for the host.** `gv-web` refuses
to start and says so. Carry the keyring over to the login it belongs to,
once, then start it: nothing is re-encrypted, and the same passphrase
unseals it.

```sh
sudo systemctl stop gv-web
sudo -u gv-web gv-web adopt --login you@example.com --config /etc/galata-vault/web.toml
sudo systemctl start gv-web
```

What to get right:

- **ACLs, by port.** Application hosts need the vault server's port and
  must not reach the UI's. Tag the hosts, and say so:

  ```json
  {
    "tagOwners": { "tag:vault": ["autogroup:admin"], "tag:app": ["autogroup:admin"] },
    "acls": [
      { "action": "accept", "src": ["tag:app", "autogroup:member"], "dst": ["tag:vault:443"] },
      { "action": "accept", "src": ["you@example.com"],             "dst": ["tag:vault:8443"] }
    ]
  }
  ```

  `gv-web` has its own allow-list as well, and refuses a tagged device in
  any case, because a tagged device carries no user identity.
- **Never Funnel.** Funnel publishes a port to the internet. Do not enable
  it for this host, and do not grant the host the `funnel` node attribute.
  Funnel traffic carries no identity, so `gv-web` would refuse it, and
  `gv-server` would still be signed-requests-only, but neither was built to
  face the internet from here.
- **Loopback only.** Both processes listen on `127.0.0.1`. `gv-web` refuses
  any other address; `tailscale serve` proxies only to `127.0.0.1`.
- **The certificate is public.** HTTPS certificates for `ts.net` names are
  logged in Certificate Transparency: the machine name and the tailnet name
  become public. Name the host accordingly.
- **Clocks.** Request signatures are accepted within five minutes of the
  server's clock. Run NTP on the host and on every client.
- **Run each as its own unprivileged user**, each owning only its own data
  directory. `gv-web`'s is not `gv-server`'s.
- **Back up `gv-server`'s data directory**, as above. `gv-web`'s holds only
  sealed keys that came from kits you already keep; losing it loses nothing
  but the activity log.

**On a Mac**, both services can run in one Apple container with the Mac's
Tailscale in front: [apple-container/README.md](apple-container/README.md)
has the image, a wrapper that does the steps above, and what the container
changes.

Rollback is stopping `gv-web`, `tailscale serve --https=8443 off`, and
deleting its data directory. No vault changes: `gv-server` was never
modified, and the kits still work.

The `gv-server`, `gv-web` and `tailscale serve` commands above have been run
on a tailnet (a macOS host, Tailscale 1.104): both ports came up on the
host's `ts.net` certificate, `gv init` worked against the `https://` address,
and `gv-web` saw the proxy's identity header, the original `Host`, and the
caller's tailnet address. The systemd unit and the ACL policy have not been
exercised; the checklist in
[docs/hosted-ui.md](../docs/hosted-ui.md#manual-checklist) lists what is
still to walk.

## Checking a server is honest

A server is not trusted by clients, and you can hold your own to the same
standard. The conformance suite runs the protocol against any server:

```sh
scripts/conformance.sh          # a local gv-server, then the embedded backend
```

`cargo run -p gv-conformance -- --server <url>` runs it against a deployed
one. It creates and deletes its own vaults, so point it at a server you are
willing to write to.
