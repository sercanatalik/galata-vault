<picture>
  <source media="(prefers-color-scheme: dark)" srcset="site/assets/logo-on-dark.svg">
  <img src="site/assets/logo.svg" alt="" width="72" align="right">
</picture>

# galata-vault

[![crates.io](https://img.shields.io/crates/v/galata-vault.svg)](https://crates.io/crates/galata-vault)
[![docs.rs](https://img.shields.io/docsrs/galata-vault)](https://docs.rs/galata-vault)
[![PyPI](https://img.shields.io/pypi/v/galata-vault.svg)](https://pypi.org/project/galata-vault/)
[![CI](https://github.com/sercanatalik/galata-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/sercanatalik/galata-vault/actions/workflows/ci.yml)
[![MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE-MIT)

End-to-end-encrypted secrets and config documents for software, with no
accounts. A project is a key you generate. Everything is encrypted and signed
on your machine, and the server (or an in-process backend) stores only
ciphertext it cannot read, under signatures it cannot forge.

galata-vault is a Rust library first: the `galata-vault` SDK. Built on it are:

| | What it is |
|---|---|
| [`gv`](#the-command-line) | The command line: projects, environments, secrets, config documents, tokens, and `gv run` to start a process with its secrets |
| [`gv ui`](#gv-ui) | The vault in a browser tab on your own machine, on loopback |
| [`gv-server`](#the-server) | A server that stores ciphertext and cannot decrypt it |
| [`gv-web`](#gv-web-the-ui-on-a-host-you-run) | The same UI on one always-on host of a Tailscale network, reachable from any of your devices, with a keyring per login |
| [`gv enroll`](#gv-enroll-a-host-asks-for-its-own-token) | How an application host gets its token without anyone copying it |
| [`gv-mcp`](docs/guide.md#for-ai-agents-metadata-only) | A metadata-only MCP server for AI agents: it can list and verify, never read a value |
| [Python](#python) | `pip install galata-vault`: a token client, with `gv` bundled |

It is a general-purpose tool, and it is also the configuration and secret
store of [Galata](#part-of-galata), a low-latency algorithmic trading
framework in Rust.

> **galata-vault has not been independently audited. Its formats may change
> before 1.0. Use it at your own risk.**

**Stability.** The crates are 0.x: a `0.y` release may break the API, a
`0.y.z` release does not, and [CHANGELOG.md](CHANGELOG.md) lists every
change. The wire and file formats are specified separately, in
[docs/spec/](docs/spec/README.md), and carry their own version markers: data
written under a marker stays readable by every later release that reads it,
and a format that changes gets a new marker. The minimum supported Rust
version is 1.98, and raising it is a minor release. Security fixes cover the
latest `0.y` release ([SECURITY.md](SECURITY.md)).

## Install

```sh
cargo add galata-vault                  # the Rust SDK
pip install galata-vault                # the Python package, with gv
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/sercanatalik/galata-vault/releases/latest/download/gv-installer.sh | sh
```

`gv` is a binary, not a published crate, so it comes from that installer, the
Python package, or `cargo install --git https://github.com/sercanatalik/galata-vault gv`.
Each [GitHub release](https://github.com/sercanatalik/galata-vault/releases)
also carries a PowerShell installer for `gv`, and shell installers for
`gv-server`, `gv-mcp` and `gv-web`:

```sh
base=https://github.com/sercanatalik/galata-vault/releases/latest/download
curl --proto '=https' --tlsv1.2 -LsSf $base/gv-server-installer.sh | sh
curl --proto '=https' --tlsv1.2 -LsSf $base/gv-web-installer.sh | sh
curl --proto '=https' --tlsv1.2 -LsSf $base/gv-mcp-installer.sh | sh
```

| Binary | Linux x86_64, aarch64 | macOS Intel, Apple Silicon | Windows x86_64 |
|---|---|---|---|
| `gv` | yes | yes | yes |
| `gv-server`, `gv-mcp`, `gv-web` | yes | yes | no |

Every binary has a GitHub artifact attestation:
`gh attestation verify <file> --repo sercanatalik/galata-vault`.

## The SDK

```rust,no_run
let vault = galata_vault::Vault::from_env()?;   // GV_SERVER, and GV_TOKEN or GV_TOKEN_FILE
let url = vault.secret("DATABASE_URL")?;        // .expose() gives the exact bytes written
let app: toml::Table = vault.config("app")?.deserialize()?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

- **`Vault`, the token client.** Read, list, write and delete secrets and
  configs as the token's scope allows; fetch history and status; verify the
  audit chain; `refresh()` after a rotation.
- **`owner`, the owner API.** Everything `gv` does as a project's owner:
  projects, environments, rediscovery from a key, recovery and delegation
  kits, minting and revoking tokens, rotation, rekey (with resume and abort),
  and audit verification against a stored head. It prompts for nothing and
  prints nothing.
- **Seams.** Requests go through a `Transport` (`ClientBuilder` builds the
  HTTP one), keys through a `KeyStore` you supply, and local bookkeeping
  through a `StateStore`. Nothing is process-global, and the SDK leaves its
  host alone: no keychain, no process limits, nothing on stdout or stderr.
- **`embedded`, no server.** With the `embedded` feature,
  `galata_vault::embedded::open(dir)` runs the server's rules in-process over
  a data directory: no socket, no HTTP, no async runtime.

Errors are one `#[non_exhaustive]` enum with stable codes, and integrity
failures are their own variant. See the [SDK's README](crates/galata-vault/README.md)
and its [examples](crates/galata-vault/examples/).

## The command line

```sh
gv-server local                                  # or use a server you trust
gv init acme --server http://127.0.0.1:8750      # writes acme-recovery.gvkit; keep it safe
gv env add acme/prod
printf %s "$DATABASE_URL" | gv set DATABASE_URL --env acme/prod
gv run --env acme/prod -- ./deploy               # secrets arrive as environment variables
gv token mint --scope read --env acme/prod       # for CI: GV_TOKEN + GV_SERVER
gv config set app --format toml --env acme/prod < app.toml
gv ui                                            # the vault in your browser, on loopback
gv enroll --at https://vault.example-tailnet.ts.net:8444 \
          --name deploy --out deploy.gvt         # on a host: ask for a token, approved in gv-web
```

Two ways to hold a vault, and `gv` picks by what it is given:

- **As an owner**, with a project key in the operating system's keychain:
  everything above.
- **With a token** (`GV_TOKEN` or `GV_TOKEN_FILE`, and `GV_SERVER`): what the
  token's scope allows and nothing else. This is how CI and services run.

| Token scope | Can | Holds |
|---|---|---|
| `meta` | list names, history, audit, status | the name key; nothing that decrypts |
| `append` | create and update secrets and configs; never read | the name key and both writer keys |
| `read` | list and read secrets and configs, optionally only listed secret names | the vault key and the config key |
| `config` | read configs, never a secret | the config key |
| `config-write` | as `config`, and write configs | the config key and its writer key |
| `admin` | read and write everything, list tokens | every key of the generation |

A token can be given an expiry. Minting, rotation, rekey and deleting an
environment need the owner key, whatever a token's scope. Revoking a token
that holds a key rotates the vault, because a key that was handed out cannot
be taken back; [docs/guide.md](docs/guide.md#tokens-and-what-revocation-means)
says what that does and does not undo.

### `gv ui`

![The secrets of one environment in gv ui: names, versions, sizes and times,
with every value masked](docs/images/gv-ui-secrets.png)

`gv ui` serves the vault to a browser tab from the `gv` process itself, on
loopback, behind a single-use link. No key or token ever reaches the page: it
gets names and metadata, and a value only for the one reveal that asked for
it. Minting, revoking, rotating and deleting wait for `y` in the terminal
that started it, with a four-digit code shown on both sides. What it does and
what it refuses to do is [docs/local-ui.md](docs/local-ui.md).

The concepts behind it (the key tree, delegation and rekey, tokens and what
revocation means, config documents, durability, the local UI, the MCP
server) are in [docs/guide.md](docs/guide.md). The `cli` module is also a
library: another binary can carry the `gv` command tree under its own name
(`galata_vault::cli`).

## Python

```python
import galata_vault

vault = galata_vault.Vault.from_env()   # GV_SERVER, and GV_TOKEN or GV_TOKEN_FILE
url = vault.get("DATABASE_URL")
app = vault.get_config("app").parse()   # a dict
```

The wheel runs the same Rust code as `gv`, and bundles `gv` itself. See
[crates/gv-py/README.md](crates/gv-py/README.md).

## The server

The server stores ciphertext (age v1), signed records, HMAC name indexes
with encrypted names, public keys, owner-signed descriptors and bundles, and
an audit hash chain. It never receives a plaintext name or value, a project
or environment path, or any key that decrypts; the server binary links no
decryption code, and a CI guard fails the build if it ever does. Every
client pins a vault id before trusting anything, so a server cannot
substitute a key, forge or move a record, or rewrite the tree unnoticed.
[docs/threat-model.md](docs/threat-model.md) says what each actor can and
cannot do.

That claim is about `gv-server`. `gv-web`, the optional hosted UI below, is
a different process: it holds owner keys, and while someone has it unsealed
it can decrypt.

### Post-quantum encryption

New vaults are hybrid post-quantum: values, config documents, key bundles,
the children record and rekeyed child keys are encrypted to ML-KEM-768
combined with X25519 (age's `mlkem768x25519` recipient), so a copy of the
ciphertext taken today does not open when X25519 is broken. `gv rotate`
upgrades an older vault, and `gv status` says which kind a vault is. An
upgraded vault does not go back.

What this does not cover:

- **Signatures.** Descriptors, records, token records and request
  signatures are Ed25519. A quantum computer that exists at the time of an
  attack can forge them.
- **The connection.** TLS to the server, and the tailnet under the hosted
  UI, are whatever your deployment negotiates.
- **Ciphertext copied before the upgrade.** A rotation re-encrypts what the
  server holds; it cannot reach a copy already taken from the server or a
  backup. Change any secret that has to outlive X25519.

[docs/guide.md](docs/guide.md#upgrading-a-vault-to-hybrid-post-quantum-encryption)
walks through the upgrade, and the
[threat model](docs/threat-model.md) has the rows.

### `gv-web`: the UI on a host you run

![The Apps page of gv-web: a host named demo is waiting with the code
JMVA-9H1P, beside the controls to choose its environment, scope and lifetime
and approve it](docs/images/gv-web-apps.png)

`gv-web` is `gv ui` for one always-on host on a
[Tailscale](https://tailscale.com) network: the same pages, reachable from
any of your devices, served behind `tailscale serve`. It is released with
`gv` since 0.6.0. It adds no sign-in of its own: who you are is the
Tailscale login that `tailscale serve` reports, so if you sign in to your
tailnet with Google, that is how you sign in here.

- **An allow-list decides who is served.** A login that is not on `allow`,
  and a tagged device with no login at all, get an empty `403`.
- **A keyring per login.** Each allowed login has its own keys, in one file
  encrypted under that login's own passphrase (age, scrypt). A login reaches
  no keyring but its own; a second person on the tailnet is a second,
  separate keyring. A new login creates its keyring in the browser.
- **Sealed unless someone is using it.** Keys are in memory only while that
  login has unsealed them. They are sealed again after 15 minutes idle, on
  lock, and whenever the service stops.
- **The passphrase again for anything that matters.** Minting, revoking,
  rotating, deleting an environment, creating a project and approving a
  host each ask for it, and say exactly what will be done first.
- **Create a project from the browser.** The key is generated on the host,
  and its recovery kit is downloaded once, before the project exists.
  Nothing is created until you confirm the kit is stored.
- **No key of anything that exists leaves the host through the UI.**
  Exporting a key or a kit, and rekey, stay in `gv`.
- **An activity log per login** records who did what, from which device,
  and never a value, token, key or passphrase.

**A host that runs it can decrypt while it is unsealed**, and so can root on
that host. [docs/hosted-ui.md](docs/hosted-ui.md) says what that costs and
what limits it, and [deploy/README.md](deploy/README.md#on-a-tailnet) how to
run `gv-server` on a tailnet with or without it.

```sh
gv-web check --config /etc/gv-web/config.toml    # validate, and report the passphrase cost
gv-web --config /etc/gv-web/config.toml          # serve, on loopback only
tailscale serve --bg --https=8443 http://127.0.0.1:8751   # the UI, for people
tailscale serve --bg --https=8444 http://127.0.0.1:8752   # enrolment, for application hosts
```

### `gv enroll`: a host asks for its own token

A service needs a token, and a token is a secret. `gv enroll` gets one onto
a host without anyone printing, pasting or copying it:

```mermaid
sequenceDiagram
    participant H as application host
    participant W as gv-web
    participant Y as you, in a browser
    H->>W: gv enroll: a public key made for this request
    H-->>H: prints a code, e.g. KWKW-QH1M
    W->>Y: Apps page: the request and its code
    Y->>W: same code? choose environment, scope, names, lifetime; passphrase
    W->>H: the token, encrypted to that public key
    H-->>H: written to the token file, mode 0600
```

```sh
# On the application host. No token, owner key or GV_SERVER needed.
gv enroll --at https://vault.example-tailnet.ts.net:8444 --name datawatch --out /etc/datawatch/vault.gvt

# From then on:
GV_SERVER=https://vault.example-tailnet.ts.net GV_TOKEN_FILE=/etc/datawatch/vault.gvt gv run -- ./datawatch
```

- The token is shown in no page, held in no file of the UI host, and printed
  nowhere. Only the host that asked can decrypt it: the key it makes for the
  request is a hybrid post-quantum one.
- Both sides must be the same enrolment version. `gv enroll` and `gv-web`
  now speak `gv-enroll v2`; an older `gv` or `gv-web` on either side is
  refused with a message naming the release to update to.
- You decide what it gets. The host sends only its name and a public key;
  the environment, scope, names and lifetime are chosen on the Apps page and
  restated before the passphrase.
- A token nobody collects within two minutes is revoked.
- `gv enroll --replace` renews: the old token is revoked, without rotating
  the vault, once the new one is in place. The Apps page shows each host's
  grant and when its token expires.
- Hosts enrol on a port of their own, so an application host needs no
  access to the UI.

[docs/guide.md](docs/guide.md) walks through it, and
[docs/hosted-ui.md](docs/hosted-ui.md) specifies the exchange.

`gv-server local` needs no configuration and listens on loopback. For other
machines you trust, run a configured `gv-server` behind a TLS-terminating
proxy: [deploy/README.md](deploy/README.md).

## One crate, and what is in it

`galata-vault` is the only published crate. What used to be ten crates are
its modules, each behind the feature that needs it, so a build gets the code
it asked for and no more.

| Module | Feature | Role |
|---|---|---|
| `proto` | always | formats, API types, descriptors, audit chain, signature verification |
| `keys` | `sdk` | key tree, owner, token and writer keys, bundles, name key |
| `seal` | `sdk` | age envelopes, signed records, rotation; the only value decryption |
| `client` | `sdk` | the client transport and request signing; no value decryption |
| the root | `sdk` | the token client, the owner API, `embedded` |
| `backend` | `storage` | SQLite storage and journal records |
| `server_core` | `server-core` | the server's rules, with no HTTP, async or decryption code |
| `server` | `server` | the HTTP API, an axum shell over the core |
| `cli` | `cli`, `ui` | `gv` and `gv ui`, and a library another binary can brand and extend |
| `enroll` | `cli` | the `gv-enroll v2` exchange between `gv enroll` and `gv-web` |
| `browser` | `ui`, `web` | the pages and assets `gv ui` and `gv-web` share |
| `web` | `web` | the hosted UI, `gv-web`: it links the SDK, so it can decrypt |
| `mcp` | `mcp` | the metadata-only MCP server |

The split is load-bearing, not cosmetic: `server` does not enable `sdk`, so a
server build links no value or name crypto at all, and the SDK's default
build links no database, HTTP server or async runtime.
[`scripts/check-linkage.sh`](scripts/check-linkage.sh) proves both from the
dependency graph, and checks that the serving modules name no client-side
crypto, the hosted UI or the enrolment exchange.

The four binaries live in unpublished crates that wrap those modules
(`crates/gv`, `crates/gv-server`, `crates/gv-mcp`, `crates/gv-web`), which
is how each keeps its own release target list. `gv-py` is the Python package (PyPI:
`galata-vault`); `gv-adversary` and `gv-conformance` are the malicious-server
harness and the conformance suite. [ARCHITECTURE.md](ARCHITECTURE.md) maps
it all.

## Documentation

| Document | What it answers |
|---|---|
| [docs/guide.md](docs/guide.md) | Concepts and the command line: the key tree, delegation and rekey, tokens and revocation, enrolment, config documents, durability |
| [docs/local-ui.md](docs/local-ui.md) | `gv ui`: what it does, what it refuses to do, and its threat model |
| [docs/hosted-ui.md](docs/hosted-ui.md) | `gv-web`: identity, keyrings, sealing, the step-up, project creation, enrolment and its wire format, threats and residual risks, a manual checklist |
| [deploy/README.md](deploy/README.md) | Running `gv-server`, alone, behind a proxy, or on a tailnet with `gv-web`; [deploy/apple-container/](deploy/apple-container/README.md) runs both in one container on a Mac |
| [docs/threat-model.md](docs/threat-model.md) | What each actor can and cannot do, and which test or guard backs each claim |
| [docs/spec/](docs/spec/README.md) | The protocol, with test vectors in `testdata/vectors/v1/` and a conformance suite |
| [ARCHITECTURE.md](ARCHITECTURE.md) | A map of the code and the rule that keeps decryption out of the server |
| [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md), [RELEASING.md](RELEASING.md) | Reporting a vulnerability, every change, and how a release is cut |

All of it is also on the documentation site,
<https://sercanatalik.github.io/galata-vault/>, built from this repository by
`.github/workflows/pages.yml`.

## Part of Galata

Galata is a Rust framework for low-latency algorithmic trading. It covers
multi-venue market data capture, signal generation, deterministic portfolio
risk controls, and agentic strategy execution driven by a fine-tuned decision
model that turns market signals into calibrated probabilities. galata-vault is
its single source of configuration and secrets.

```mermaid
flowchart LR
    VAULT["gv-server local<br/>loopback :8750<br/>ciphertext only"]
    CAP["galata-datawatch<br/>capture, one per venue"]
    NATS{{"NATS"}}
    TOWER["galata-tower"]
    VAULT -- "config document<br/>+ its venue's credentials" --> CAP
    VAULT -- "broker passwords" --> NATS
    VAULT -- "reader password" --> TOWER
```

- **One source, never two.** Capture fetches its configuration document from
  the vault once, at boot, and refuses to start if the vault is unreachable.
  There is no cached last-known-good copy to disagree with it.
- **Each service holds a token for its own secrets only.** A capture process
  can read its venue's credentials and nothing else. Credentials that must be
  cryptographically isolated from each other, such as two venues' keys, go in
  child vaults, since an allow-list is server policy rather than a second
  encryption boundary.
- **Local-first.** The reference deployment runs `gv-server local` on
  loopback, so the vault's availability is the machine's, not a network's.

Galata consumes this repository only as the published `galata-vault` crate,
never as a path or git dependency. How it is wired is described in
[galata-datawatch](https://github.com/sercanatalik/galata-datawatch#configuration-and-secrets).

## Roadmap

| Item | Status |
|---|---|
| One published crate in place of ten, with the server/SDK split enforced by features | done in 0.4.0 |
| Refuse at startup a database whose tables do not match its schema version | done in 0.5.0 |
| `gv-web`: the UI on a tailnet host, with a keyring per login, project creation in the browser, and `gv enroll` | done in 0.6.0 |
| Passkey (WebAuthn) unlock and step-up in `gv-web`, beside the passphrase | next |
| Deprecate the nine crates that 0.4.0 folded into `galata-vault` (still on crates.io at 0.2.0) | next |
| Homebrew tap for `gv`, `gv-server` and `gv-mcp` | planned; see [RELEASING.md](RELEASING.md) |
| **1.0**: an external security review published under `audit/` with every high-severity finding fixed, the wire and file formats declared frozen in [docs/spec/](docs/spec/README.md), and OpenSSF Best Practices "passing" | before 1.0 |

For Galata, the vault next holds the Robinhood venue credentials (a provider
RPC key for Robinhood Chain and an Ed25519 key for the Crypto Trading API),
each in its own child vault.

## Contributing and licence

`scripts/check-all.sh` runs everything CI runs. Contributions are accepted
under the Developer Certificate of Origin: see
[CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).

Licensed under the [MIT licence](LICENSE-MIT).
