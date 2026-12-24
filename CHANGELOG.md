# Changelog

Every change to galata-vault that a user would notice, newest first. The
format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the
project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html),
with the pre-1.0 rule that a `0.y` release may break the API and a `0.y.z`
release does not ([README.md](README.md)).

The wire and file formats are versioned separately from the crates, by their
own markers; [docs/spec/stability.md](docs/spec/stability.md) says what a
marker guarantees.

## [Unreleased]

## [0.8.0] - 2026-12-24

### Security

- **`serde_json` 1.0.157, `p521` 0.14.1 and `serde` 1.0.230.** `serde_json`
  before 1.0.157 could overflow the stack parsing untrusted input
  (RUSTSEC-2026-0650), skipped validation deserializing a `RawValue` from a
  map (RUSTSEC-2026-0649), and could produce a non-UTF-8 error message for a
  `bool` map key (RUSTSEC-2026-0659); gv-server and gv-web parse request
  bodies with it. `p521` 0.14.0 could leak a private key through its
  prehash signing APIs (RUSTSEC-2026-0662); it is linked only through
  `age`'s HPKE, which encrypts and never signs with it. The versions
  replaced were also yanked.

### Fixed

- **`rmcp` 3.17.0 (the MCP server).** `rmcp` was pinned to 3.12.1 but its
  macros crate was not, so a build without this lockfile took macros 3.17
  that name a function 3.12.1 lacks, and `gv-mcp` failed to compile.
- **A read token kept by a rotation keeps its allow-list.** Each generation
  indexes names with its own key, and the allow-list a token was minted with
  (`token mint --only`) was left indexed by the old one, so after `gv rotate`
  or `gv token revoke --rotate` a kept token listed `only ?` and could read
  nothing. The rotation now carries each kept token's list re-indexed for
  the new generation. A list naming a secret the vault does not hold cannot
  be carried: the rotation stops and names the token (revoke it and mint it
  again). The server refuses a rotation that leaves a token's list out, so a
  client before this release cannot rotate a vault holding such a token, nor
  can this client on a server before this release (#5).
  Tokens already left with `only ?` by an earlier rotation are refused by the
  same check: revoke and mint them again.

## [0.7.0] - 2026-12-05

### Added

- **Hybrid post-quantum encryption.** A vault's values, config documents,
  key bundles, children record and rekeyed child keys are now encrypted to
  ML-KEM-768 combined with X25519 (age's `mlkem768x25519` recipient), so
  ciphertext recorded today does not open when X25519 is broken. Every vault
  this release creates is hybrid, and `gv rotate` upgrades an existing one.
  `gv status` has an `encryption` line, `gv token ls` marks a token that is
  not ready for the upgrade with `no hybrid key`, and `gv-web` shows both.

  **What it does not cover.** Signatures are still Ed25519: descriptors,
  records, token records and request signatures. TLS to the server and the
  tailnet under the hosted UI are the deployment's. Ciphertext copied from
  the server or a backup before the upgrade stays readable to whoever
  breaks X25519; change the secrets that must outlive it.
  [docs/threat-model.md](docs/threat-model.md) has the rows.

  **What you need to do**, in this order
  ([docs/guide.md](docs/guide.md#upgrading-a-vault-to-hybrid-post-quantum-encryption)):

  1. Update the server.
  2. Update the clients, and start each application once: a token minted
     before this release registers its hybrid key the first time its holder
     opens the vault.
  3. `gv rotate` each environment. It stops, naming them, while any token
     has no hybrid key; `gv rotate --revoke-not-ready` revokes those in the
     rotation instead.

  **An upgraded vault cannot go back.** The server refuses a rotation to a
  classical generation after a hybrid one (`key_mismatch`), and so does a
  client that has seen the vault hybrid, even for a correctly signed
  descriptor. A client older than this release refuses a hybrid vault
  ("the descriptor version is malformed", code `binding_mismatch`), so
  update every client before rotating.

### Changed

- **`gv` creates only hybrid vaults**, and refuses to create one on a
  server that does not accept them (`unsupported_by_client`, "update the
  server"): `gv init`, `gv env add` and `gv rekey`. Existing classical
  vaults on such a server keep working, and rotate classically.
- **`gv rotate` takes `--revoke-not-ready`.** In the SDK the same decision
  is `owner::NotReady`, given to `Environment::rotate_plan`; `rotate` and
  `rotate_with` stop and name the tokens. `gv token revoke --rotate` does not wait for tokens
  that are not ready: it leaves the vault classical that time.
- **Enrolment is `gv-enroll v2`, and does not interoperate with v1.** The
  host's request key is hybrid, 1216 bytes, and the code a host shows is
  derived under a new prefix. `gv enroll` and `gv-web` must both be this
  release or later; a side on an older release is refused with a message
  naming the release.
- **Formats.** Three formats gain a version 2, the hybrid form, beside
  version 1, which is unchanged and stays in use for classical vaults: the
  generation descriptor (2557 bytes), the bundle and the children record.
  This release reads and writes descriptor 1 and 2, bundle 1 and 2, envelope
  1, children 1 and 2, audit row 1 and request signature 1; a vault's
  generation decides which, and the capabilities advertise `formats`
  descriptor 2, bundle 2, children 2. A value in a hybrid vault is still an
  age v1 file with envelope 1 inside, to an `mlkem768x25519` recipient.
  Four labels are new: `gv/v1/owner-kem`, `gv/v1/token-kem`,
  `gv/v1/token-kem-record` and `gv/v1/token-kem-proof`.
- **The API** gains `PUT /v1/tokens/self/kem`; `RegisterTokenRequest`,
  `TokenSummary` and `ResealedBundle` gain optional hybrid key fields,
  `TokenSelf` gains `kem_registered`, and `RotationRequest` an optional
  `children` ([docs/spec/http-api.md](docs/spec/http-api.md)).
- **The server's database moves to schema 3** (four new columns on
  `tokens`). An older server refuses a database this release has opened.
- **Quotas and the body limit allow for hybrid ciphertext.** Every stored
  version in a hybrid vault carries about 1.5 kB of seal, so the default
  `max_vault_bytes` is 16 MiB (it was 4 MiB), and the request body limit a
  server derives from its quotas is larger: it now fits the rotation that
  makes a full vault hybrid. A configuration that sets `max_vault_bytes`
  keeps its value and should raise it; one that sets `max_body_bytes` below
  the new derived limit is refused at start, with the figure to use.

## [0.6.2] - 2026-12-05

### Security

- **A server could have a rotation hand it the vault's keys.** At a rotation
  the owner reseals each surviving token's key bundle, and it sealed to the
  box key and for the scope in the token list the server returned. Nothing
  in that list was signed. A malicious server could name its own key for a
  `read` or `admin` token, or report a `meta` token as `admin`, and the
  owner's next rotation would seal the new generation's keys to it. Every
  release up to 0.6.1 is affected. The server could not do this on its own:
  it needed the owner to rotate.

  The owner now signs a record of each token's scope and box key when it
  mints the token (`gv/v1/token`, `docs/spec/signatures.md#4.1`). The server
  stores it and returns it with the token list, and the owner checks it
  before a rotation seals anything; a token whose entry does not match its
  record stops the rotation with `bad_signature`, and nothing is sent.

  **What you need to do.** Update the server first, then the clients: a
  0.6.2 client does not mint against a server that does not keep records.
  Tokens minted before 0.6.2 have no record and cannot be checked, so
  `gv rotate` refuses while any is left, naming them (`gv token ls` marks
  them `unsigned`). `gv rotate --revoke-unsigned` revokes them in the
  rotation, and you mint new ones; `gv rotate --trust-unsigned` keeps them on
  the server's word, once, and signs a record for each. Use the first unless
  you run the server yourself and have no reason to doubt it. If a server
  you did not control has seen a rotation of a vault with `read` or `admin`
  tokens, treat the secrets in that vault as possibly read and change them.

### Changed

- **`gv rotate` takes `--revoke-unsigned` and `--trust-unsigned`**, and
  reports which tokens it revoked or kept under them. In the SDK,
  `Environment::rotate_with` takes the same decision as `owner::Unsigned`;
  `rotate` refuses, and so does `seal::build_rotation`;
  `seal::build_rotation_with` takes the decision. Two server-side structs,
  `backend::NewToken` and `backend::TokenRow`, and `seal::Rotation` gain
  fields, which a caller that builds them by name has to fill in.
- **Formats.** No stored or signed format changes. The token record is a new
  signature under a new label; `RegisterTokenRequest`, `TokenSummary` and
  `ResealedBundle` gain an optional `record_sig`, and the capabilities
  advertise `formats.token_record` 1. This release reads and writes
  descriptor 1, bundle 1, envelope 1, children 1, audit row 1 and request
  signature 1, as 0.6.1 did. The server's database moves to schema 2 (one
  new column); a 0.6.1 server refuses a database that 0.6.2 has opened.

## [0.6.1] - 2026-12-04

### Security

- **`rmcp` 3.12.1 (the MCP server), which no longer needs `chrono`.**
  `chrono` was marked unmaintained (RUSTSEC-2026-0543) and was linked only
  through `rmcp`; it is out of the dependency tree, with `jiff` in its
  place.

## [0.6.0] - 2026-12-04

### Added

- **`gv-web`: the vault UI for one always-on host on a Tailscale network.**
  A new binary beside `gv-server`, serving the pages of `gv ui` behind
  `tailscale serve`. It admits only the Tailscale logins on a required
  allow-list. Owner keys are kept in one file encrypted under a passphrase
  (age, scrypt) and are in memory only while a browser session has it
  unsealed; it seals after 15 minutes idle, on lock, and on stop. Minting,
  revoking, rotating, deleting an environment and adding or removing a key
  each wait for the passphrase again, and perform the operation as the
  service holds it, whatever the confirming request carries. Keys are added
  by uploading a kit; a minted token is shown once in the browser; config
  documents can be viewed and edited; an activity log records who did what.
  `gv-web init` sets the first passphrase at the host's terminal, and
  `gv-web check` validates a configuration. `server_connect` lets it dial
  a vault server on the same host over loopback while kits keep the
  server's public name, and `deploy/apple-container/` runs both services in
  an Apple container on a Mac. See
  [docs/hosted-ui.md](docs/hosted-ui.md) and
  [deploy/README.md](deploy/README.md#on-a-tailnet).

- **`gv-web`: a keyring per Tailscale login.** Each login on `allow` has its
  own sealed key store, passphrase, owner state, wrong-passphrase count,
  applications and activity log, under `data_dir/users/`, and reaches no
  other login's. A login creates its keyring in the browser;
  `gv-web init --login <login>` does the same at the host's terminal.
  Refused identities are recorded in the host's own `refusals.log`. A data
  directory from before, with one keyring at its top, is refused until
  `gv-web adopt --login <login>` carries it over: nothing is re-encrypted
  and the same passphrase unseals it.
- **`gv-web`: create a project in the browser.** The project's key is
  generated on the host after a step-up; its recovery kit is handed to the
  browser once, as a download; and the vault is created and the key sealed
  only after the kit was downloaded and a second step-up confirms it is
  stored. An abandoned creation leaves nothing. Exporting a key or a kit of
  anything that exists, and rekey, are still not offered.
- **`gv enroll`, and an Apps page in `gv-web`.** An application host runs
  `gv enroll --at <address> --name <app> --out <file>` and shows a code; a
  person compares the code on the Apps page, chooses the environment, scope,
  names and lifetime, and approves behind a step-up. The token reaches the
  host encrypted to a key made there for that request and is written at
  mode 0600: it is shown in no page and printed nowhere. `--replace` asks
  for a replacement, and the old token is revoked without rotating once the
  new one is in place. `gv-web` serves enrolment on a listener of its own
  (`enroll_origin`, `enroll_listen`), off unless configured, so application
  hosts need no access to the UI. The Apps page lists each application's
  grant and its token's expiry.
- The owner API can hold an init apart from its `Owner`
  (`PendingInit::hold`, `Owner::finish_init`), for a caller that hands the
  recovery kit over in one request and hears it was stored in another.

### Changed

- **`gv-web init` takes `--login`**, and no longer sets a passphrase for the
  whole host.
- **"The server cannot decrypt" is now stated as a claim about `gv-server`.**
  It always was; `gv-web` makes the distinction matter. A host running
  `gv-web` can decrypt while it is unsealed, and so can root on that host.
  `gv-server` is unchanged, and `scripts/check-linkage.sh` now also fails if
  the server feature set links the page crates or a serving module names
  the hosted UI.
- `gv ui`'s page templates and assets moved to a module it shares with
  `gv-web`. Its pages render byte for byte as before, and its behaviour is
  unchanged.

### Security

- **`curve25519-dalek` 5.1.0 and `pin-project-lite` 0.2.19.** The first
  fixes RUSTSEC-2026-0620, wrong scalar multiplication in the AVX-512
  backend, for the copy `ed25519-dalek` uses; the second replaces a yanked
  release. A 4.1.3 copy remains, required by `crypto_box` 0.9 and by age's
  `x25519-dalek` 2, with no fixed 4.x release. It is ignored by name in
  `deny.toml`: in 4.1.3 that backend is compiled only by a nightly
  compiler, and the toolchain is pinned to a stable one.

## [0.5.1] - 2026-11-16

### Security

- **Dependencies with published advisories are updated.** `rustls` 0.23.46,
  `rustls-webpki` 0.103.17, `webpki-roots` and `webpki-root-certs` 1.0.12,
  `tokio` 1.54, `ctutils` 0.4.8, `rmcp` 3.10 (the MCP server; three
  advisories), and `rusqlite` 0.43 with the SQLite it bundles
  (`libsqlite3-sys` 0.40). `cargo deny check` had been failing on these
  since they were published. Five advisories remain and are ignored by name
  in `deny.toml`, each with why it cannot be fixed here: `crypto-bigint`
  0.5, reached only through age's P-256 recipients, which this crate never
  constructs; and four crates that are unmaintained rather than vulnerable
  (`basic-toml`, build-time only, and three merged into `zbus` 6, which the
  Linux keychain backend has not reached).

### Fixed

- **The Apple Silicon builds run again.** GitHub retired the `macos-14`
  runner that built the `aarch64-apple-darwin` binaries and wheel, so both
  jobs failed at once for 0.5.0. That release is on crates.io only: it has
  no GitHub release, no installers and no PyPI package. The builds now use
  `macos-15`, and the next release carries all three.

## [0.5.0] - 2026-11-16

### Security

- **`gv` acted as the owner when only `GV_TOKEN_FILE` was set.** The SDK has
  always opened a vault from `GV_TOKEN` or `GV_TOKEN_FILE`; the command line
  read only `GV_TOKEN`, ignored the file, and continued with the owner key
  without saying so. On a machine that holds an environment's owner key, a
  process started with `gv run` and a restricted token file was therefore
  given every secret of that environment rather than the names its token
  allows. Affected: anyone who set `GV_TOKEN_FILE` for `gv` on a machine that
  also holds the owner key. Not affected: the SDK, the Python package, and
  machines with no owner key (there `gv` failed for want of a project).
  Nothing was sent to or readable by the server. Fixed below; if a service
  was started this way, treat the environment's other secrets as read by it.

### Changed

- **`gv` honours `GV_TOKEN_FILE`, and a token that is set is used or
  refused.** The command line now applies the rule of `Vault::from_env`,
  through the same code: `GV_SERVER` with exactly one of `GV_TOKEN` and
  `GV_TOKEN_FILE`; the file mode 0600 or 0400, holding one token. A missing
  file, a wrong mode, a bad checksum, both variables set, or no server is an
  error naming the cause, never a fallback to the owner key. **Breaking:** a
  shell that exports `GV_TOKEN_FILE` now runs every `gv` command in token
  mode; owner-only commands say which variable to unset. The same holds
  under a branded prefix (`<PREFIX>TOKEN_FILE`).
- **A secret asked for by name and outside the token's allow-list is an
  error, not an omission.** `Vault::readable(Some(names))`, `gv run --only`
  and the Python package's `load_env(only=…)` returned the permitted names
  and silently left the rest out, so `gv run --only B -- cmd` with a token
  for `A` started `cmd` without `B` and exited 0. They now fail with
  `forbidden`, naming the secret, and deliver nothing. **Breaking** for a
  caller that relied on the omission. Without names, the result is still
  everything the token may read.

### Added

- `gv token mint --json` prints one object on stdout -- `token`, `id`,
  `scope`, `expires_at` (Unix seconds) and `only` (the allow-list, or
  `null`) -- so a script stores a token and records its id without matching
  text on two streams. The default output is unchanged.

### Fixed

- **A store refuses, at open, a database whose tables are not its version's
  shape.** A 0.4 `gv-server` started on a data directory written by a
  pre-release build at the same schema version, listened, and failed at the
  first write with `table vaults has no column named owner_bundle_sig`, which
  the client saw as an internal error. It now compares every table with what
  this build's migrations produce and exits at startup, naming the table, the
  column and the remedy.

## [0.4.0] - 2026-09-22

### Changed

- **Ten published crates became one.** `galata-vault` is now the only crate on
  crates.io; `galata_vault::proto`, `::keys`, `::seal`, `::client`,
  `::backend` (was `galata-vault-store`), `::server_core`, `::server`,
  `::cli` and `::mcp` are its modules, each behind the feature that needs it.
  Code that depended on `galata-vault` and used its re-exports is unaffected.
  Code that depended on one of the nine directly moves to the matching
  module: `galata_vault_proto::api::Scope` becomes
  `galata_vault::proto::api::Scope`, and so on. The nine names stay on
  crates.io at 0.2.0 and are not updated again.
- **The separation the crates enforced is now enforced by features, and
  checked.** `server` does not enable `sdk`, so a server build compiles no
  value- or name-crypto code and links none of those crates; the SDK's
  default build links no database, HTTP server or async runtime. The four
  linkage guards are replaced by one, `scripts/check-linkage.sh`, which
  reads the dependency graph per feature set *and* reads the source for a
  serving module that names `crate::keys`, `crate::seal` or `crate::client`
  -- the half the compiler used to do for free.
- **The binaries moved to unpublished crates** (`crates/gv`,
  `crates/gv-server`, `crates/gv-mcp`), thin wrappers that exist so each
  keeps its own release target list. `gv` is therefore no longer installable
  with `cargo install galata-vault-cli`: use the installer from a release,
  the Python package, or `cargo install --git`.
- Match arms that existed only because an enum was `#[non_exhaustive]` in
  another crate are gone; inside one crate the compiler proves them
  unreachable, and a new variant now fails the build at each site instead of
  falling into a fallback.

## [0.3.0] - 2026-09-21

### Changed

- **A release is now a tag, and nothing else.** `scripts/release.sh <version>`
  sets the version everywhere it is written down, dates the changelog entry,
  runs the gate, commits and tags; pushing that tag publishes the crates
  (`.github/workflows/crates.yml`, one `cargo publish --workspace`), the
  wheels and the binaries, in parallel, with nothing left to approve. Both
  uploads authenticate as their workflow through OIDC, so no publishing token
  is stored. release-plz and its release pull request are gone, along with
  the by-hand dependency order the ten crates used to be published in --
  cargo works that out itself. [`RELEASING.md`](RELEASING.md) is the whole
  procedure.

### Added

- `scripts/check-version.sh`, which fails the build when the workspace
  version, the versions its path dependencies carry and the newest changelog
  entry disagree -- or, in a release workflow, when they disagree with the
  tag that started it. The tree is no longer bumped ahead of a release: it
  carries the released version, and notes wait under `## [Unreleased]`.
- `scripts/trusted-publishers.sh`, which registers this repository as the
  trusted publisher of every published crate on crates.io in one pass,
  reading the crate list from the workspace.

## [0.2.0] - 2026-09-21

The `gv ui` screenshots in the README and `docs/local-ui.md`, a logo, and
package badges. Version bumped as a minor release at the maintainer's
request: the changes below are additive, so a 0.1.x would also have been
accurate.

### Added

- The audit chain records a token receiving the vault's token list, as
  `token_list` (code 13). The owner's own status reads are not recorded --
  an environment opens with one, and the chain would fill with them -- and a
  lesser scope reading status is not an attempt to list, so it is not a
  refusal either.

### Changed

- `scripts/check-packaging.sh verify` builds every published crate from its
  own `.crate` again. It was skipped for 0.1.0 because verification resolves
  each crate's siblings from a registry, and they were not published yet.
  It no longer passes `--offline`: a machine that has only built this
  workspace has never downloaded these crates, because the workspace uses
  path dependencies.

## [0.1.0] - 2026-09-21

The first release. Ten crates on crates.io, the `galata-vault` package on
PyPI, and `gv`, `gv-server` and `gv-mcp` binaries with installers and build
attestations on the GitHub release.

### Fixed

- **Rotation now reports a lost race as stale, not as a missing secret.**
  Two owners rotating at once: the loser could fail with `not_found`
  (`secret NAME has no version N`) instead of `stale_generation`. A rotation
  that lands re-indexes every record under the new generation's name key, so
  the loser's index — computed with the generation it opened — stops
  resolving partway through gathering. The retry loop could not recover,
  because it absorbed only a revision conflict. Gathering a record that
  vanishes now rebuilds, and the generation guard then reports it as stale.
  No data was at risk: the winner's chain was always intact and no
  acknowledged write was lost. The error was the bug.
- `scripts/conformance.sh` waited about 10 seconds for `gv-server local` and
  reported "the server did not start" when it was merely slow to first-exec
  after being relinked. The budget is now 60 seconds; a server that really
  fails still reports immediately, because the wait ends as soon as the
  process does.
- An absent token list no longer reads as an empty one. `VaultStatus.tokens`
  is optional to distinguish "you may not see this" from "there are none",
  and two callers flattened that away. One of them was the guard that
  refuses to mint while a token of a scope this client does not know exists
  — so it waved everything through in exactly the case it was written for.
- `galata_vault::mcp`'s stdio test gave `gv-mcp` 20 seconds to answer while
  `gv-mcp` itself allows 60 for the vault opens it does first, so a slow
  open failed the test rather than the code. It now waits for the readiness
  line before speaking the protocol.

### Added

- **An `admin` token can list and revoke tokens through `gv` and the SDK**, as
  the specification has always said it may (`docs/spec/http-api.md#2`). The
  server allowed it; only the command line refused, telling the holder that
  "a token cannot do it, whatever its scope". `gv token ls` and
  `gv token revoke` now accept one, `Vault::tokens()` and `Vault::revoke()`
  give the SDK the same view an owner gets, and revoking through a token
  raises the same forward-only warning, since a token cannot rotate.
  `gv token revoke --rotate` still needs the owner key, and says why.
- Continuous integration: `.github/workflows/ci.yml` runs
  `scripts/check-all.sh` on every pull request and push, `dco.yml` enforces
  the sign-off `CONTRIBUTING.md` requires, and `deny.yml` runs
  `cargo deny check` on pull requests and on a daily schedule.
- [`deploy/README.md`](deploy/README.md): running a server for machines
  other than your own, and what this build deliberately does not implement.
- This changelog, and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

[Unreleased]: https://github.com/sercanatalik/galata-vault/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/sercanatalik/galata-vault/releases/tag/v0.8.0
[0.7.0]: https://github.com/sercanatalik/galata-vault/releases/tag/v0.7.0
[0.6.2]: https://github.com/sercanatalik/galata-vault/releases/tag/v0.6.2
[0.6.1]: https://github.com/sercanatalik/galata-vault/releases/tag/v0.6.1
[0.6.0]: https://github.com/sercanatalik/galata-vault/releases/tag/v0.6.0
[0.5.1]: https://github.com/sercanatalik/galata-vault/releases/tag/v0.5.1
[0.5.0]: https://github.com/sercanatalik/galata-vault/releases/tag/v0.5.0
[0.4.0]: https://github.com/sercanatalik/galata-vault/releases/tag/v0.4.0
[0.3.0]: https://github.com/sercanatalik/galata-vault/releases/tag/v0.3.0
[0.2.0]: https://github.com/sercanatalik/galata-vault/releases/tag/v0.2.0
[0.1.0]: https://github.com/sercanatalik/galata-vault/releases/tag/v0.1.0
