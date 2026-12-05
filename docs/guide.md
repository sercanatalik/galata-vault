# Using galata-vault

A guide to the concepts behind `gv` and the SDK: the key tree, delegation,
tokens, config documents, durability, expiry, the local UI and the MCP
server. The [README](../README.md) is the short version;
[`docs/spec/`](spec/README.md) is the normative one, and
[`threat-model.md`](threat-model.md) says what each actor can and cannot do.

galata-vault has not been independently audited. Its formats may change
before 1.0. Use it at your own risk.

## Projects and environments are a key tree

A project is one random 256-bit key: the recovery kit holds it (`gvk1_…`).
Every environment key is derived from its parent's key with a one-way HKDF,
so `acme/prod` and `acme/dev` come from `acme`, and `acme/prod/eu` from
`acme/prod`. Paths are at most four lowercase segments.

- **Each node is one vault**, identified by a hash of its owner key. Nobody
  else can claim that id, even after the vault expires.
- **Rediscovery:** every vault holds an owner-only children record, sealed to
  the owner and signed by the owner; no token can read or write it. Any node
  key alone rediscovers its whole subtree: `gv recover acme-recovery.gvkit`
  on a new machine brings back every environment.
- **Typos are caught locally:** `--env acme/prdo` is refused with "did you
  mean acme/prod?", before any request is made.
- **Selection:**
  - `--env`, then `GV_ENV`, then a `.gv.toml` containing only `env = "…"`.
  - A repository file cannot point `gv` at another server. The server URL is
    pinned per project when you run `init`.

## Delegation, and ownership transfer

`gv key export acme/dev` writes a kit that makes its holder the **owner** of
`acme/dev` and everything below it. HKDF is one-way, so the holder has no
path to `acme/prod` or `acme`.

`gv rekey acme/dev` re-roots the subtree: `acme/dev` gets a fresh random key,
and it and every environment below it are re-created at new vault ids with
fresh keys and their data carried over. The old vaults are deleted last, and
every token for them dies with them; `gv` lists the tokens to re-mint. If you
hold the parent's key, the parent's children record is relinked to the new
key; if you don't, the subtree leaves your tree. Afterwards, nothing held
before (the old key, an ancestor's key, old tokens) can derive or read
anything in the subtree. This is how ownership moves without accounts.

The new kit is written before anything changes on the server, and the
re-root is resumable: `gv rekey --resume` finishes an interrupted run, and
`gv rekey --abort` removes new vaults that were never linked.

## No recovery, by design

There is no account, email or operator reset. If you lose every copy of a
project key, its secrets are gone. `gv init` will not finish until you
confirm the recovery kit is stored. Exported environment kits give partial
recovery of their own subtrees.

## Config documents

Besides secrets, a vault holds config documents. These are whole `toml`,
`json`, `yaml` or `text` files, versioned like secrets.

```sh
gv config set app --format toml --env acme/prod < app.toml
gv config get app --env acme/prod               # exactly the bytes written
gv token mint --scope config --env acme/prod    # reads configs, never a secret
```

- **Their own keys.** Each generation has a config keypair and a config
  writer key. A `config` token holds the config key and the name key, never
  the vault key, so it cannot decrypt a secret whatever it is given. A
  `config-write` token also holds the config writer key, and neither the
  vault key nor the secret writer key.
- **Checked before they are sent.**
  - Every body must be UTF-8, and a `toml` or `json` body must parse.
  - A body is refused if it holds a credential literal: a valid `gvt1_`
    token or `gvk1_` key, a PEM private key,
    or `0x` followed by 64 hex digits. The error names the line, since every
    config reader could read the literal. `--allow-literals` overrides this
    for one write.
- **Edits don't cross.** A write can name the version it read. A stale edit
  then fails, naming both versions, and overwrites nothing.

## Tokens, and what revocation means

| Scope | Can | Holds |
|---|---|---|
| `meta` | list names, history, audit, status | the name key |
| `append` | list, create and update secrets and configs; never read | the name key and both writer keys |
| `read` | list and read secrets and configs (optionally only listed secret names) | the vault key and the config key; no writer key |
| `admin` | read and write secrets and configs, list tokens, revoke without rotating | every key of the generation |
| `config` | list, history, audit, status, and read configs | the config key, never the vault key |
| `config-write` | as `config`, and create, update and delete configs; never a secret | the config key and the config writer key |

**Minting, rotation, rekey and deleting an environment need the owner key.**
Bundles and descriptors are owner-signed, so no token, whatever its scope,
can produce them.

**Token mode on the command line.** `gv` acts as a token, and never as the
owner, when `GV_SERVER` is set with exactly one of `GV_TOKEN` (the token) or
`GV_TOKEN_FILE` (a file holding it). The rules are the SDK's
`Vault::from_env`: the file must be mode 0600 or 0400 and hold one token and
nothing else, and setting both variables is refused. An empty variable counts
as unset.

```sh
GV_SERVER=http://127.0.0.1:8750 GV_TOKEN_FILE=/run/secrets/app.gvt \
  gv run --only DATABASE_URL -- ./app
```

- **A token that is set and cannot be used is refused.** A missing file, a
  wrong mode, a bad checksum: `gv` says which and exits. It does not fall
  back to an owner key the machine happens to hold, because a caller that
  named a token has said which authority it meant.
- **A name asked for is a name delivered, or nothing is.** `gv run --only`
  fails, naming the secret, when a name does not exist or is outside the
  token's allow-list, and the command is not started.
- Token mode acts on the token's own vault, so it takes no `--env`, and
  owner-only commands name the variable to unset.

**Minting for a script.** `gv token mint --json` prints one JSON object on
stdout and nothing else:

```sh
gv token mint --scope read --only DATABASE_URL --ttl 365d --json --env acme/prod
# {"token":"gvt1_…","id":"<32 hex>","scope":"read","expires_at":1811462400,"only":["DATABASE_URL"]}
```

`id` is what `gv token revoke` takes, `expires_at` is Unix seconds, and
`only` is `null` for a token with no allow-list. Without `--json` the token
alone is printed, as before.

**Enrolling a host: `gv enroll`.** With a hosted UI
([below](#a-hosted-ui-gv-web)) a host can ask for its own token, and a
person approves it in a browser, so the token is never printed, pasted or
copied between machines:

```sh
# On the application host. No token, no owner key, no GV_SERVER needed.
gv enroll --at https://vault.example-tailnet.ts.net:8444 \
          --name datawatch --out /etc/datawatch/vault.gvt
# gv: asked … for a token for datawatch
# gv:     code  KWKW-QH1M
```

Open the Apps page of the hosted UI, check that the request shows the same
code, choose the environment, the scope, any names it is limited to and its
lifetime, and approve with your passphrase. The host then prints the vault
server's address and the expiry, and the file holds the token at mode 0600:

```sh
GV_SERVER=https://vault.example-tailnet.ts.net GV_TOKEN_FILE=/etc/datawatch/vault.gvt \
    gv run -- ./datawatch
```

- The token travels encrypted to a key the host made for that one request.
  Nobody else, the hosted UI's pages included, can read it.
- An existing `--out` is refused unless you pass `--replace`, which asks for
  a replacement of the token in the file. The file changes only once the new
  token is written; the old token is then revoked, without rotating.
- It exits non-zero, having written nothing, when the request is dismissed,
  lapses unanswered after ten minutes, or the hosted UI restarts meanwhile.
- A `http://` address is refused unless it is loopback.

The Apps page lists what each host was granted and when its token expires
(`ok`, `WARN` under 30 days, `EXPIRED`). Renewal is the same command with
`--replace`: every token is approved by a person, because minting needs the
owner's key.

**Revocation is forward-only.** Revoking a token stops it at the server. A
holder may already have unwrapped the keys its scope holds, and with a copied
key can decrypt any ciphertext it already copied, or sign a write the server
would refuse only by policy. `gv token revoke <id> --rotate` (owner-only)
moves the whole vault to a new generation in one atomic step: fresh keys,
every retained version re-encrypted and re-signed, a new descriptor linked to
the old one. After that, the old keys open and sign nothing that is stored,
including values written later. Change any secret you believe was actually
read.

**A rotation seals only to keys the owner signed for.** When a token is
minted, the owner signs a record of its scope and of the key its bundle is
sealed to, and the server keeps it. At a rotation the owner checks every
surviving token against its record before resealing anything: a server that
changed a token's key or scope is refused, and nothing is sent. Tokens minted
before 0.6.2 have no record (`gv token ls` marks them `unsigned`), and stop a
rotation until you say what becomes of them:

```sh
gv rotate --revoke-unsigned   # revoke them in the rotation; mint new ones
gv rotate --trust-unsigned    # keep them, on the server's word, this once
```

`--revoke-unsigned` is the safe answer and the right one whenever you do not
run the server yourself. `--trust-unsigned` accepts the server's entry for
each such token as it stands and signs a record for it, so it cannot be
changed afterwards; if the server had already changed it, or the entry is
one the server made up, that rotation gives the server the new keys. Compare
the list with the tokens you know you minted before you use it. Either way, every token is signed from then
on. Minting needs a server of 0.6.2 or later, which is what keeps the record.

### Upgrading a vault to hybrid post-quantum encryption

A vault is either classical, encrypted to X25519, or **hybrid**, encrypted
to ML-KEM-768 combined with X25519. A hybrid vault's stored ciphertext does
not open for someone who records it now and breaks X25519 later. Every vault
this release creates is hybrid. A vault created earlier is upgraded by a
rotation, in this order:

1. **Update the server.** A server that predates hybrid vaults refuses
   them, and `gv rotate` against it leaves the vault as it was and says so.
   `gv init` and `gv env add` refuse to create a vault there at all.
2. **Update every client, and start each application once.** A token's
   bundle in a hybrid vault is sealed to a hybrid key derived from the
   token it already holds; the token string does not change. A token minted
   by this release has that key on record from the start. A token minted
   earlier registers it the first time its holder opens the vault with an
   updated `gv`, SDK or Python package, with a proof only that holder can
   make.
3. **See who is not ready.** `gv token ls` marks a token whose holder has
   not registered with `no hybrid key`, and `gv status` counts them:

   ```text
   encryption   X25519 (not post-quantum; `gv rotate` upgrades it)
   tokens       3 (1 with no hybrid key yet; see `gv token ls`)
   ```

4. **Rotate.**

   ```sh
   gv rotate                      # upgrades, or stops and names the tokens that are not ready
   gv rotate --revoke-not-ready   # upgrades, revoking those tokens; mint new ones afterwards
   ```

   `gv rotate` seals the new generation only to hybrid keys it has checked,
   so one token that has not registered stops it, with nothing sent. Start
   that application on the updated release and rotate again, or leave it
   behind with `--revoke-not-ready`. The flags for unsigned tokens above
   apply as before. `gv token revoke <id> --rotate` does not wait: if a
   surviving token is not ready, that rotation keeps the vault classical,
   and a later `gv rotate` upgrades it.

Afterwards `gv status` reads

```text
encryption   hybrid post-quantum (ML-KEM-768 with X25519)
```

and three things are worth knowing:

- **It covers what is encrypted from now on.** The rotation re-encrypted
  everything the server holds, the children record and any rekeyed child's
  key included. It cannot reach a copy of the old ciphertext that someone
  already took from the server or from a backup; `gv rotate` says so when
  it upgrades. Change the secrets that have to outlive X25519.
- **It does not go back.** A hybrid vault's next generation is always
  hybrid; the server refuses a rotation that would return it to X25519
  alone, and so does every client that has seen it hybrid.
- **Older clients stop.** A `gv`, SDK or Python package from before this
  release cannot read a hybrid vault's descriptor and refuses the vault:
  `integrity check failed: the descriptor version is malformed` (the SDK's
  code is `binding_mismatch`; the specification's name for it is
  `unknown_version`). That is why step 2 comes before step 4.

Each environment is its own vault and is rotated on its own: run `gv rotate`
for each, parents included, since a parent's children record holds the keys
of rekeyed children. Signatures stay Ed25519, and the connection to the
server is your deployment's TLS; the
[threat model](threat-model.md) lists what a hybrid vault does not cover.

Tokens are checksummed (`gvt1_…`, 92 characters after the prefix, carrying
the vault id), so a mistyped token is rejected before it reaches the server.
Whoever holds a leaked token can revoke it without ever sending it:
`gv token report` reads it from a file or stdin and sends a signature made
with the token's own request-signing key.

## Durability and the loss window

- The database is SQLite in WAL mode, in the data directory.
- **Revocations, rotations and vault deletions are journaled** (a rekey is
  durable through the deletions of the vaults it retires). Each is written to
  the journal before it is acknowledged. If the journal cannot be written,
  these operations return 503 (`unavailable`) and change nothing; ordinary
  writes carry on. Before a server serves anything, and before an embedded
  application's first request, the journal is replayed, so an older copy of
  the database cannot bring back a revoked token, undo a rotation, or revive
  a deleted vault.
- **On one machine** (local mode, a self-hosted server, the embedded
  backend) the journal is a directory beside the database, on the same disk.
  It protects against an older copy of the database, not against losing the
  disk: the data directory is the only copy, so back it up
  ([deploy/README.md](../deploy/README.md)).
- **Ordinary writes** (setting a secret) are acknowledged once committed. A
  write that was lost is simply absent: the version history shows what
  survived.

## Expiry

**No vault expires for inactivity.** No server in this repository deletes a
vault because nothing touched it: responses carry no `X-GV-Expires-At`,
status shows no expiry, the capabilities report `idle_expiry_days: null`, and
`gv` sends no keep-alive requests.

The protocol still allows a server to expire idle vaults
([spec/hosted.md](spec/hosted.md)), so `gv` keeps handling one that does.
When a server announces expiry, in its capabilities or its responses:
- Every response carries `X-GV-Expires-At`, and `gv` warns you, naming the
  environment, when that is less than 14 days away.
- While you use any environment, `gv` touches its ancestors at most once a
  day, so a project root outlives environments you use daily.
- `gv env repair <path>` re-creates an expired vault at its same id and
  relists its children. The expired vault's secrets are not recoverable.

## Residual metadata

End-to-end encryption hides contents, not everything. The server, or anyone
with its data, can see:
- how many vaults exist, and each one's size, number of names and versions,
  and write and read times;
- how many config documents each vault holds, with each one's ciphertext
  size and number of versions (configs and secrets are stored apart, so they
  can be told apart);
- token ids, scopes and expiry times, and which token touched which record
  index and version (the audit chain);
- secret- and config-name indexes, which are stable within a generation, so
  repeated access to "the same secret" is visible, though not which secret it
  is.

It can also infer some things:
- **Timing links a project's vaults.** Environments created seconds apart
  from one address are probably one project. Nothing on the server records
  the tree, but timing can suggest it.
- Client IP addresses are not written to the database, logs or metrics; a
  test enforces this. Your TLS terminator's logs are your own to manage.

## Abuse controls

Quotas keep every vault small, in every build:
- secrets: 200 names, 16 KiB per value, 20 versions per name;
- configs: 64 documents, 256 KiB each, 20 versions each;
- 16 MiB per vault across secrets and configs, and 128 tokens.

The byte quotas count ciphertext. In a hybrid vault every stored version
carries about 1.5 kB of seal, whatever the size of its value, so a server
whose configuration sets `max_vault_bytes` to the earlier default of 4 MiB
should raise it before its vaults are rotated to hybrid: the rotation
itself is never refused for size, but a vault left over its quota takes no
new write until old versions are pruned.

Every quota is configurable. Nothing the server returns is renderable in a
browser. There is no proof of work, there are no rate limits and nothing
expires: a server that strangers can reach belongs behind a proxy that
limits requests. A configuration asking for any of those is refused at
startup, naming the setting, rather than started without it.

## A local UI: `gv ui`

`gv ui` serves the vault to your browser from the `gv` process itself, on
`127.0.0.1` at a port the OS picks. It prints a one-time link and opens it.
The vault server does not change: it still serves no HTML and cannot
decrypt.

- **Keys stay in `gv`.**
  - The page gets names and metadata, and a value only when you reveal it.
  - A revealed value hides again after 10 seconds.
  - The page never gets a key, a bundle or a token.
- **Copying doesn't show the value.** Copy sends the value from `gv` straight
  to the clipboard (`pbcopy`, or `wl-copy`, `xclip` or `xsel`). It is cleared
  after 30 seconds, unless you have copied something else since.
- **The terminal decides.**
  - Minting a token, revoking one, rotating a vault and deleting an
    environment all wait for `y` in the terminal running `gv ui`. The
    terminal shows the same 4-digit code as the page.
  - Revoking a token that holds a key rotates the vault in the same step, as
    the owner.
  - The terminal lists every reveal, copy and write as it happens.
- **Sessions are short.**
  - A link works once, and lapses after 60 seconds if unused.
  - A session ends after 15 minutes idle, when you press `lock`, or when
    Enter prints a new link.
  - Ctrl-C locks and quits.
  - Opening the browser passes the link as an argument to `open` or
    `xdg-open`; `--no-open` avoids that.
- **What it cannot protect:**
  - A browser extension with access to local pages can read whatever the page
    shows. Use a browser profile without extensions if that matters to you.
  - Clipboard managers may keep a history of what you copy.
- **Key custody stays in the CLI.** `gv init`, `gv recover`, `gv key` and
  `gv rekey` are not available in the UI.

The UI's threat model and manual checklist are in
[docs/local-ui.md](local-ui.md).

## A hosted UI: `gv-web`

`gv-web` serves the same pages from one always-on host on a Tailscale
network, so you can reach the vault from any of your devices. It is a
separate binary, and it changes what the host is trusted with: read
[docs/hosted-ui.md](hosted-ui.md) before running it.

- **Two gates.** Only the Tailscale logins you list may open it, and then
  only that login's passphrase unseals it. If you sign in to your tailnet
  with Google, that login is your Google identity; `gv-web` runs no sign-in
  of its own.
- **A keyring per login.** Each login creates its own in the browser, under
  its own passphrase, and reaches no other login's keys, applications or
  activity.
- **Keys are sealed at rest.** They sit in one file per login encrypted
  under its passphrase, and are in memory only while that login has it
  unsealed. It seals after 15 minutes idle, when you press `lock`, and
  whenever the service stops.
- **The passphrase decides.** Minting a token, revoking one, rotating a
  vault, deleting an environment and adding or removing a key each ask for
  it again, and show what will be done first.
- **Reveal and copy both reach the page.** The host has no clipboard that is
  yours, so copy goes through your browser. A minted token is shown once,
  to copy or download.
- **Keys arrive as kits.** Upload a delegation kit for the subtree the host
  needs (`gv key export <path>`), not the project's recovery kit: what the
  host holds is what a compromise of it costs.
- **What it cannot protect:** while it is unsealed, root on the host can read
  the keys. The vault server still cannot decrypt.
- **You can create a project there.** Its recovery kit is handed to your
  browser once, before the project exists; store it, then confirm.
- **Hosts enrol for their tokens** with `gv enroll` (above), approved on the
  Apps page. The host's request key is hybrid post-quantum, and `gv enroll`
  and `gv-web` must be of the same enrolment version: releases from 0.7.0
  speak `gv-enroll v2` and refuse an older side, naming the release.
- **It shows which kind a vault is.** An environment's header reads
  `hybrid post-quantum` or `X25519, not post-quantum`, and a token whose
  holder has not registered a hybrid key is marked `no hybrid key`.
- **Exporting a key or a kit, and rekey, stay in the CLI**, as with `gv ui`.

Setting it up is in [deploy/README.md](../deploy/README.md#on-a-tailnet).

## For AI agents: metadata only

`gv mcp setup acme` mints one `meta` token per environment. `gv mcp` then
runs a local stdio MCP server with four tools: `list_secrets`, `diff_envs`,
`audit` and `status`.
- It cannot return or write a value. Its tokens carry no vault key and no
  writer key, and the binary links no value decryption; a CI guard checks
  both.
- It verifies what it reports: the descriptor from the pinned vault id, the
  record signatures behind every listed name, and the audit chain.
- `diff_envs` compares environments on your machine, from independent
  requests, so the server never learns they are related.
