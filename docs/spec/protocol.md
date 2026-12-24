# Protocol flows

Status: **draft** (docs/spec/README.md#1).

How clients and a server use the formats of the other documents: creating a
vault, minting and registering tokens, opening, reading, writing, listing,
rotating, rekeying, rediscovering and revoking. Endpoints and status codes
are in http-api.md; bytes in formats.md, keys.md and records.md; signatures
in signatures.md.

<a id="1"></a>
## 1. Roles and client state

- **Owner:** whoever holds a node key (keys.md#4). It derives the node's
  owner keys and vault id (keys.md#5), and holds every key of every
  generation through its owner bundle.
- **Token holder:** whoever holds a `gvt1_` token string (formats.md#2.4).
  The string names the token id, the vault id and the token secret; the
  holder derives `token_auth`, `token_box` and `token_kem` (keys.md#6). Its scope decides
  which keys its bundle holds (records.md#2.2).
- **Server:** stores ciphertext, signatures and public keys, enforces
  scopes, preconditions and quotas, and computes the audit chain. It holds no
  key that opens anything it stores, and is not trusted with anything a
  client can verify.

A client MAY keep state between sessions, and a client that does detects
more (§12): for each vault, the descriptor generation, hash and version it
verified, the latest version of each record it read, and the last audit head it
verified. The SDKs let the caller supply and receive these pins.

<a id="2"></a>
## 2. Vault creation

1. The owner derives the node's owner keys and vault id (keys.md#5).
2. It fetches the server's capabilities once per API handle
   (http-api.md#6) and MUST refuse, sending nothing authenticated, a server
   whose `protocols` does not list `"1"` (`unsupported_protocol`).
3. If the capabilities set `proof_of_work`, or the server answered 404
   (older than the document), it obtains and solves a challenge
   (hosted.md#2); otherwise it sends none.
4. A new vault is hybrid. If the capabilities do not advertise the hybrid
   formats (`formats.descriptor`, `formats.bundle` and `formats.children`
   all at least 2, http-api.md#6), the client MUST refuse to create the
   vault, sending nothing (`unsupported_by_client`): a vault created
   classical there would hold ciphertext a later quantum computer opens,
   with nothing saying so. A vault that already exists at the id is not
   being created, and is reported as existing.
5. It generates generation 1's five keys, the two encryption keys hybrid
   (keys.md#7), a version 2 descriptor for generation 1 with a zero
   `prev_hash` (records.md#1), signs it, and seals its own bundle to its
   `owner_kem` key and signs it (records.md#2).
6. It sends `POST /v1/vaults` with the vault id, both owner public keys, the
   signed descriptor, the owner bundle and any solved challenge, signed as
   the owner (signatures.md#2).

The server checks, in order: the admission (a solved, unspent, unexpired
challenge when it asks for proof of work); that the vault id is the hash of
the owner signing key (`vault_id_mismatch`); that the request is signed by
that key for that vault (the uniform 401); that the descriptor verifies for
the vault and is generation 1 with a zero previous hash; that the owner
bundle is owner-signed for generation 1; that, under a version 2
descriptor, the owner bundle is an age file (`invalid_request`,
records.md#2.3); then it spends the challenge and the nonce and stores the
vault. A vault id that exists is `conflict`. A server accepts a version 1
descriptor at creation as before: which kind to create is the client's rule.

7. The owner then writes an empty children record at version 1
   (records.md#5), under `If-None-Match: *`, of the format version its vault
   calls for (2 in a hybrid vault).

Nobody else can create a vault at this id, even after it expires, because
the id is the hash of the owner's signing key. Conformance: the
"capabilities", "vault lifecycle" and "a hybrid vault is created" cases
(README.md#6).

<a id="3"></a>
## 3. Minting a token

1. The owner generates a random 16-byte token id and a random 32-byte token
   secret, and derives `token_auth`, `token_box` and `token_kem`
   (keys.md#6).
2. It seals the bundle of the scope's kind (records.md#2.2) and signs it for
   this vault, token id, scope and the current generation (records.md#2.4):
   to the token's `token_box` public key in a classical vault, to its
   `token_kem` public key in a hybrid one (records.md#2.3).
3. It signs the token's record: its scope and its `token_box` public key
   (signatures.md#4.1).
4. In a hybrid vault, and in a classical vault on a server that advertises
   the hybrid formats, it also signs the token's hybrid key record: its
   scope and its `token_kem` public key (signatures.md#4.2). A token minted
   this way in a classical vault follows the vault when it becomes hybrid
   without its holder registering anything (§8.1).
5. It sends `POST /v1/tokens`, owner-signed, with the token id, both public
   keys, the scope, the TTL, an optional allow-list, the generation, the
   signed bundle, the record, and `kem_pub` with `kem_record_sig` when step
   4 applies.
6. It shows the `gvt1_` string once.

A client MUST NOT mint against a server whose capabilities do not advertise
`token_record` (http-api.md#6): the record would be lost, and the token
could not be checked at the next rotation.

The server MUST refuse a registration not signed by the owner (`forbidden`
for a token), a bundle whose owner signature does not verify for this token,
scope and generation (`bad_signature`), a record whose owner signature does
not verify for this token, scope and box key (`bad_signature`), a hybrid
key sent without its record or a record without its key (`invalid_request`),
a hybrid key record whose owner signature does not verify for this token,
scope and hybrid key (`bad_signature`), in a hybrid vault a registration
with no hybrid key or with a bundle that is not an age file
(`invalid_request`), a generation that is not current
(`stale_generation`), an allow-list on any scope but `read`
(`invalid_request`), and a TTL above the scope's maximum (`ttl_too_long`). A
TTL of 0 takes the scope's default. Defaults and maximums:

| Scope | Default TTL | Maximum TTL |
|---|---|---|
| `admin` | 1 day | 30 days |
| every other scope | 90 days | 365 days |

The server stores the token id, scope, expiry, allow-list, both public keys,
the signed bundle, the record and, when sent, the hybrid key with its
record. It never receives the token secret, and nothing it stores derives
`token_box` or `token_kem`. A request body naming a scope the server does
not know is refused (`invalid_request`, http-api.md#7).

<a id="4"></a>
## 4. Opening a vault

<a id="4.1"></a>
### 4.1 As the owner

1. Capabilities, as in §2 step 2.
2. `GET /v1/vault`, owner-signed. The status MUST name the derived vault id,
   the owner's own signing and box public keys (`key_mismatch`).
3. The descriptor MUST verify from the derived vault id (records.md#1.4),
   and name the generation the status reports. Its version says whether the
   generation is classical or hybrid, and so which of the owner's keys opens
   the bundle and the children record.
4. The owner bundle MUST open (records.md#2.5) and hold exactly the
   descriptor's keys.
5. The client applies its pins (§12).

<a id="4.2"></a>
### 4.2 As a token holder

1. The token string MUST parse, checksum first (formats.md#2.5), before any
   request.
2. Capabilities, as in §2 step 2.
3. `GET /v1/tokens/self`, token-signed. The answer MUST name this token and
   the vault id in the token string (`key_mismatch`).
4. A scope the client does not know means it cannot check the bundle's kind:
   it MUST refuse with `unsupported_by_client` (http-api.md#7).
5. The verification chain: the pinned vault id (from the token string) → the
   owner signing key, which MUST hash to it → the descriptor, which MUST
   verify (records.md#1.4) → the bundle, which MUST open for this token,
   scope and generation with the token's key of the descriptor's kind
   (records.md#2.5) → the keys, which MUST be the descriptor's.
6. The client applies its pins (§12).

Only after these steps may a client encrypt, verify or decrypt anything for
the vault.

<a id="4.3"></a>
### 4.3 Registering a hybrid key

A token minted before hybrid vaults has no hybrid key on record, and the
rotation that makes its vault hybrid has nothing to seal its bundle to
(§8.1). Its holder supplies one when it opens the vault:

1. After §4.2, if the vault is classical, the answer's `kem_registered` is
   false and the server advertises the hybrid formats, the client derives
   `token_kem` (keys.md#6) and computes the proof for its public key with
   the keys of the bundle it just opened (keys.md#6.1).
2. It sends `PUT /v1/tokens/self/kem`, token-signed, with `kem_pub` and the
   proof.

This is best effort: the vault is open either way, and a failure is not
reported to the caller. A token that never registers is named by the
owner's rotation (§8.1).

The server MUST refuse a registration by the owner (`invalid_request`: the
owner derives its own hybrid key), and a proof whose generation is not the
vault's current one (409 `stale_generation`). It accepts a registration
**once**: a token for which the owner has signed a hybrid key record, or
which has a hybrid key on record with a proof for the current generation,
cannot replace its key (409 `conflict`). A proof for an earlier generation
no longer counts: the owner can only check a proof against the generation
it rotates from (keys.md#6.1), so after any rotation that did not give the
token a record, `kem_registered` reads false again, the holder's next open
registers again, and the server accepts it. The server cannot check the
proof and does not try; it stores the key and the proof and returns both
with the token list for the owner to check. Conformance: "a token registers
its hybrid key once" (README.md#6).

<a id="5"></a>
## 5. Reading

1. The client computes the record's index (keys.md#8.1) and fetches
   `GET /v1/{secrets|configs}/{index}` (the latest version) or
   `…/{index}/versions/{version}`.
2. The served record MUST name the requested index, and, for a specific
   version, that version.
3. Its signature MUST verify against the descriptor's writer key for its
   kind (records.md#4), before any pin moves.
4. For the latest version, a version lower than the one the client last saw
   is a rollback (§12).
5. The client decrypts the name and checks it against the index
   (keys.md#8.3), then decrypts the value and checks every binding
   (records.md#3.3).

The server refuses a read by a scope that may not read the kind
(`forbidden`), and a `read` token's read of a secret outside its allow-list
(`forbidden`); both refusals are audited. A latest version that is a
tombstone is answered 404 `not_found`, with the tombstone's version as the
`ETag`. Every value read is audited with its version and ciphertext hash
(audit.md#1). The conformance case "server-side scope policy" (README.md#6)
checks the scope refusals.

<a id="6"></a>
## 6. Writing and deleting

Every write names the version it creates, and carries a precondition that
the request signature covers (signatures.md#2.1):

| Precondition | When | Signed version |
|---|---|---|
| `If-None-Match: *` | the name has never existed | 1 |
| `If-None-Match: *` | the latest version is a tombstone (a revival) | the tombstone's version + 1 |
| `If-Match: v` | the latest version is the live version `v` | `v + 1` |

- A write sends `PUT /v1/{secrets|configs}/{index}` with the name
  ciphertext, the age ciphertext, the generation, the version, the write time
  and the writer signature (records.md#4).
- A deletion sends `DELETE /v1/{secrets|configs}/{index}` with `If-Match: v`
  and a body carrying a signed tombstone for version `v + 1`.

The server MUST refuse, and store nothing for: a write without a
precondition (428 `precondition_required`); both preconditions, or
`If-None-Match` other than `*`, or a delete under `If-None-Match`
(`invalid_request`); a failed precondition (412 `precondition_failed`); a
signed version other than the one it would assign (409 `version_mismatch`);
a generation other than the current one (409 `stale_generation`); a value
that is not age v1 (`not_age_ciphertext`); a record whose signature does not
verify against the current descriptor (`bad_signature`); and a write over a
quota (`value_too_large`, `name_quota_exceeded`, `vault_quota_exceeded`,
`config_too_large`, `config_quota_exceeded`). Refused authenticated writes
are audited as `refused`. A successful write answers with the new version,
also as the `ETag`. A client whose write fails its precondition MUST NOT
retry it blindly: another writer won, and nothing was overwritten.
Conformance: "a write without a precondition is 428", "failed preconditions
are 412" and "a signed version other than the assigned one" (README.md#6);
`testdata/vectors/v1/signatures.json` covers the signed preconditions.

<a id="7"></a>
## 7. Listing and history

- `GET /v1/{secrets|configs}?limit=<n>&after=<index>` lists the latest
  version of each name, ordered by index, at most 500 per page (100 by
  default). A page is full when it holds `limit` items, and then carries
  `next_cursor`, the last index, to pass as `after`. Each item carries the
  name index, name ciphertext, version, write time, ciphertext size,
  tombstone flag, generation, `value_ct_hash` and signature. Every scope may
  list.
- `GET /v1/{secrets|configs}/{index}/versions` lists every retained
  version's metadata, oldest first, with both ciphertext hashes and the
  signature. The server retains the most recent versions of each name up to
  the quota (`max_versions`, `max_config_versions`), pruning the oldest in
  the same transaction as a write.

A client verifies each listed signature from the hashes (records.md#4),
without decrypting, and decrypts each name and checks it against its index
(keys.md#8.3). Conformance: "history and tombstones" and "listing and
pagination" (README.md#6).

<a id="8"></a>
## 8. Rotation

A rotation moves a vault to a new generation in one atomic, owner-only
batch. It is the only way to cut off a revoked holder's copies of the keys.

1. The owner reads the vault's status (the token list included) and every
   retained version of both kinds. The status's generation MUST be the one
   the handle verified.
2. Before building anything, it MUST refuse with `unsupported_by_client` if
   any surviving token has a scope the client does not know: it cannot
   reseal that token's bundle correctly (http-api.md#7).
3. It checks every surviving token's record (signatures.md#4.1) against
   the scope and box key the token list names, with its own signing key. The
   list is the server's: a bundle sealed to a key or for a scope the owner
   did not sign for would hand the server the new generation. A record that
   does not verify MUST stop the rotation (`bad_signature`), with nothing
   sent. A token with no record cannot be checked, and one whose record was
   left out looks the same, so the client MUST refuse to reseal it unless
   the owner explicitly chooses, for this rotation, to revoke every such
   token in the batch, or to accept the list's entry for it once. In the
   second case the owner signs a record for the entry as listed and sends it
   with the token's resealed bundle, so that the entry cannot change later.
4. It generates the next generation's keys and a descriptor linked to the
   current one (records.md#1.3), signed by the owner.
5. It verifies every retained version against the current descriptor (a
   forged record is refused, not re-signed), decrypts it, re-encrypts it to
   the new keys and re-signs it with the new writer key, keeping its version
   number and write time; tombstones stay tombstones.
6. It seals and signs a new owner bundle, and a new bundle of the right kind
   for every surviving token, for the new generation.
7. It re-indexes every surviving read token's allow-list: a list holds name
   indexes (`NameHmac`), each generation's name key gives the same name
   another index, and step 5 yields each retained secret's old and new
   index. A list entry that is no retained secret's old index cannot be
   carried, and the client MUST stop the rotation and name the token, with
   nothing sent; the owner revokes it and mints it again. Carried, the list
   holds each new index once.
8. It sends `POST /v1/vault/rotations` with the generation and revision the
   batch was built from, the descriptor, the owner bundle, every rotated
   secret and config version, every resealed bundle with its token's
   re-indexed allow-list, and the tokens to revoke in the same step.

The server checks: owner-only; every value is age v1; the generation and
revision are current (409 `conflict`: the vault changed, rebuild); the
descriptor verifies and follows the current one (`key_mismatch`); every
record verifies under the new writer key for its kind; every bundle is
owner-signed for the new generation and, for a token, its stored scope; a
record sent with a resealed bundle is owner-signed for the token's stored
scope and box key, and is then stored (a rotation never clears a record);
a resealed bundle carries an allow-list exactly when its token has one
(`incomplete_rotation` for a list left out, which would leave the token
reading nothing; `invalid_request` for a list given a token without one),
and a carried list names only secrets of the batch, each once
(`invalid_request`), and replaces the stored one;
and the batch is complete (`incomplete_rotation`): every retained version exactly
once with its write time and tombstone flag, every revoked token in the
vault, and exactly one resealed bundle for every surviving token. It then
applies the batch in one transaction, journaled (http-api.md#2). A server's
request body limit MUST allow the largest batch its quotas allow, hybrid
bundles, a hybrid descriptor and an allow-list of every name for every
token included, and each retained version
resealed to a hybrid key: the rotation of §8.1 carries every value about
1.5 kB larger than the server stores it, and a rotation is not held to the
vault's byte quota. After a rotation, token holders
re-open their bundle (§4.2) to use the new generation. Conformance:
"rotation that revokes a token" (README.md#6).

<a id="8.1"></a>
### 8.1 Rotation to a hybrid generation

The next generation is of the kind the owner's client chooses, within two
rules: a hybrid vault's next generation is hybrid, always; and a classical
vault's next generation is hybrid when the server advertises the hybrid
formats (http-api.md#6), classical otherwise. There is no separate upgrade
operation: the rotation of §8 that takes a classical vault to a version 2
descriptor is the upgrade. Against a server that does not advertise the
hybrid formats a classical vault keeps rotating classically, and the client
SHOULD say that updating the server and rotating again makes the vault
hybrid.

A hybrid batch differs from §8 in what every key is sealed to, and in three
more steps:

1. **Each surviving token's hybrid key is verified.** The token list is the
   server's (§8 step 3), and so is the hybrid key it names for each token.
   For each surviving token, after its record has been checked:
   - if the list carries a hybrid key record (`kem_record_sig`), it MUST
     verify with the owner's signing key for the token's scope and the
     listed `kem_pub` (signatures.md#4.2), else the rotation stops
     (`bad_signature`);
   - otherwise, if the vault is becoming hybrid and the list carries a
     proof (`kem_proof`) for the generation being rotated from, the owner
     MUST verify it against the keys a token of the **signed** scope holds
     in that generation (keys.md#6.1), else the rotation stops
     (`bad_signature`). The owner then signs a hybrid key record for the
     token and sends it with the token's resealed bundle, so the key cannot
     change later;
   - otherwise the token is **not ready**: it has no hybrid key the owner
     can verify.
2. **Tokens that are not ready are decided by the owner.** The client MUST
   NOT seal a hybrid generation's keys to an unverified key, and MUST NOT
   silently drop a token. One of:
   - *refuse*: stop, naming the tokens, with nothing sent. The default for a
     rotation the owner asked for;
   - *revoke*: add them to the batch's `revoke` list, when the owner
     explicitly chooses to leave them behind;
   - *stay*: build a classical batch instead, leaving the vault classical
     this time. For the rotation that follows a revocation (§11), which
     must not wait for holders to register a key.
3. **The children record moves in the same batch.** If the vault has a
   children record and is becoming hybrid, the owner opens it, opens every
   sealed child key and seals it again to its `owner_kem` key, and sends
   the record as format version 2, sealed to `owner_kem` and signed for the
   stored version + 1, as the batch's `children` (records.md#5.2). A
   children write that lands between reading and rotating fails the batch
   on its version, and the client rebuilds.

Every secret and config version is re-encrypted to the hybrid keys, the
owner bundle is sealed to `owner_kem`, and each surviving token's bundle to
its verified `token_kem` key.

The server checks, beyond §8:

- the new descriptor's version is not lower than the current one's
  (`key_mismatch`): a hybrid vault does not go back, though the descriptor
  is owner-signed and links by hash;
- under a version 2 descriptor, the owner bundle is an age file
  (`invalid_request`);
- a hybrid key record sent with a resealed bundle is for a token that has a
  hybrid key on file (`invalid_request` if it has none), and is owner-signed
  for the token's stored scope and that key (`bad_signature`); it is then
  stored, and that key is final;
- under a version 2 descriptor, every surviving token has an owner-signed
  hybrid key record, stored already or sent in this batch, and a bundle
  that is an age file (`incomplete_rotation`);
- a `children` record in the batch is owner-signed (`bad_signature`) for
  the version after the stored one (409 `version_mismatch`), and is applied
  in the batch's transaction;
- a batch that takes a classical vault to version 2 while a children record
  is stored carries one (`incomplete_rotation`).

The server cannot open a bundle or a children record, so it checks what it
can see: the signatures, the age header, and that nothing is left behind.
That each is sealed to the right hybrid key is the holder's check when it
opens it (records.md#2.5, records.md#5.3).

After the upgrade the client SHOULD tell the owner what it does not cover:
values written before it were encrypted under X25519 alone, and a copy of
that ciphertext taken from the server or a backup stays readable to whoever
breaks X25519 (`docs/threat-model.md`).

A client that predates hybrid vaults cannot read a version 2 descriptor and
refuses the vault (`unknown_version`, records.md#1.1). Conformance: "a
rotation makes a vault hybrid" and "a hybrid vault does not rotate back"
(README.md#6).

<a id="9"></a>
## 9. Rekey

A rekey re-roots a node: the node gets a fresh random key, and it and every
node below it move to new vaults. It is a client-driven sequence of ordinary
operations; the server has no rekey operation and no rekey proof
(signatures.md#8).
1. The owner generates a fresh random node key; every node below derives
   from it (keys.md#4).
2. It creates every new vault (§2) and copies every record into it (§6),
   re-encrypted and re-signed for the new vault. The new vaults are hybrid,
   as every new vault is, whatever the old ones were; a rekey is refused
   like any creation on a server that does not advertise the hybrid formats.
3. It writes the new vaults' children records and, if it holds the parent's
   key, points the parent's children record at the new key as a `sealed`
   entry (records.md#5, records.md#2.6), sealed as the parent's record is:
   a classical parent holds the new key under its X25519 box key until the
   parent itself is rotated to a hybrid generation (§8.1).
4. It deletes the old vaults last (`DELETE /v1/vault`, journaled), which
   ends every token of theirs.

Each step is recorded before the next begins, and each is idempotent, so an
interrupted rekey can be resumed or, before the parent is relinked, aborted.
The new recovery or delegation kit (records.md#6) is written before anything
changes on the server.

<a id="10"></a>
## 10. Children and rediscovery

Each node's owner-only children record (records.md#5) lists its children.
From any node key, a client rediscovers the subtree: it opens the node's
vault (§4.1), opens and verifies its children record (records.md#5.3), and
for each entry derives the child's key (`derived`) or opens the sealed child
key (`sealed`, records.md#2.6), then recurses. A client MUST refuse a
children record that fails verification or parsing; an entry in a mode the
client does not know fails the parse (records.md#5.1), so it refuses the
whole record. A `sealed` key that does not open is skipped with a warning,
and rediscovery continues with the other children. No token can read the
children record, so no token learns the tree; the conformance case "the
children record is owner-only" (README.md#6) checks the server's side.

<a id="11"></a>
## 11. Revocation and leak reports

- `DELETE /v1/tokens/{id}`, by the owner or an `admin` token, revokes a
  token at the server, journaled (http-api.md#2). It is forward-only: the
  holder keeps whatever keys it already unwrapped, so it can still decrypt
  what it copied, and a writer key it holds still produces signatures that
  verify; only the server's refusal to authenticate the token stops it.
- Revoking with rotation (§8, the `revoke` list) moves the vault to fresh
  keys in the same step, so the revoked token's keys open and sign nothing
  stored afterwards. This rotation makes a classical vault hybrid when
  every surviving token is ready, and otherwise leaves it classical rather
  than wait (§8.1, *stay*).
- `POST /v1/tokens/report` revokes a leaked token on proof of possession
  with its `token_auth` key (signatures.md#7), audited as `token_report`.
  The token string is never sent.
- `DELETE /v1/vault`, owner-only, deletes the vault and every token in it,
  journaled.

A journaled operation is written to the journal inside its transaction; if
the journal cannot be written, it is not applied and the answer is 503
`unavailable`. Replay after a restore re-applies it.

<a id="12"></a>
## 12. Pins

A client that keeps state for a vault MUST refuse:
- a descriptor for a generation lower than one it verified
  (`generation_rollback`);
- a different descriptor for a generation it verified
  (`generation_rollback`);
- a newer descriptor that does not follow the pinned one through an unbroken
  chain of owner-signed descriptors (`GET /v1/vault/descriptors`,
  records.md#1.3);
- a descriptor whose version is lower than the pinned one's, or a chain in
  which any descriptor's version is lower than its predecessor's
  (`key_mismatch`). The pin records the descriptor version; a pin written
  before it did is of a version 1 descriptor. This refusal holds though the
  descriptor is correctly owner-signed and linked: the signature is
  Ed25519, and a hybrid vault is not to rest on that alone for staying
  hybrid;
- a latest version of a record lower than one it read (`version_rollback`);
- a record whose signed version differs from the version the server reports
  for it;
- an audit chain that does not continue from its stored head (audit.md#5).

A client that keeps no state cannot detect a server that shows it an older,
correctly signed generation, record version or audit history, or a fork
between clients. These residuals, and the limits that are server policy
only, are listed in the threat model (`docs/threat-model.md`).
