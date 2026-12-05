# `gv-web`: the hosted UI's threat model

`gv-web` serves the vault to a browser from one always-on host on a tailnet.
It is [`gv ui`](local-ui.md) with the four things a hosted UI cannot have
replaced, and it changes one claim the rest of the project makes, so read
this before running it.

> galata-vault has not been independently audited. Its formats may change
> before 1.0. Use it at your own risk.

**While it is unsealed, `gv-web` can decrypt, and so can anyone with root on
its host.** `gv-server` still cannot: "the server cannot decrypt" is a claim
about `gv-server`, and `gv-web` is a client of it like any other. If you do
not want a host that can decrypt, run only `gv-server` there and keep using
`gv` and `gv ui` from your own machine: that works over a tailnet today, with
no `gv-web` at all ([deploy/README.md](../deploy/README.md#on-a-tailnet)).

## Shape

```text
            tailscale serve  (TLS on <host>.<tailnet>.ts.net, never Funnel)
              port A |                          | port B
          /v1  apps, gv                      /  browsers
                     v                          v
            +----------------+  loopback  +---------------------------+
            | gv-server      | <--------- | gv-web                    |
            | unchanged      |    /v1     | owner API + pages         |
            | cannot decrypt |            | keys sealed on disk       |
            +----------------+            +---------------------------+
```

- **Two processes, two ports.** Tailscale ACLs filter by port, so application
  hosts are allowed the vault server's port and denied the UI's.
- **Loopback only.** `gv-web` serves plain HTTP on a loopback address and
  refuses to start on any other. There is no setting that overrides this.
  `tailscale serve` is what faces the tailnet.
- **Two threads.** An HTTP front reads requests within size and time limits.
  One other thread holds everything else: the owner API, the unsealed keys,
  the session, the pending step-up. A request reaches it only when complete.
- **The pages are `gv ui`'s.** Templates, stylesheet and fonts are shared
  (`crates/galata-vault/src/browser/`); the shells differ
  (`src/cli/ui/` and `src/web/`).

What differs from `gv ui`:

| | `gv ui` | `gv-web` |
|---|---|---|
| Listens for | the person at the keyboard, on loopback | `tailscale serve`, on loopback |
| Who gets in | whoever holds the one-time link | an allow-listed Tailscale login, then that login's passphrase |
| Keys | the OS keychain | one file per login, encrypted under that login's passphrase, in memory only while that login is unsealed |
| A critical operation waits for | `y` in the terminal | the passphrase again |
| Copy | the machine's clipboard; the page never sees the value | the browser's clipboard; **the value reaches the page** |
| A minted token | copied or saved by `gv` | shown once in the page; copied or downloaded by the browser |
| What happened | printed to the terminal | the activity log, and its page |

## Configuration

```toml
# gv-web --config /etc/galata-vault/web.toml   (or set GV_WEB_CONFIG)
origin   = "https://vault.example-tailnet.ts.net:8443"   # as the browser sends it
allow    = ["you@example.com"]                            # Tailscale logins
data_dir = "/var/lib/gv-web"                              # mode 0700
server   = "https://vault.example-tailnet.ts.net"         # the vault server
# listen = "127.0.0.1:8751"                               # the default
# server_connect = "http://127.0.0.1:8750"                # the server is on this host
# enroll_origin = "https://vault.example-tailnet.ts.net:8444"  # turns enrolment on
# enroll_listen = "127.0.0.1:8752"                        # the default
```

`server` is the vault server's name: the address kits carry and every other
client uses. With `server_connect`, `gv-web` dials that server at a loopback
address instead of through the proxy in front of it. It may only be a
loopback `http://` address. Use it when both run on one host, and you must
when `gv-web` runs somewhere that cannot reach the name, such as a
container on the tailnet host
([deploy/apple-container](../deploy/apple-container/README.md)). What the
server answers is verified exactly as before
(`a_server_on_the_same_host_is_dialled_over_loopback_under_its_own_name`).

`enroll_origin` turns [enrolment](#enrolling-an-application) on: it is the
address application hosts run `gv enroll --at` against, on a port of its
own, because those hosts are denied the UI's. Without it no enrolment
listener is opened. `enroll_listen` is where that listener listens:
loopback only, and not `listen`.

Unknown keys are refused. So are a non-loopback `listen` or `enroll_listen`,
a missing or empty `allow`, an `origin` or `enroll_origin` that is not a
bare `https://` origin, and a missing `server`. `gv-web check --config …` reports every one of these, the data
directory's mode, and how long one passphrase check takes on the host,
without starting to serve.

## The sealed key store

**A keyring per login.** Each Tailscale login on `allow` has its own sealed
key store, its own passphrase, its own owner state, its own wrong-passphrase
count and its own activity log. A request reaches only the keyring of the
login it came from: the login selects the directory before anything else is
looked at, so no passphrase entered as one login can open another's
(`a_login_reaches_only_its_own_keyring`, `two_logins_hold_separate_sessions`).

**On disk.**

```text
data_dir/                              0700
  lock                                 its lock keeps a second gv-web out
  refusals.log                         refused identities; no vault name
  users/
    <sha256 of the login, hex>/        0700, one per login
      login                            the login itself
      keys.age  state.toml  config.toml  throttle  activity.log
```

`keys.age` is the only place a key is written. It is an
[age](https://age-encryption.org/v1) passphrase encryption (scrypt, work
factor 18: 256 MiB and roughly a second per attempt) of a short text
document holding one line per key. In a login's directory:

| File | Holds | In clear |
|---|---|---|
| `login` | whose directory this is | the login |
| `keys.age` | every owner key that login holds on this host | nothing |
| `state.toml`, `config.toml` | the owner API's local state: project and environment names, vault ids, pins, audit heads | names and ids, as on any machine that runs `gv` |
| `activity.log` | what that login did through the UI | names; never a value |
| `throttle` | that login's wrong-passphrase count and the time of its next attempt | two numbers |

A directory is named by a hash of its login, because a login is an address
that may hold characters a path must not. The `login` file is compared each
time the directory is opened, so a directory copied under another login's
name is refused, without saying whose it was
(`config.rs`: `each_login_has_a_directory_of_its_own`).

`gv-web` refuses to start if the data directory is readable by its group or
by others, naming the directory and the mode it wants, and refuses to open a
login's directory that is.

**Creating a keyring.** An allow-listed login that has no keyring is served
one page: create it, under a passphrase entered twice, at least 12
characters. Only that login is ever served that page for that keyring, so
nobody else can claim it, and a keyring that exists is never replaced
(`an_allowed_login_creates_its_own_keyring`). The operator can do the same
at a terminal on the host, before the login first arrives:
`gv-web init --login <login>`, which needs a terminal, asks twice without
echo, and refuses a login that is not on `allow` or that has a keyring.

**From a release with one keyring.** Before each login had its own, the
host had one sealed store at the top of `data_dir`. `gv-web`, `gv-web check` and `gv-web init`
refuse such a directory and name the remedy:

```sh
gv-web adopt --login you@example.com --config /etc/galata-vault/web.toml
```

It moves `keys.age`, `state.toml`, `config.toml`, `throttle` and
`activity.log` into that login's directory by renaming them. Nothing is
decrypted or re-encrypted, so the same passphrase unseals it and the same
projects appear. A second run finds nothing to do
(`mod.rs`: `adopt_carries_the_earlier_layout_over_to_one_login_once`,
`the_earlier_layout_is_refused_until_it_is_carried_over`).

**Unsealing.** Entering the passphrase decrypts that login's file into
memory and starts that login's session. While a login is sealed, `gv-web`
holds none of its owner keys and refuses everything that needs one. A
session seals again, dropping and zeroizing its keys, after 15 minutes
without a request from it (the page's liveness ping does not count), when
you press lock, when another browser unseals as the same login, and whenever
the process stops. It always starts sealed. Several logins can be unsealed
at once; each session has its own idle clock, and one login's seal, lock or
unseal does nothing to another's.

**Nothing while sealed, except for people.** Applications are unaffected:
they read with tokens from `gv-server`, which never needs these keys. Minting,
revoking and rotating wait until someone unseals, including after a reboot.

**Wrong passphrases.** For one login, unlock and step-up share one counter. Each wrong
passphrase doubles the wait before the next attempt is evaluated (1 s, 2 s,
4 s … up to 15 minutes); during a wait even the right passphrase is not
evaluated, and the page says how long is left. An attempt is counted before
it is evaluated, and the count is a file, so stopping the service mid-guess
or restarting it buys nothing. The counter is per login: guesses at one
keyring delay the next attempt at that keyring, and nobody else's unlock
(`one_logins_wrong_passphrases_do_not_delay_another`).

**There is no reset.** A lost passphrase loses that login's `keys.age`, not
the vaults: every key in it came from a kit, and the kits still work. Delete
that login's directory under `users/`, create the keyring again, and add the
kits again.

**Keys come from kits.** The keys page uploads a recovery or delegation kit.
The browser reads the file and sends it once; `gv-web` parses it, adds its
key to the sealed store after a step-up, and keeps the kit nowhere else. A
kit for any server but the configured one is refused. A file that is not a
kit is refused without quoting it. The page lists each held key with its
path, its kind and what it reaches, never the key, and it says so when the
host holds a project key: **prefer a delegation kit for the subtree the host
needs** (`gv key export <path>`), because what the host holds is what a
compromise of the host costs. Removing a key takes it out of the sealed store
and changes nothing on the server. The hosted UI cannot export a key or a
kit of anything that exists, or rekey: those stay in `gv`.

**A new project's key is made here, once.** The projects page creates a
project on the configured server. It is the one case where a key leaves this
host through the UI, and it leaves before the project exists:

1. Name it. A name that is not a project name, or one your keyring holds, is
   refused before anything else.
2. A step-up restates the name and the server. Passing it generates the
   project's key and its recovery kit in the session's memory. Nothing is
   asked of the server and nothing is written.
3. Download the kit. It is served once, as a file, never rendered into a
   page; a second request is refused. A browser saves it readable by other
   users of that device: `chmod 600` it before `gv recover` will read it.
4. Confirm it is stored, with the passphrase again, because this is what
   writes your keyring. Only now is the vault created and the key sealed
   into `keys.age`. Confirming before the download is refused.

Cancel, seal, or leave it for ten minutes, and the key and kit are dropped:
no vault exists, the keyring is unchanged, and a kit you downloaded opens
nothing. If the vault is created and the key then cannot be written to the
keyring, the page says so, and that the kit you downloaded is the only copy
of its key: add it on the keys page
(`a_project_is_created_only_after_its_kit_is_taken`,
`an_abandoned_creation_leaves_no_trace`,
`a_creation_that_fails_after_the_vault_exists_says_what_the_kit_is_worth`).

What this costs: the host generated a project key, so a compromise of the
host while that session is unsealed owns the whole project, where a
delegation kit would have bounded it to a subtree; and the kit was, once, in
the memory of a page and in a browser's downloads.

## Access: the two gates

**The Tailscale identity.** `tailscale serve` adds `Tailscale-User-Login` to
each request it proxies for a user, and removes any copy a client sent.
`gv-web` serves a request only if that login is on `allow`, compared exactly.
Anything else gets `403` with an empty body, and a line in `refusals.log`,
the host's own record of identities it turned away. A refused identity has
no keyring to be recorded in; every unsealed session can read that record,
under the activity page's "refusals" filter.

If you sign in to your tailnet with Google, this login is your Google
identity, as Tailscale states it. `gv-web` runs no sign-in flow of its own
and talks to no identity provider.

What the header proves, and what it does not:

- It is trustworthy only because nothing but `tailscale serve` can reach a
  loopback listener from the network. That is why `listen` cannot be changed
  to a routable address.
- **A process on the host can forge it**, by connecting to the loopback port
  itself. It still needs that login's passphrase, and a process running as
  the service's user is already outside what this defends
  ([threat model](threat-model.md#another-process-running-as-the-same-local-user)).
  For an allowed login that has no keyring yet, it can create one, under a
  passphrase the real login does not know: an empty keyring, which the real
  login then cannot open. The operator deletes that directory under
  `users/`, or creates the keyring first with `gv-web init --login`.
- A tagged device has no user, so it gets no header and is refused. Your
  application hosts should be tagged, and denied the UI port by ACL as well.
- The device is recorded as its tailnet address (`X-Forwarded-For`), not its
  name: the proxy does not send the name.

**The passphrase.** Being on the allow-list shows that login's unlock page,
or its creation page, and nothing else. No vault data is served without a
session, and a session starts only from that login's right passphrase, or
from creating its keyring, which is empty.

## Threats and controls

Tests are in `crates/gv/tests/cli_web.rs` unless a module is named; module
tests are under `crates/galata-vault/src/web/`.

| Threat | Control | Where tested |
|---|---|---|
| The host's disk or a backup is copied while sealed | Keys exist on disk only inside `keys.age`, encrypted under the passphrase at scrypt work factor 18. The data directory is 0700 and checked at start | `sealed.rs`: `round_trip_wrong_passphrase_and_nothing_in_clear`; `config.rs`: `a_data_directory_others_can_read_is_refused`; `keys_are_added_from_a_kit_removed_and_never_shown` |
| Someone on the tailnet who is not the owner opens the UI | The allow-list: `403`, empty body, recorded. No allow-list, no start | `only_allow_listed_tailscale_identities_are_served`; `config.rs`: `a_missing_or_empty_allow_list_is_refused` |
| The UI is exposed beyond `tailscale serve` (a routable listener, a misread flag) | Loopback only, refused at start with no override, and the bound address is checked again | `config.rs`: `a_routable_listen_address_is_refused_and_nothing_overrides_it` |
| Someone else claims a login's keyring before it does | A keyring is created only by a request carrying its own allow-listed login, or by `gv-web init --login` at a terminal on the host; an existing one is never replaced | `an_allowed_login_creates_its_own_keyring`; `mod.rs`: `init_needs_a_terminal_and_writes_nothing_without_one`, `init_creates_an_empty_store_once` |
| One login reads or unseals another's keyring | The login selects the directory before anything is read; a cookie under another login is refused; another login's passphrase is a wrong passphrase for the caller's own keyring | `a_login_reaches_only_its_own_keyring`, `two_logins_hold_separate_sessions`; `config.rs`: `each_login_has_a_directory_of_its_own` |
| Guessing the passphrase through the UI | scrypt per attempt, a doubling wait per login shared by unlock and step-up, counted before evaluation and kept across restarts | `throttle.rs`: `the_wait_grows_and_resets`, `the_wait_survives_a_restart`; `wrong_passphrases_are_throttled_across_unlock_step_up_and_restart`, `one_logins_wrong_passphrases_do_not_delay_another` |
| Another site in the same browser posts to the UI (CSRF) | The cookie is `SameSite=Strict`. Every `POST` needs `Origin` equal to the configured origin and `X-GV-UI: 1`. No CORS headers are sent. `GET` changes nothing | `every_request_is_checked_and_every_response_hardened` |
| Another name that resolves to the service (DNS rebinding, a second serve mapping) | An exact `Host` match against the configured origin's host, before any other processing; otherwise `421` with an empty body | same |
| The session cookie leaves over HTTP, or reaches another host or a script | `__Host-gvweb`: `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`. A cookie presented under another login is refused | `unsealing_starts_one_secure_session`; `every_request_is_checked_and_every_response_hardened` |
| Two sessions of one login, or a forgotten one elsewhere | One session per login. A new unseal ends that login's one before and cancels its pending step-up; it ends no other login's | `unsealing_starts_one_secure_session`, `two_logins_hold_separate_sessions` |
| An unattended session | Sealed after 15 minutes without a request from it; pings do not count, and another login's requests do not either. Sealed on lock and on stop | `the_store_seals_on_lock_when_idle_and_on_restart` |
| XSS through vault content (names, values, config bodies) | `maud` escapes every interpolation. The CSP is `default-src 'none'` with `script-src 'self'` and `style-src 'self'`: no inline script, no `style` attribute anywhere. Sent on every response, refusals included | `every_request_is_checked_and_every_response_hardened`; `config_documents_are_edited_with_the_version_that_was_read` |
| A project created from the browser whose kit nobody has | The kit is handed over once, before anything is created; the vault is created and the key sealed only after the kit was downloaded and a second step-up confirms it is stored; an abandoned creation is dropped | `a_project_is_created_only_after_its_kit_is_taken`, `an_abandoned_creation_leaves_no_trace`; `tests/owner.rs`: `a_held_init_is_finished_without_the_owner_it_began_with` |
| A key of an existing project leaves through the UI | No route exports a key or a kit of anything in a keyring; the one kit served is for a creation under way, by its id, once | `no_page_offers_a_change_of_key_custody` |
| A token read off a screen, a clipboard or a shell history on its way to a host | `gv enroll`: the token is encrypted to a key made on the host for that request and is shown in no page; the host writes it at mode 0600 and never prints it | `an_enrolled_token_reaches_only_its_host`, `gv_enroll_writes_a_token_file_a_service_reads_with` |
| Someone else's host gets the token you approved | The code is derived from the request's key on both sides; the step-up restates it; two requests with one code cannot be approved; only the request's key opens the grant | `an_enrolment_is_approved_as_restated`; `enroll.rs`: `the_code_is_forty_bits_of_the_public_key`, `a_grant_opens_only_with_the_key_it_was_sealed_to` |
| The enrolment port used to reach pages or vault data | It serves three routes and an empty refusal; it has no session and reads no identity | `the_enrolment_listener_serves_nothing_but_enrolment` |
| Enrolment requests flooding the page | 16 waiting in all, 4 per address, 4 KiB a body, ten minutes each; each arrival recorded | `web/enroll.rs`: `requests_are_limited_in_all_and_per_address`, `an_unanswered_request_lapses_and_its_host_is_told` |
| An approved token nobody collected stays valid | Revoked after two minutes, and when its approver seals | `an_enrolled_token_reaches_only_its_host` |
| A script in the page, or a page-side bug, performs a critical operation | Mint, revoke, rotate, environment delete, creating a project, approving an enrolment, and adding or removing a key take effect only after a step-up. The operation is parsed and held by `gv-web`; the confirmation carries an id and the passphrase and nothing else is read. One pending at a time; it lapses after two minutes | `stepup.rs`: `confirmation_performs_the_stored_operation_whatever_the_request_carries`; `critical_operations_wait_for_the_passphrase` |
| A token left on the host, or fetched twice | A minted token is held in memory, handed to the page once, and dropped on collection, on acknowledgement, after two minutes, or when the session ends. Nothing writes one to a file or clipboard on the host: no such route exists | `critical_operations_wait_for_the_passphrase` |
| Revoking a token whose keys still work | Revoking any token but `meta` rotates the vault in the same step, and the step-up says so | same |
| A remote caller uses the UI to take a key off the host, or to re-root a project | No route creates a project, exports a key or a kit, or rekeys | `no_page_offers_a_change_of_key_custody` |
| A value or credential in a URL | Only the query keys `name`, `with` and `all` are accepted, and none may contain `gvt1_` or `gvk1_` | `every_request_is_checked_and_every_response_hardened`; `browser/http.rs` unit tests |
| A client that opens a connection and sends nothing, or sends too much | The front reads headers and body under time limits and a 64 KiB body limit; the thread that holds the keys only ever sees complete requests | `a_stalled_client_delays_nobody_and_an_oversized_body_is_refused` |
| A malicious or rolled-back vault server | Unchanged from `gv`: the owner API verifies everything. A rewound or forged audit chain is reported as a failure, not shown as verified; a rolled-back listing is refused | `a_forged_or_rewound_server_answer_is_an_integrity_failure` |
| The activity log leaks what it describes | A record has no field for a value, a config body, a token or a passphrase; it holds names, and stays in the 0700 directory | `a_full_session_leaks_no_key_and_shows_values_only_when_asked`; `critical_operations_wait_for_the_passphrase`; `keys_are_added_from_a_kit_removed_and_never_shown` |
| The vault server gains decryption code or HTML | `gv-server` is unchanged. The linkage guard fails if the `server` feature set links the page crates or a serving module names `crate::web` | `scripts/check-linkage.sh` (plant `web`), `scripts/check-all.sh` |

## Enrolling an application

An application reads with a token. Minting one on the tokens page shows it
in the browser, for a person to carry to the host. Enrolment removes the
person from the path: the host asks, a person approves, and the token goes
to the host encrypted to a key only that host holds.

```text
  host: gv enroll                     gv-web (enrolment port)         you (Apps page)
  ---------------                     -----------------------         ---------------
  make a hybrid key pair
  POST /request {name, public}  ---->  held in memory, 10 minutes
                                <----  {id, collect_secret}
  show code = f(public)                listed: name, address, code
                                                                      compare the code;
                                                                      choose env, scope,
                                                                      names, lifetime
                                       step-up restates all of it <--- passphrase
                                       mint; encrypt {token, server} to public
  POST /collect  (every second) ---->
                                <----  the ciphertext, once
  decrypt; check; write 0600
  POST /done                    ---->  listed as an application;
                                       a replaced token is revoked
```

**The listener.** `gv-web` serves enrolment on `enroll_listen`, published by
a `tailscale serve` port of its own that application hosts are allowed. It
serves `POST /request`, `/collect` and `/done` and nothing else: no page, no
asset, no session, no vault data, and it reads no identity. Anything else
gets an empty `404`; a body over 4 KiB is not read. Every arrival is
written to `refusals.log` (`the_enrolment_listener_serves_nothing_but_enrolment`).

**A request** is a name and a public key. At most 16 wait at once and 4
from one address; one that nobody answers lapses after ten minutes. Requests
live in memory only: a restart forgets them, and the waiting host is told to
ask again. A request belongs to no login until one approves it: every
unsealed session sees it on its Apps page.

**The host's key** is a hybrid post-quantum one, ML-KEM-768 with X25519
(age's `mlkem768x25519`), made for this request and kept in memory only.
Its public half is 1216 bytes, sent as unpadded base64url, 1622 characters.
A public key of another length, or one age refuses, is refused.

**The code** is the first 40 bits of
`SHA-256("gv-enroll v2 code\n" ‖ the 1216 key bytes)`, shown as two
Crockford base32 groups of four (`KWKW-QH1M`). The host and the page each derive it, so it is never
sent. Compare them before approving: a request showing your host's code was
made with your host's key, and only that key opens what you approve. Two
waiting requests with one code are both marked and neither can be approved.

**Approval** is a step-up that restates the application's name, the address
it asked from, the code, the environment, the scope, any names it is limited
to, the lifetime and any token it replaces. What is minted is what was
restated, whatever the confirming request carries
(`an_enrolment_is_approved_as_restated`).

**Delivery.** The token and the vault server's address are age-encrypted to
the request's key and held for one collection, by the caller that holds the
`collect_secret` the request was answered with. That secret stops someone
else from using up the one collection; it protects no secrecy, because the
ciphertext opens only with the host's private key. The token is in no page,
no activity record and no file of this host
(`an_enrolled_token_reaches_only_its_host`). A collection whose answer
could not be sent, because the host had hung up while it waited, is undone:
the grant waits for the host's next ask
(`a_host_that_hung_up_before_its_answer_still_gets_its_token`). A token nobody collects within
two minutes is revoked, without rotating, since nobody read it; so is one
whose approver seals before it is collected.

**Applications.** Once collected, the grant is listed on the approving
login's Apps page, from `apps.toml` in that login's directory: name,
environment, scope, names, the address it enrolled from, the token's id and
its expiry as a date, the days left, and `ok`, `WARN` (under 30 days) or
`EXPIRED`. No other login's applications are listed. Revoking one there is
an ordinary revocation: a step-up, and a rotation for any scope but `meta`.

**Replacement.** `gv enroll --replace` sends the id of the token in the
host's file. Approved as a replacement, the old token is revoked once the
host reports the new one written, without rotating, because the host that
held it is the host that holds its replacement. Until the host reports, both
work and the page says the old one is still valid. If the approver's keyring
is sealed when the host reports, the old token cannot be revoked: the page
says so, by its id, and the new token works regardless
(`re_enrolment_replaces_a_token`).

**The wire** is versioned: every body carries `"v": "gv-enroll v2"`, and a
body of another version, or with a field this version does not know, is
refused. Version 1 was the same exchange with an X25519 key; the two do not
interoperate, in either direction. A `gv enroll` and a `gv-web` of different
versions refuse each other, and the refusal says that version 2 began with
0.7.0 and that the older side is the one to update. A version 1 host key
sent under the version 2 marker is refused the same way, by its length. It is not part of the vault protocol in [docs/spec](spec/), and
`gv-server` takes no part in it (`scripts/check-linkage.sh`).

| Route | Body | Answer |
|---|---|---|
| `POST /request` | `v`, `name`, `public` (the host's hybrid key: 1216 bytes, base64url), `replaces` (a token id, optional) | `v`, `id`, `collect_secret`, `expires_in` (seconds) |
| `POST /collect` | `v`, `id`, `collect_secret` | `v`, `outcome` (`waiting`, `ready`, `refused`, `lapsed`, `gone`), and with `ready` only, `sealed`: base64 of an age encryption of `{v, token, server, expires_at}` |
| `POST /done` | `v`, `id`, `collect_secret` | `v`, `ok` |

**A host that holds a token needs none of this.** It reads from the vault
server with its token whether `gv-web` is sealed, stopped or gone.

## Reading, copying and editing

- **Listing** shows names, versions, sizes and times. No value is in a
  listing response.
- **Reveal** returns one value for one request and the page hides it after 10
  seconds.
- **Copy returns the value to the page too.** The host has no clipboard that
  is the viewer's, so the browser writes it to the viewer's own. `gv ui`'s
  property "copy never shows the value to the page" does not hold here, and
  the secrets page says so. The clipboard is not cleared for you.
- **Config documents** are listed with their format and version, opened in an
  editor, and saved as a new version. Saving passes the version that was
  read, so a stale edit is refused and nothing is overwritten. The SDK
  refuses a `toml` or `json` body that does not parse and a body holding a
  credential literal, naming the line, before any request. An opened document
  is in the page, like a revealed value.
- **Each reveal, copy and opened config is recorded first**, in the activity
  log; if it cannot be recorded it is not returned. Each is also a read in
  the vault's audit chain, like any other.

## The step-up

Minting a token, revoking one, rotating a vault, deleting an environment,
and adding or removing a held key each open a dialog that restates the
operation, as `gv-web` parsed and holds it, and asks for the passphrase.
Changing the passphrase asks for the current one in the same way.

- **What is performed is what was shown.** The request that opens a step-up
  is parsed once and kept server-side. The confirming request names the
  step-up and carries the passphrase; any other field it carries is never
  read (`confirmation_performs_the_stored_operation_whatever_the_request_carries`,
  and `critical_operations_wait_for_the_passphrase`, which confirms a `read`
  mint with `admin` parameters and gets a `read` token).
- **The check is a decryption of the sealed file**, so it costs what an
  unlock costs, and a wrong answer counts toward the same throttle.
- **One at a time, two minutes.** A second critical request while one is
  pending is refused. An unanswered step-up lapses and nothing is changed
  (`critical_operations_wait_for_the_passphrase` covers passed, failed,
  lapsed, cancelled, a second while one is pending, and a confirmation with
  no step-up behind it).

**Accepted weakness.** A script running in the page can read the passphrase
as it is typed, and then answer a step-up itself. The strict CSP and escaped
templates are the defence against such a script existing; they are not a
defence against a malicious browser extension. `gv ui` does not have this
weakness, because its terminal is a channel the page cannot reach. The check
sits behind one trait (`StepUp` in `src/web/stepup.rs`) so that a passkey,
which a script cannot replay, can become a second implementation. That is
the planned strengthening, and it is not built.

## The activity log

Each login's `activity.log` holds one JSON object per line: the time, the
Tailscale login, the device's tailnet address, the action, its target and
the result. It records each unseal and seal (with why), the keyring's
creation, each reveal, copy and opened config, each write, delete, restore
and config save, each step-up attempt and how it ended, each critical
operation, and what became of each minted token. The activity page lists a
session's own login's records newest first and narrows them to reveals,
changes or step-ups; no other login's are listed
(`a_login_reaches_only_its_own_keyring`). Refused identities are in the
host's `refusals.log`, shown under their own filter.

- **It holds names in clear** (environments, secret and config names), which
  is why it lives in a 0700 directory and is served only to an unsealed
  session of its own login. It never holds a value, a config body, a token or a passphrase.
- **It is not the audit chain.** The chain is kept by `gv-server`, covers
  every client, and is verified against the head the host stored last time;
  it is under each environment's audit tab, and the page says when it does
  not verify. The activity log is this host's own account of its UI. Root on
  the host can edit it, and it is not rotated: it grows.

## Residual risks, accepted

- **Root on the host, while a login is unsealed, owns every project that
  login holds.** With several logins unsealed, that is each of theirs. So does a
  memory dump or a core file taken then; the printed systemd unit disables
  core dumps, and nothing here locks memory against swap. Sealed by default,
  a short idle seal and delegation kits are what limit this.
- **The passphrase is the weakest secret in the system**: the only one a
  person chose. A copied `keys.age` can be guessed offline at scrypt's cost,
  with no throttle.
- **A script in the page can capture the passphrase** (above).
- **Revealed and copied values, opened config documents and a collected
  token are in page memory**, visible to browser extensions and to anyone at
  the screen. For reveals this matches `gv ui`; for copy and tokens it is
  new.
- **The tailnet is a perimeter, not an identity the protocol knows.** A
  mis-scoped ACL widens who reaches the unlock page; Funnel would put it on
  the internet. Both still meet the allow-list and the passphrase.
- **The tailnet's own encryption is not post-quantum by this project's
  doing.** A hybrid vault protects what is stored and what is granted
  through enrolment. A page that reveals a value, and a passphrase typed
  into one, travel under whatever the tailnet and the browser negotiate; a
  recording of that is outside what the vault's encryption covers
  ([threat-model.md](threat-model.md)).
- **Approving the wrong request.** Anyone who can reach the enrolment port
  can ask, under any name. What stops the wrong host from being granted a
  token is you comparing the code with the one your host shows. An approval
  without that comparison grants a token to whoever asked.
- **The enrolment port has no identity.** Restrict it by ACL to the hosts
  that should enrol. The limits bound what a flood costs: a full Apps page
  for ten minutes.
- **A replaced token outlives a sealed approver.** If your keyring is sealed
  when the host reports, the old token stays valid until you revoke it; the
  Apps page names it.
- **`apps.toml` holds names in clear**: application names, environments and
  token ids, as the owner state beside it does. Never a token.
- **A new project's recovery kit passes through the page once.** A script in
  the page at that moment can read it, and so own the project; so can
  anything that reads the browser's downloads. A project whose root must
  never have touched a browser is created with `gv init` instead.
- **A project created here has its root key on the host.** Prefer `gv init`
  and a delegation kit when the host needs only a subtree.
- **A local process can forge the identity header.** It needs the passphrase
  for anything else, can add false lines to `refusals.log`, and can create
  an empty keyring for an allowed login that has none (above).
- **One thread holds every login's keys**, so requests are answered one at a
  time: a passphrase check for one login, about a second, delays another
  login's request by that long.
- **The data directory holds names in clear** while sealed: each login's
  `state.toml` and activity log, and the logins themselves.
- **Listing config documents reads each one** to name its format, so each
  view of the configs tab adds a read per document to the audit chain.
- **Clock changes shorten a wait.** The throttle uses wall-clock time;
  whoever can set the host's clock back has root.
- **Anyone who reaches `gv-server` can create vaults**, with no rate limit.
  That is unchanged; an ACL on its port is what restricts it.

## Manual checklist

On a real tailnet host, after following
[deploy/README.md](../deploy/README.md#on-a-tailnet). Walked so far, with
a scripted browser: items 1, 4, 5 and 7 to 13 on a real tailnet (macOS
host, the host's own browser) and on Linux behind a stand-in proxy; item 2
for a user who is not on `allow`, with a real identity header; item 3 on
the stand-in only. **Still to walk on a real deployment:** a second device,
a tagged device and the ACLs (2), the 15-minute idle seal (6), reading with
a minted token from an application host (9), and applications reading
through a restart (14).

1. `gv-web check --config …` passes; note the scrypt time it reports.
2. From a device that is not on `allow`, and from a tagged device: the UI
   port answers `403` with nothing in it, or is unreachable by ACL.
3. From an allowed device, as a login with no keyring: the page offers to
   create one, with two passphrase fields, and creating it opens `/keys`.
4. With a keyring: a wrong passphrase is refused without saying how; a second
   attempt at once is told to wait; the right one opens `/projects`.
5. The top bar shows your login, the device address and a seal countdown.
   Press lock: the page empties and a reload shows the unlock page.
6. Leave a session untouched for 15 minutes: it seals, and the open page
   says so.
7. Add a delegation kit on the keys page, behind the step-up. Its
   environments appear; the keys page shows no key.
8. Reveal a value (it hides after 10 seconds) and copy one: paste it on
   **your** device.
9. Mint a token: the step-up restates scope, limit and expiry; the token
   dialog shows it once, copy and download work, and closing it ends it.
   Read with that token from an application host.
10. Revoke that token: the step-up says the vault will rotate, and it does.
11. Save a config document; save a stale edit from a second tab and see it
    refused.
12. The activity page lists all of the above, newest first, and each filter
    narrows it. No value appears in `activity.log`.
13. Repeat 5, 8 and 9 in both light and dark themes.
14. Restart the service: it comes up sealed, and applications kept reading
    throughout.

Added with keyrings per login, project creation and enrolment. **None of
these has been walked on a real tailnet yet.** The automated tests cover
them over loopback with a stand-in for the proxy, and a scripted browser
(headless Chrome on macOS, behind a stand-in that sets the identity
headers) has walked keyring creation, project creation with the kit
download, and an enrolment approved from the Apps page with `gv enroll` as
the host, as two logins, one in each theme, with no console error and no
content-security-policy violation. That run used the 256 MiB work factor,
where a passphrase check took about 20 seconds, and is how the undone
collection above was found.

15. On a host upgraded from one keyring: `gv-web` refuses to start and names
    `gv-web adopt`; after `gv-web adopt --login …` the existing passphrase
    unseals it and the same projects are listed.
16. As a second login on `allow`: create a keyring; none of the first
    login's projects, applications or activity is visible.
17. Create a project: download the kit, confirm, and `gv recover` with that
    kit on another machine reaches it. Cancel a second one after the
    download and see that its kit opens nothing.
18. With `enroll_origin` set and its port published: from a tagged device
    that is denied the UI port by ACL, `gv enroll` shows a code; the Apps
    page shows the same code; approve it; the token file is written at mode
    0600 and the service starts with it.
19. From that device, the UI port is still refused, and the enrolment port
    answers nothing but enrolment.
20. `gv enroll --replace` on that host: the old token stops working once
    the new one is written, and the environment's generation is unchanged.
