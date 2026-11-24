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
| Who gets in | whoever holds the one-time link | an allow-listed Tailscale login, then the passphrase |
| Keys | the OS keychain | one file, encrypted under a passphrase, in memory only while unsealed |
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

Unknown keys are refused. So are a non-loopback `listen`, a missing or empty
`allow`, an `origin` that is not a bare `https://` origin, and a missing
`server`. `gv-web check --config …` reports every one of these, the data
directory's mode, and how long one passphrase check takes on the host,
without starting to serve.

## The sealed key store

**On disk.** `data_dir/keys.age` is the only place a key is written. It is an
[age](https://age-encryption.org/v1) passphrase encryption (scrypt, work
factor 18: 256 MiB and roughly a second per attempt) of a short text
document holding one line per key. Beside it, in the same 0700 directory:

| File | Holds | In clear |
|---|---|---|
| `keys.age` | every owner key the host holds | nothing |
| `state.toml`, `config.toml` | the owner API's local state: project and environment names, vault ids, pins, audit heads | names and ids, as on any machine that runs `gv` |
| `activity.log` | what was done through the UI | names; never a value |
| `throttle` | the wrong-passphrase count and the time of the next attempt | two numbers |
| `lock` | nothing; its lock keeps a second `gv-web` out | |

`gv-web` refuses to start if the directory is readable by its group or by
others, naming the directory and the mode it wants.

**Creating it.** `gv-web init` runs on the host, needs a terminal, asks for
the passphrase twice without echo, and writes an empty store. It refuses to
replace an existing one. The UI has no "create a passphrase" page: before
`init` it says the store must be initialised on the host and offers no form,
so nobody who opens it first can claim it. A passphrase is at least 12
characters.

**Unsealing.** Entering the passphrase decrypts the file into memory and
starts a session. While sealed, `gv-web` holds no owner key and refuses
everything that needs one. It seals again, dropping and zeroizing the keys,
after 15 minutes without a request (the page's liveness ping does not
count), when you press lock, when another browser unseals, and whenever the
process stops. It always starts sealed.

**Nothing while sealed, except for people.** Applications are unaffected:
they read with tokens from `gv-server`, which never needs these keys. Minting,
revoking and rotating wait until someone unseals, including after a reboot.

**Wrong passphrases.** Unlock and step-up share one counter. Each wrong
passphrase doubles the wait before the next attempt is evaluated (1 s, 2 s,
4 s … up to 15 minutes); during a wait even the right passphrase is not
evaluated, and the page says how long is left. An attempt is counted before
it is evaluated, and the count is a file, so stopping the service mid-guess
or restarting it buys nothing. The counter is global, not per identity: the
allow-list is a handful of people, and the guesser worth slowing is one who
is already past it.

**There is no reset.** A lost passphrase loses `keys.age`, not the vaults:
every key in it came from a kit, and the kits still work. Delete the data
directory, run `gv-web init`, and add the kits again.

**Keys come from kits.** The keys page uploads a recovery or delegation kit.
The browser reads the file and sends it once; `gv-web` parses it, adds its
key to the sealed store after a step-up, and keeps the kit nowhere else. A
kit for any server but the configured one is refused. A file that is not a
kit is refused without quoting it. The page lists each held key with its
path, its kind and what it reaches, never the key, and it says so when the
host holds a project key: **prefer a delegation kit for the subtree the host
needs** (`gv key export <path>`), because what the host holds is what a
compromise of the host costs. Removing a key takes it out of the sealed store
and changes nothing on the server. The hosted UI cannot create a project,
export a key or a kit, or rekey: those stay in `gv`.

## Access: the two gates

**The Tailscale identity.** `tailscale serve` adds `Tailscale-User-Login` to
each request it proxies for a user, and removes any copy a client sent.
`gv-web` serves a request only if that login is on `allow`, compared exactly.
Anything else gets `403` with an empty body, and a line in the activity log.

What the header proves, and what it does not:

- It is trustworthy only because nothing but `tailscale serve` can reach a
  loopback listener from the network. That is why `listen` cannot be changed
  to a routable address.
- **A process on the host can forge it**, by connecting to the loopback port
  itself. It still needs the passphrase, and a process running as the
  service's user is already outside what this defends
  ([threat model](threat-model.md#another-process-running-as-the-same-local-user)).
- A tagged device has no user, so it gets no header and is refused. Your
  application hosts should be tagged, and denied the UI port by ACL as well.
- The device is recorded as its tailnet address (`X-Forwarded-For`), not its
  name: the proxy does not send the name.

**The passphrase.** Being on the allow-list shows the unlock page and nothing
else. No vault data is served without a session, and a session starts only
from a right passphrase.

## Threats and controls

Tests are in `crates/gv/tests/cli_web.rs` unless a module is named; module
tests are under `crates/galata-vault/src/web/`.

| Threat | Control | Where tested |
|---|---|---|
| The host's disk or a backup is copied while sealed | Keys exist on disk only inside `keys.age`, encrypted under the passphrase at scrypt work factor 18. The data directory is 0700 and checked at start | `sealed.rs`: `round_trip_wrong_passphrase_and_nothing_in_clear`; `config.rs`: `a_data_directory_others_can_read_is_refused`; `keys_are_added_from_a_kit_removed_and_never_shown` |
| Someone on the tailnet who is not the owner opens the UI | The allow-list: `403`, empty body, recorded. No allow-list, no start | `only_allow_listed_tailscale_identities_are_served`; `config.rs`: `a_missing_or_empty_allow_list_is_refused` |
| The UI is exposed beyond `tailscale serve` (a routable listener, a misread flag) | Loopback only, refused at start with no override, and the bound address is checked again | `config.rs`: `a_routable_listen_address_is_refused_and_nothing_overrides_it` |
| Whoever opens a fresh install first sets the passphrase | The first passphrase is set by `gv-web init`, at a terminal on the host; the UI offers no form before that | `mod.rs`: `init_needs_a_terminal_and_writes_nothing_without_one`, `init_creates_an_empty_store_once`; `unsealing_starts_one_secure_session` |
| Guessing the passphrase through the UI | scrypt per attempt, a doubling wait shared by unlock and step-up, counted before evaluation and kept across restarts | `throttle.rs`: `the_wait_grows_and_resets`, `the_wait_survives_a_restart`; `wrong_passphrases_are_throttled_across_unlock_step_up_and_restart` |
| Another site in the same browser posts to the UI (CSRF) | The cookie is `SameSite=Strict`. Every `POST` needs `Origin` equal to the configured origin and `X-GV-UI: 1`. No CORS headers are sent. `GET` changes nothing | `every_request_is_checked_and_every_response_hardened` |
| Another name that resolves to the service (DNS rebinding, a second serve mapping) | An exact `Host` match against the configured origin's host, before any other processing; otherwise `421` with an empty body | same |
| The session cookie leaves over HTTP, or reaches another host or a script | `__Host-gvweb`: `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`. A cookie presented under another login is refused | `unsealing_starts_one_secure_session`; `every_request_is_checked_and_every_response_hardened` |
| Two sessions, or a forgotten one elsewhere | One session. A new unseal ends the one before and cancels its pending step-up | `unsealing_starts_one_secure_session` |
| An unattended session | Sealed after 15 minutes without a request; pings do not count. Sealed on lock and on stop | `the_store_seals_on_lock_when_idle_and_on_restart` |
| XSS through vault content (names, values, config bodies) | `maud` escapes every interpolation. The CSP is `default-src 'none'` with `script-src 'self'` and `style-src 'self'`: no inline script, no `style` attribute anywhere. Sent on every response, refusals included | `every_request_is_checked_and_every_response_hardened`; `config_documents_are_edited_with_the_version_that_was_read` |
| A script in the page, or a page-side bug, performs a critical operation | Mint, revoke, rotate, environment delete, and adding or removing a key take effect only after a step-up. The operation is parsed and held by `gv-web`; the confirmation carries an id and the passphrase and nothing else is read. One pending at a time; it lapses after two minutes | `stepup.rs`: `confirmation_performs_the_stored_operation_whatever_the_request_carries`; `critical_operations_wait_for_the_passphrase` |
| A token left on the host, or fetched twice | A minted token is held in memory, handed to the page once, and dropped on collection, on acknowledgement, after two minutes, or when the session ends. Nothing writes one to a file or clipboard on the host: no such route exists | `critical_operations_wait_for_the_passphrase` |
| Revoking a token whose keys still work | Revoking any token but `meta` rotates the vault in the same step, and the step-up says so | same |
| A remote caller uses the UI to take a key off the host, or to re-root a project | No route creates a project, exports a key or a kit, or rekeys | `no_page_offers_a_change_of_key_custody` |
| A value or credential in a URL | Only the query keys `name`, `with` and `all` are accepted, and none may contain `gvt1_` or `gvk1_` | `every_request_is_checked_and_every_response_hardened`; `browser/http.rs` unit tests |
| A client that opens a connection and sends nothing, or sends too much | The front reads headers and body under time limits and a 64 KiB body limit; the thread that holds the keys only ever sees complete requests | `a_stalled_client_delays_nobody_and_an_oversized_body_is_refused` |
| A malicious or rolled-back vault server | Unchanged from `gv`: the owner API verifies everything. A rewound or forged audit chain is reported as a failure, not shown as verified; a rolled-back listing is refused | `a_forged_or_rewound_server_answer_is_an_integrity_failure` |
| The activity log leaks what it describes | A record has no field for a value, a config body, a token or a passphrase; it holds names, and stays in the 0700 directory | `a_full_session_leaks_no_key_and_shows_values_only_when_asked`; `critical_operations_wait_for_the_passphrase`; `keys_are_added_from_a_kit_removed_and_never_shown` |
| The vault server gains decryption code or HTML | `gv-server` is unchanged. The linkage guard fails if the `server` feature set links the page crates or a serving module names `crate::web` | `scripts/check-linkage.sh` (plant `web`), `scripts/check-all.sh` |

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

`data_dir/activity.log` holds one JSON object per line: the time, the
Tailscale login, the device's tailnet address, the action, its target and
the result. It records each unseal and seal (with why), each refused
identity, each reveal, copy and opened config, each write, delete, restore
and config save, each step-up attempt and how it ended, each critical
operation, and what became of each minted token. The activity page lists it
newest first and narrows it to reveals, changes or step-ups.

- **It holds names in clear** (environments, secret and config names), which
  is why it lives in the 0700 directory and is served only to an unsealed
  session. It never holds a value, a config body, a token or a passphrase.
- **It is not the audit chain.** The chain is kept by `gv-server`, covers
  every client, and is verified against the head the host stored last time;
  it is under each environment's audit tab, and the page says when it does
  not verify. The activity log is this host's own account of its UI. Root on
  the host can edit it, and it is not rotated: it grows.

## Residual risks, accepted

- **Root on the host, while unsealed, owns every held project.** So does a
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
- **A local process can forge the identity header.** It needs the passphrase
  for anything else, and can add false "refused identity" lines to the
  activity log.
- **The data directory holds names in clear** while sealed: `state.toml` and
  the activity log.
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
3. From an allowed device, before `gv-web init`: the page says to initialise
   on the host and has no passphrase field.
4. After `init`: a wrong passphrase is refused without saying how; a second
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
