# On a Mac, in an Apple container

`gv-server` and `gv-web` in one Linux container, run by Apple's
[`container`](https://github.com/apple/container), with the Mac's own
Tailscale in front. The Mac is the tailnet host; the container holds the two
services and their data.

Read [docs/hosted-ui.md](../../docs/hosted-ui.md) first: while it is
unsealed, `gv-web` can decrypt, and so can anyone with root on this Mac.

```text
   tailnet ──▶ Tailscale on the Mac   (tailscale serve, TLS on the ts.net name)
                 │ :443                      │ :8443
                 ▼                           ▼
          127.0.0.1:8750              127.0.0.1:8751        the Mac's loopback
                 │      published ports      │
   ┌─────────────┼───────────────────────────┼─────────── container ──┐
   │        socat :18750                socat :18751   gateway only   │
   │             ▼                           ▼                        │
   │      gv-server 127.0.0.1:8750 ◀── gv-web 127.0.0.1:8751          │
   └──────────────────────────────────────────────────────────────────┘
```

## Running it

```sh
deploy/apple-container/gv-container build    # the image, from this checkout
deploy/apple-container/gv-container check    # writes web.toml, validates it
deploy/apple-container/gv-container init     # in a terminal: your login's keyring and its passphrase
deploy/apple-container/gv-container up       # starts it, and `tailscale serve`
```

Then open the address `up` prints, unseal, and add a delegation kit on the
keys page. `gv-container down` stops the container and removes both serve
mappings; `status` and `logs` say what is happening.

It keeps everything in `~/.galata-vault` (`GV_CONTAINER_HOME` moves it):

| Path | Holds |
|---|---|
| `config/web.toml` | `gv-web`'s configuration, written from this Mac's Tailscale name and login. Yours to edit: add logins to `allow` here |
| `data/gv-server/` | the vault database and its journal. **Back this up** |
| `data/gv-web/` | each login's sealed keyring under `users/`, the activity log, the throttle |

**Keyrings are per login** (0.7). `init` creates one for the first login on
`allow`, or for the login named (`gv-container init <login>`), before anyone
can claim it from a browser; `up` refuses until one exists. A data directory
from before 0.7 holds one store at the top of `data/gv-web/`, which `gv-web`
refuses: `gv-container adopt [login]` carries it over to that login once, by
renaming, and the same passphrase unseals it. `up` and `init` name the step
when it is due.

### Kept running by launchd

`gv-container run` does what `up` does, but keeps the container in the
foreground (`container run --rm`, no `-d`) and returns when the container
stops. Run it under a LaunchAgent with `RunAtLoad` and `KeepAlive`, and
launchd starts the vault at login and starts it again whenever it stops.
`run` re-applies both `tailscale serve` mappings on every start. A serve that
fails is logged and doesn't stop the vault, because hosts on this Mac read
`gv-server` over loopback.

On a Galata deployment, galata-datawatch installs that agent as
`com.galata.vault-hosted` (`scripts/install-services.sh vault-hosted`):

```sh
deploy/apple-container/gv-container down             # the copy `up` started, if any
../galata-datawatch/scripts/install-services.sh vault-hosted
```

`run` refuses while a container that `up` started is running, because that
container isn't the job's to stop. launchd retries every few seconds, so
`down` is enough to hand the vault over. The reverse also holds: while the
agent is loaded, `down` is undone within seconds. To stop the vault for good,
remove the agent (`install-services.sh --uninstall vault-hosted`).

The container comes up sealed after every start. **Services don't need it
unsealed**: a host with a token reads `gv-server` whether `gv-web` is sealed
or not ([docs/hosted-ui.md](../../docs/hosted-ui.md)). Unsealing is only for
a person using the UI.

`gv-container launchd` still prints the older agent, which runs `up` once at
login. That agent doesn't notice if the container stops afterwards, so
prefer `run`.

## What is different from a plain host

- **`server_connect`.** A container can resolve this Mac's `ts.net` name but
  cannot connect to it, so `gv-web` cannot reach the vault server by the
  address everyone else uses. `web.toml` therefore sets
  `server_connect = "http://127.0.0.1:8750"`: the server keeps its public
  name, which kits carry, and is dialled over the container's loopback.
- **A forwarder.** Both services listen on loopback only and will not do
  otherwise. A published port arrives on the container's own address, so
  `socat` carries each port to loopback, and accepts connections from the
  container's gateway (the Mac) and no other address. Another container on
  the same network is refused before it can send a request.
- **Ports are published on `127.0.0.1` only.** `container run -p 8751:…`
  with no address binds every interface of the Mac, which would put
  `gv-web` on your LAN with nothing in front of it to say who is asking.
  `gv-container` always passes `127.0.0.1:`.

## What that does to the threat model

Nothing new can decrypt. Two things change who can reach the loopback
ports, and so who can forge the identity header and see the unlock page
(the passphrase is still needed for anything else):

- **Any process on the Mac**, as before on any host.
- **Anything that can send from the container's gateway address.** On
  Apple's `container` that is the Mac itself.

The data directory is a bind mount, so its files are the Mac user's files:
FileVault and the account's own protection are what guard `keys.age` at
rest, on top of its passphrase.

## Not done here

- No enrolment port. `gv-container` publishes the vault server and the UI
  only. To let application hosts run `gv enroll`, add
  `enroll_origin = "https://<this Mac>.<tailnet>.ts.net:8444"` and
  `enroll_listen = "127.0.0.1:8752"` to `config/web.toml`, publish the
  container's port 8752 on this Mac's loopback as the script does for 8750
  and 8751, and run `tailscale serve --bg --https=8444 http://127.0.0.1:8752`
  ([deploy/README.md](../README.md#on-a-tailnet), step 3).
- No ACL change: who can reach ports 443 and 8443 on this Mac is your
  tailnet's policy. `gv-web` admits only the logins in `allow` either way.
- The container does not restart itself if it stops. Its supervisor does:
  run it with `gv-container run` under a KeepAlive LaunchAgent (above), not
  with `up`.
