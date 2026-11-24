//! `gv-web --config /etc/galata-vault/web.toml`: serve the vault UI on
//! loopback, behind `tailscale serve`.
//! `gv-web check --config …`: validate the configuration and the data
//! directory, then exit.
//! `gv-web init --config …`: create the sealed key store and set its
//! passphrase, at this host's terminal.
//! `gv-web --print-service systemd --config …`: print a service definition.
//!
//! Everything is `galata_vault::web`.

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    galata_vault::web::main(&args)
}
