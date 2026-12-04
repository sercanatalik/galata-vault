//! The pages only the hosted shell has: the sealed and uninitialised
//! states, config documents, the keys the host holds, and the activity log.
//! Everything else is `crate::browser::pages`, shared with `gv ui`. As
//! there, maud escapes every interpolation and no `style` attribute appears.

use maud::{Markup, html};
use serde_json::json;

use super::activity::{Kind, Record};
use super::apps::{AppEntry, Expiry, expiry};
use super::enroll::Waiting;
use crate::Entry;
use crate::browser::http::encode;
use crate::browser::pages::{
    ALERT, EYE, Frame, KEY, LOCK, PLUS, TERMINAL, TRASH, ago, crumb, env_head, env_url,
    hosted_standalone, icon, layout, state_card, tabs,
};
use crate::cli::util::fmt_time;
use crate::proto::api::VaultStatus;

fn identity(login: &str, device: &str) -> Markup {
    html! {
        div.chip title="the Tailscale identity this request came from" {
            span.dot.ok {} span.b { (login) } span.muted.mono.small { (device) }
        }
    }
}

/// `/` while sealed: the passphrase, and nothing from any vault.
pub fn unlock(bin: &str, login: &str, device: &str, wait: Option<&str>) -> Markup {
    hosted_standalone(
        bin,
        "sealed",
        "unlock",
        identity(login, device),
        html! {
            form.card.state data-unlock-form {
                div.state-icon { (icon(LOCK)) }
                div.state-title { "sealed" }
                div.state-body {
                    "the keys on this host are encrypted under a passphrase, and " (bin) " holds none of them now. "
                    "unsealing loads them into its memory for this browser's session; they are sealed again after 15 minutes idle, when you lock, and whenever the service stops."
                }
                label.field {
                    span { "passphrase" }
                    input.input type="password" name="passphrase" required autofocus autocomplete="current-password" spellcheck="false";
                }
                div.form-error data-form-error hidden[wait.is_none()] {
                    @if let Some(w) = wait {
                        "wrong passphrases were entered: the next attempt is evaluated in " (w)
                    }
                }
                div.df { button.btn.sm type="submit" { "unseal" } }
                div.state-how {
                    span.muted.small { "applications are unaffected while this is sealed: they read with tokens from the vault server, which never needs these keys. minting, revoking and rotating wait until someone unseals." }
                }
            }
        },
    )
}

/// `/` for an allow-listed login that has no keyring: it creates its own,
/// under a passphrase it enters twice. Only that login is ever served this
/// page, so only that login can claim the keyring.
pub fn create_keyring(bin: &str, login: &str, device: &str) -> Markup {
    hosted_standalone(
        bin,
        "no keyring",
        "create",
        identity(login, device),
        html! {
            form.card.state data-create-form {
                div.state-icon { (icon(KEY)) }
                div.state-title { "create your keyring" }
                div.state-body {
                    span.b { (login) } " has no keyring on this host yet. a keyring holds the keys of your projects, encrypted under a passphrase only you know; no other login can open it, and yours opens no other."
                }
                label.field {
                    span { "passphrase" }
                    input.input type="password" name="passphrase" required autofocus autocomplete="new-password" spellcheck="false";
                }
                label.field {
                    span { "passphrase, again" }
                    input.input type="password" name="again" required autocomplete="new-password" spellcheck="false";
                }
                div.form-error data-form-error hidden {}
                div.df { button.btn.sm type="submit" { "create keyring" } }
                div.state-how {
                    span.muted.small { "there is no reset: a lost passphrase loses this keyring, not the vaults, which are still reachable with their kits. the operator can also create it at a terminal on the host: " span.mono { (bin) " init --login " (login) } }
                }
            }
        },
    )
}

/// A login directory that could not be opened: not this login's, or
/// readable by others. Nothing from it is served.
pub fn broken_keyring(bin: &str, login: &str, device: &str, why: &str) -> Markup {
    hosted_standalone(
        bin,
        "keyring not opened",
        "broken",
        identity(login, device),
        state_card(
            TERMINAL,
            "this keyring was not opened",
            why,
            html! { span { "it is fixed on the host, not from this page" } },
        ),
    )
}

/// A config document, opened for editing.
pub struct ConfigView<'a> {
    pub name: &'a str,
    pub version: u64,
    pub format: &'static str,
    pub body: &'a str,
}

const FORMATS: [&str; 4] = ["toml", "json", "yaml", "text"];

fn config_url(env: &str, name: &str) -> String {
    format!("/e/{env}/configs?name={}", encode(name))
}

/// The configs tab: every document with its format and version, and one
/// open in the editor when `open` is set.
pub fn configs(
    f: &Frame,
    env: &str,
    items: &[(Entry, Option<&'static str>)],
    open: Option<&ConfigView<'_>>,
    status: Option<&VaultStatus>,
) -> Markup {
    let body = html! {
        section.card.panel {
            (env_head(env, status, html! {
                button.btn.xs type="button" data-open="add-config" { (icon(PLUS)) "new document" }
            }))
            (tabs(f, env, "configs"))
            div.grid.t-configs {
                div.th { div { "name" } div { "format" } div { "ver" } div { "updated" } div.r { "size" } div {} }
                @for (i, format) in items {
                    div.trow.on[open.is_some_and(|o| o.name == i.name)] {
                        div.mono.b { (i.name) }
                        div { span.badge.secondary { (format.unwrap_or("?")) } }
                        div { "v" (i.version) }
                        div.muted { (ago(i.updated_at)) }
                        div.muted.r { (i.size) " B" }
                        div.acts { a.btn.xs.ghost href=(config_url(env, &i.name)) { (icon(EYE)) "open" } }
                    }
                }
                @if items.is_empty() { div.empty { "no config documents yet" } }
            }
            @if let Some(o) = open {
                form.editor data-form="/api/config/save" data-keep {
                    input type="hidden" name="env" value=(env);
                    input type="hidden" name="name" value=(o.name);
                    input type="hidden" name="expected" value=(o.version);
                    div.row {
                        span.mono.b { (o.name) }
                        span.muted { "v" (o.version) }
                        select.input.sm name="format" {
                            @for fmt in FORMATS { option value=(fmt) selected[fmt == o.format] { (fmt) } }
                        }
                        span.push.btns {
                            a.btn.sm.ghost href=(env_url(env, "configs")) { "close" }
                            button.btn.sm type="submit" { "save as v" (o.version + 1) }
                        }
                    }
                    textarea.input.doc name="body" rows="18" spellcheck="false" autocomplete="off" { (o.body) }
                    div.form-error data-form-error hidden {}
                    div.muted.small { "saving writes a new version, and is refused if someone saved after v" (o.version) " was read. a body that does not parse, or that holds a token or a key, is refused before anything is sent." }
                }
            }
            div.cf {
                span { (items.len()) @if items.len() == 1 { " document" } @else { " documents" } }
                span.push { "an opened document is in this page, like a revealed value, and opening one is recorded in the activity log" }
            }
        }
        div.scrim.modal data-modal="add-config" hidden {
            form.dialog.wide data-form="/api/config/save" {
                input type="hidden" name="env" value=(env);
                div {
                    div.dt { "New config document in " (env) }
                    div.dd { "the body travels in this request only, and " (f.product()) " encrypts it before it reaches the server." }
                }
                div.row {
                    label.field.grow { span { "name" } input.input name="name" required autocomplete="off" spellcheck="false"; }
                    label.field { span { "format" } select.input name="format" { @for fmt in FORMATS { option value=(fmt) { (fmt) } } } }
                }
                label.field { span { "body" } textarea.input.doc name="body" required rows="10" autocomplete="off" spellcheck="false" {} }
                div.form-error data-form-error hidden {}
                div.df {
                    button.btn.sm.ghost type="button" data-close { "cancel" span.kbd { "esc" } }
                    button.btn.sm type="submit" { "save" }
                }
            }
        }
    };
    layout(f, env, crumb(env), body)
}

/// A key the host holds: where it sits, what kind it is, what it reaches.
pub struct HeldKey {
    pub path: String,
    /// The project's own key: the host owns the whole project.
    pub project: bool,
    pub reaches: Vec<String>,
}

/// The keys page. Never a key: only what each one is and reaches.
pub fn keys(f: &Frame, held: &[HeldKey], server: &str) -> Markup {
    let body = html! {
        section.card.panel {
            div.ch {
                div.ct { "keys held on this host" }
                div.cd { "each sits in the sealed store, encrypted under the passphrase. the page shows what a key reaches, never the key, and there is no way to export one from here." }
                div.ca {
                    span.muted.small { "kits for " span.mono { (server) } " only" }
                }
            }
            @if held.iter().any(|k| k.project) {
                div.pad.first {
                    div.alert.amber {
                        (icon(ALERT))
                        div.at { "this host holds a project key" }
                        div.ad { "a project key owns the whole project: every environment in it, now and later. if this host only needs part of one, export a delegation kit for that subtree with " span.mono { "gv kit export" } ", add it here, and remove the project key: a compromise of the host then costs that subtree, not the project." }
                    }
                }
            }
            div.grid.t-keys {
                div.th { div { "path" } div { "kind" } div { "reaches" } div {} }
                @for k in held {
                    div.trow {
                        div.path { (icon(KEY)) span.mono.b { (k.path) } }
                        div {
                            @if k.project { span.badge.destructive { "project key" } } @else { span.badge.secondary { "delegation kit" } }
                        }
                        div.muted.mono.small { (k.reaches.join(", ")) }
                        div.acts {
                            button.btn.xs.ghost.danger type="button"
                                data-confirm-api="/api/key/remove"
                                data-body=(json!({ "path": k.path }).to_string())
                                data-title=(format!("Remove the key for {}", k.path)) {
                                (icon(TRASH)) "remove"
                            }
                        }
                    }
                }
                @if held.is_empty() { div.empty { "no keys yet: add a recovery or delegation kit below" } }
            }
            div.cf.stack {
                form.inline data-kit-form {
                    input.input.sm type="file" name="kit" required;
                    button.btn.xs type="submit" { (icon(PLUS)) "add a key from a kit" }
                    span.muted.small { "the kit is read in this browser, sent once, and kept nowhere but the sealed store · removing a key changes nothing on the server" }
                }
                form.inline data-form="/api/passphrase" {
                    input.input.sm type="password" name="current" placeholder="current passphrase" required autocomplete="current-password";
                    input.input.sm type="password" name="new" placeholder="new passphrase" required autocomplete="new-password";
                    input.input.sm type="password" name="again" placeholder="new passphrase, again" required autocomplete="new-password";
                    button.btn.xs.outline type="submit" { "change passphrase" }
                    span.form-error data-form-error hidden {}
                }
            }
        }
    };
    layout(f, "keys", html! { span.b { "keys" } }, body)
}

/// An enrolled application, and whether the server still registers its
/// token.
pub struct AppRow {
    pub app: AppEntry,
    /// The token was revoked somewhere else.
    pub gone: bool,
}

/// `2026-12-04`, from seconds since the epoch.
fn date(ts: i64) -> String {
    fmt_time(ts).chars().take(10).collect()
}

/// The Apps page: enrolment requests waiting for a person, and the
/// applications this login enrolled. It never shows a token: an enrolled
/// token goes to its host encrypted, and nowhere else.
pub fn apps(
    f: &Frame,
    enroll_origin: Option<&str>,
    waiting: &[Waiting],
    rows: &[AppRow],
    envs: &[String],
    now: i64,
) -> Markup {
    let body = html! {
        section.card.panel {
            div.ch {
                div.ct { "applications" }
                div.cd { "a host asks for its token with " span.mono { "gv enroll" } " and shows a code. approve it here and the token goes to that host encrypted to a key only it holds: it is shown in no page, copied to no clipboard and typed by nobody." }
                div.ca {
                    @match enroll_origin {
                        Some(origin) => span.muted.small { "hosts enrol at " span.mono { (origin) } },
                        None => span.muted.small data-enrol-off { "enrolment is off" },
                    }
                }
            }
            @match enroll_origin {
                None => div.pad.first {
                    div.alert {
                        (icon(TERMINAL))
                        div.at { "enrolment is off" }
                        div.ad { "this service has no " span.mono { "enroll_origin" } " configured, so it opens no enrolment listener and no host can ask. applications enrolled earlier keep working: they read with their tokens from the vault server." }
                    }
                },
                Some(origin) => {
                    div.sub.pad.first { "waiting for an answer" }
                    div.grid.t-apps {
                        div.th { div { "application" } div { "from" } div { "code" } div { "asked" } }
                        @for w in waiting {
                            div.trow data-request=(w.id) {
                                div.path { (icon(TERMINAL)) span.mono.b { (w.name) } }
                                div.muted.mono.small { (w.address) }
                                div { span.mono.b data-code { (w.code) } @if w.conflict { " " span.badge.destructive { "conflict" } } }
                                div.muted.small { (w.age.as_secs() / 60) " min ago" }
                            }
                            div.trow.approve {
                                @if w.conflict {
                                    div.alert.fail {
                                        (icon(ALERT))
                                        div.at { "two requests show this code" }
                                        div.ad { "the code no longer says which host is which, so neither can be approved. dismiss both and run " span.mono { "gv enroll" } " again on the host." }
                                    }
                                } @else if envs.is_empty() {
                                    span.muted.small { "your keyring holds no environment to grant: add a key first" }
                                } @else {
                                    form.inline data-confirm-form="/api/enroll/approve" {
                                        input type="hidden" name="request" value=(w.id);
                                        select.input.sm name="env" aria-label="environment" {
                                            @for e in envs { option value=(e) { (e) } }
                                        }
                                        select.input.sm name="scope" aria-label="scope" {
                                            option value="read" { "read" }
                                            option value="config" { "config" }
                                            option value="append" { "append" }
                                            option value="meta" { "meta" }
                                        }
                                        input.input.sm name="only" placeholder="only these names (optional)" autocomplete="off" spellcheck="false";
                                        select.input.sm name="ttl" aria-label="lifetime" {
                                            option value="30d" { "30 days" }
                                            option value="90d" selected { "90 days" }
                                            option value="365d" { "1 year" }
                                        }
                                        @if let Some(old) = &w.replaces {
                                            label.muted.small {
                                                input type="checkbox" name="replace" checked;
                                                " replaces token " span.mono { (old.chars().take(8).collect::<String>()) }
                                            }
                                        }
                                        button.btn.xs type="submit" { "approve: the code matches" }
                                    }
                                }
                                button.btn.xs.ghost.danger type="button"
                                    data-api="/api/enroll/dismiss"
                                    data-body=(json!({ "request": w.id }).to_string()) {
                                    "dismiss"
                                }
                            }
                        }
                        @if waiting.is_empty() {
                            div.empty { "nobody is asking. on a host: " span.mono { "gv enroll --at " (origin) " --name <app> --out <token file>" } }
                        }
                    }
                }
            }
            div.sub.pad { "enrolled by you" }
            div.grid.t-apps {
                div.th { div { "application" } div { "grant" } div { "expires" } div {} }
                @for r in rows {
                    @let a = &r.app;
                    @let (days, state) = expiry(a.expires_at, now);
                    div.trow data-enrolled=(a.token_id) {
                        div.path {
                            (icon(TERMINAL)) span.mono.b { (a.name) }
                            span.muted.mono.small { " " (a.address) }
                        }
                        div {
                            span.mono { (a.env) } " · " (a.scope)
                            @if !a.only.is_empty() { span.muted.small { " · only " (a.only.join(", ")) } }
                            span.muted.mono.small { " · " (a.token_id.chars().take(8).collect::<String>()) }
                        }
                        div {
                            @if r.gone {
                                span.badge.secondary { "revoked elsewhere" }
                            } @else {
                                span.mono { (date(a.expires_at)) } " · " (days) " days · "
                                @match state {
                                    Expiry::Ok => span.badge.secondary data-expiry { (state.label()) },
                                    _ => span.badge.destructive data-expiry { (state.label()) },
                                }
                            }
                        }
                        div.acts {
                            button.btn.xs.ghost.danger type="button"
                                data-confirm-api="/api/revoke"
                                data-body=(json!({ "env": a.env, "id": a.token_id }).to_string())
                                data-title=(format!("Revoke {}'s token", a.name)) {
                                (icon(TRASH)) "revoke"
                            }
                        }
                    }
                    @if !a.reported && a.problem.is_none() && !r.gone {
                        div.trow.note { span.muted.small { "its host collected the token and has not reported it written to its file" } }
                    }
                    @if let Some(p) = &a.problem {
                        div.trow.note { div.alert.fail { (icon(ALERT)) div.at { "needs you" } div.ad { (p) } } }
                    }
                    @if let (Some(old), Some(why)) = (&a.old_token, &a.old_state) {
                        div.trow.note data-old-token=(old) {
                            div.alert.amber { (icon(ALERT)) div.at { "the token it replaced, " span.mono { (old.chars().take(8).collect::<String>()) } } div.ad { (why) } }
                        }
                    }
                }
                @if rows.is_empty() { div.empty { "no application enrolled by this login yet" } }
            }
            div.cf {
                span.muted.small { "to replace a token before it expires, run " span.mono { "gv enroll --replace" } " on its host: the old token is revoked, without rotating, once the host has the new one · revoking here rotates the environment, as any revocation does" }
            }
        }
    };
    layout(f, "apps", html! { span.b { "apps" } }, body)
}

fn kind_text(k: Kind) -> &'static str {
    match k {
        Kind::Session => "session",
        Kind::Reveal => "reveal",
        Kind::Change => "change",
        Kind::StepUp => "step-up",
    }
}

/// A result worth the eye: something was refused, failed, lapsed or was left
/// behind. "asked", "passed", "collected" and a seal's reason are not.
fn went_wrong(result: &str) -> bool {
    ["refused", "failed", "lapsed", "cancelled", "not collected"]
        .iter()
        .any(|p| result.starts_with(p))
}

/// The filter that shows the host's refused identities instead of this
/// login's own activity.
pub const REFUSALS: &str = "refusals";

/// The activity page, newest first.
pub fn activity(f: &Frame, records: &[Record], filter: Option<&str>) -> Markup {
    let chip = |name: &str, href: &str, on: bool| {
        html! { a.chip.on[on] href=(href) { (name) } }
    };
    let body = html! {
        section.card.panel {
            div.ch {
                div.ct { "activity" }
                div.cd { "what your login did through this UI. it holds names, never a value, a config body, a token, a key or the passphrase, and no other login's activity is listed here. it is this host's own record: the verified audit chain is under each environment's audit tab. refusals are the host's: every identity that was turned away, whoever it claimed to be." }
            }
            div.chips.first {
                (chip("all", "/activity", filter.is_none()))
                (chip("reveals", "/activity/reveals", filter == Some("reveals")))
                (chip("changes", "/activity/changes", filter == Some("changes")))
                (chip("step-ups", "/activity/step-ups", filter == Some("step-ups")))
                (chip("refusals", "/activity/refusals", filter == Some(REFUSALS)))
            }
            div.grid.t-activity {
                div.th { div { "time" } div { "who" } div { "kind" } div { "action" } div { "target" } div { "result" } }
                @for r in records {
                    div.trow.warn[went_wrong(&r.result)] {
                        div.muted { (fmt_time(r.ts)) }
                        div { span { (r.login) } " " span.muted.mono.small { (r.device) } }
                        div.muted { (kind_text(r.kind)) }
                        div.mono.small { (r.action) }
                        div.mono { (r.target) }
                        div.amber[went_wrong(&r.result)] { (r.result) }
                    }
                }
                @if records.is_empty() { div.empty { "nothing recorded yet" } }
            }
            div.cf {
                span { (records.len()) " records shown, newest first" }
                span.push { "the log is a file in the data directory, readable only by the service's user" }
            }
        }
    };
    layout(f, "activity", html! { span.b { "activity" } }, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::pages::Shell;

    fn frame() -> Frame {
        Frame {
            bin: "gv-web",
            rail: Vec::new(),
            active: None,
            shell: Shell::Hosted {
                login: "owner@example.com".into(),
                device: "100.64.0.7".into(),
                seals_in: 900,
            },
        }
    }

    #[test]
    fn the_sealed_page_asks_for_one_passphrase_and_creation_for_two() {
        let sealed = unlock("gv-web", "owner@example.com", "100.64.0.7", None).into_string();
        assert!(sealed.contains("type=\"password\"") && sealed.contains("data-unlock-form"));
        assert!(sealed.contains("owner@example.com") && sealed.contains("100.64.0.7"));
        assert!(sealed.contains("applications are unaffected"));
        let waiting = unlock("gv-web", "o", "d", Some("8 s")).into_string();
        assert!(waiting.contains("evaluated in 8 s"));

        let bare = create_keyring("gv-web", "owner@example.com", "100.64.0.7").into_string();
        assert!(bare.contains("data-create-form") && !bare.contains("data-unlock-form"));
        assert_eq!(bare.matches("type=\"password\"").count(), 2);
        assert!(bare.contains("gv-web init --login owner@example.com"));
        assert!(bare.contains("there is no reset"));

        let broken = broken_keyring("gv-web", "o@example.com", "d", "<b>why</b>").into_string();
        assert!(!broken.contains("<form") && !broken.contains("type=\"password\""));
        assert!(broken.contains("&lt;b&gt;why") && !broken.contains("<b>why"));
    }

    #[test]
    fn the_keys_page_flags_a_project_key_and_shows_no_key() {
        let held = [
            HeldKey {
                path: "acme".into(),
                project: true,
                reaches: vec!["acme".into(), "acme/dev".into()],
            },
            HeldKey {
                path: "beta/<i>prod".into(),
                project: false,
                reaches: vec!["beta/<i>prod".into()],
            },
        ];
        let page = keys(&frame(), &held, "https://vault.example.ts.net").into_string();
        assert!(page.contains("this host holds a project key"));
        assert!(page.contains("delegation kit") && page.contains("acme/dev"));
        assert!(page.contains("/api/key/remove") && page.contains("data-kit-form"));
        assert!(page.contains("beta/&lt;i&gt;prod") && !page.contains("<i>prod"));
        assert!(!page.contains("gvk1_"));
        let none = keys(&frame(), &held[1..], "s").into_string();
        assert!(!none.contains("this host holds a project key"));
    }

    #[test]
    fn the_activity_page_lists_and_narrows() {
        let records = [Record {
            ts: 1_700_000_000,
            login: "owner@example.com".into(),
            device: "100.64.0.7".into(),
            kind: Kind::StepUp,
            action: "step-up".into(),
            target: "mint a read token for acme/<b>dev".into(),
            result: "refused".into(),
        }];
        let page = activity(&frame(), &records, Some("step-ups")).into_string();
        for href in [
            "/activity",
            "/activity/reveals",
            "/activity/changes",
            "/activity/step-ups",
            "/activity/refusals",
        ] {
            assert!(page.contains(&format!("href=\"{href}\"")), "{href}");
        }
        assert!(page.contains("chip on\" href=\"/activity/step-ups\""));
        assert!(page.contains("refused") && page.contains("acme/&lt;b&gt;dev"));
        assert!(page.contains("trow warn"), "a refusal is marked");
        assert!(went_wrong("not collected: lapsed") && went_wrong("cancelled: sealed"));
        assert!(!went_wrong("ok") && !went_wrong("passed") && !went_wrong("asked"));
        assert!(!went_wrong("collected") && !went_wrong("idle"));
        assert!(!page.contains("<b>dev"));
    }

    #[test]
    fn the_apps_page_states_each_expiry_and_never_a_token() {
        let now = 1_800_000_000;
        let day = 86_400;
        let app = |name: &str, left: i64| AppRow {
            app: AppEntry {
                name: name.into(),
                env: "acme/prod".into(),
                token_id: format!("{:032x}", left + 7),
                scope: "read".into(),
                only: vec!["DB_URL".into()],
                expires_at: now + left,
                enrolled_at: now - day,
                address: "100.64.0.40".into(),
                reported: true,
                old_token: None,
                old_state: None,
                problem: None,
            },
            gone: false,
        };
        let rows = [
            app("thirty", 30 * day),
            app("twentynine", 29 * day),
            app("lapsed", 0),
        ];
        let page = apps(
            &frame(),
            Some("https://v.example:8444"),
            &[],
            &rows,
            &[],
            now,
        )
        .into_string();
        let state = |name: &str| {
            let row = page.split(&format!(">{name}<")).nth(1).unwrap();
            let badge = row.split("data-expiry>").nth(1).unwrap();
            badge.split('<').next().unwrap().to_owned()
        };
        assert_eq!(state("thirty"), "ok");
        assert_eq!(state("twentynine"), "WARN");
        assert_eq!(state("lapsed"), "EXPIRED");
        assert!(page.contains("30 days") && page.contains("29 days") && page.contains("0 days"));
        assert!(page.contains(&date(now + 30 * day)), "the date is shown");
        assert!(page.contains("only DB_URL") && page.contains("100.64.0.40"));
        assert!(!page.contains("gvt1_"));
        assert!(page.contains("data-confirm-api=\"/api/revoke\""));

        // A request with a hostile name is text; a conflict cannot be
        // approved; off says so and offers nothing.
        let waiting = [Waiting {
            id: "r1".into(),
            name: "<b>app".into(),
            address: "100.64.0.41".into(),
            code: "ABCD-EFGH".into(),
            public: "age1x".into(),
            replaces: None,
            age: std::time::Duration::from_secs(125),
            conflict: true,
        }];
        let envs = ["acme/prod".to_owned()];
        let page = apps(
            &frame(),
            Some("https://v.example:8444"),
            &waiting,
            &[],
            &envs,
            now,
        )
        .into_string();
        assert!(page.contains("&lt;b&gt;app") && !page.contains("<b>app"));
        assert!(page.contains("ABCD-EFGH") && page.contains("2 min ago"));
        assert!(page.contains("two requests show this code"));
        assert!(
            !page.contains("/api/enroll/approve"),
            "a conflict offers no approval"
        );
        assert!(page.contains("/api/enroll/dismiss"));
        let off = apps(&frame(), None, &waiting, &[], &envs, now).into_string();
        assert!(off.contains("data-enrol-off") && !off.contains("ABCD-EFGH"));
        assert!(!off.contains("/api/enroll/"));
    }

    #[test]
    fn the_config_editor_carries_the_version_it_read() {
        let view = ConfigView {
            name: "app",
            version: 4,
            format: "toml",
            body: "a = \"</textarea><script>x</script>\"",
        };
        let page = configs(&frame(), "acme/dev", &[], Some(&view), None).into_string();
        assert!(page.contains("name=\"expected\" value=\"4\""));
        assert!(page.contains("save as v5"));
        assert!(page.contains("value=\"toml\" selected"));
        assert!(
            !page.contains("<script>x</script>"),
            "a body is text, never markup"
        );
    }
}
