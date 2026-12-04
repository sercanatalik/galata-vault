//! `gv enroll`: this host asks a hosted UI for its token, and a person
//! approves it there. The token arrives encrypted to a key made here for
//! the purpose, and goes from this process into a file at mode 0600. It is
//! never printed, and it needs no token and no owner key to ask.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use zeroize::Zeroizing;

use super::context::Context;
use super::fsutil;
use super::util::fmt_time;
use crate::enroll::{
    COLLECT, Claim, Collected, DONE, HostKey, MARKER, Outcome, REQUEST, Request, Requested,
};
use crate::keys::TokenKeys;

/// How often the outcome is asked for.
const POLL: Duration = Duration::from_secs(1);
/// How many answers in a row may fail before giving up: a proxy restart is
/// ridden out, a service that is gone is not.
const MAX_FAILURES: u32 = 5;
// A collection that times out here is not lost: the service puts a grant
// back when its answer could not be delivered, and the next ask gets it.

struct Http {
    agent: ureq::Agent,
    at: String,
}

impl Http {
    fn new(at: &str) -> Http {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            // The service answers one request at a time, and a passphrase
            // check ahead of this one can take a while on a small host.
            .timeout_global(Some(Duration::from_secs(60)))
            // Explicitly: ureq's default reads the proxy from the environment.
            .proxy(None)
            .user_agent(concat!("gv-enroll/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Http {
            agent,
            at: at.to_owned(),
        }
    }

    /// POST `body` to `route`: the status, and the answer's text.
    fn post<B: serde::Serialize>(&self, route: &str, body: &B) -> anyhow::Result<(u16, String)> {
        let bytes = serde_json::to_vec(body)?;
        let mut resp = self
            .agent
            .post(format!("{}{route}", self.at))
            .header("content-type", "application/json")
            .send(&bytes[..])
            .map_err(|e| anyhow::anyhow!("cannot reach {}: {e}", self.at))?;
        let status = resp.status().as_u16();
        let text = resp
            .body_mut()
            .with_config()
            .limit(64 * 1024)
            .read_to_string()
            .unwrap_or_default();
        Ok((status, text))
    }
}

/// The message of an error body, if it is one of ours.
fn said(text: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    Some(v.get("message")?.as_str()?.to_owned())
}

/// The id of the token in `path`, to ask for its replacement.
fn held_token(path: &Path) -> anyhow::Result<String> {
    fsutil::require_private(path)?;
    let text = Zeroizing::new(
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
    );
    let token = TokenKeys::parse(text.trim()).map_err(|_| {
        anyhow::anyhow!(
            "{} does not hold a token, so there is nothing to replace; nothing was sent",
            path.display()
        )
    })?;
    Ok(token.id().to_hex())
}

pub fn enroll(
    ctx: &mut Context,
    at: &str,
    name: &str,
    out: &Path,
    replace: bool,
) -> anyhow::Result<()> {
    // Everything that can be refused is refused before anything is sent.
    let at = crate::proto::url::validate_server_url(at).map_err(|why| {
        anyhow::anyhow!(
            "--at {at}: {}; nothing was sent",
            why.replace("the server URL", "the enrolment address")
        )
    })?;
    crate::enroll::check_name(name)
        .map_err(|e| anyhow::anyhow!("--name: {e}; nothing was sent"))?;
    let exists = out.exists();
    if exists && !replace {
        bail!(
            "{} already exists; nothing was sent. pass --replace to ask for a replacement of the token in it",
            out.display()
        );
    }
    let replaces = if exists { Some(held_token(out)?) } else { None };
    let dir = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_owned(),
        _ => PathBuf::from("."),
    };
    if !dir.is_dir() {
        bail!("{} is not a directory; nothing was sent", dir.display());
    }

    let key = HostKey::generate();
    let http = Http::new(&at);
    let (status, text) = http.post(
        REQUEST,
        &Request {
            v: MARKER.to_owned(),
            name: name.to_owned(),
            public: key.public(),
            replaces,
        },
    )?;
    let asked: Requested = match status {
        200 => serde_json::from_str(&text)
            .map_err(|_| anyhow::anyhow!("{at} did not answer as an enrolment address does"))?,
        400 | 429 => bail!(
            "{at} refused the request: {}",
            said(&text).unwrap_or_else(|| format!("HTTP {status}"))
        ),
        _ => bail!(
            "{at} answered HTTP {status}: it is not an enrolment address. it is the hosted UI's `enroll_origin`, a port of its own"
        ),
    };
    crate::enroll::check_marker(&asked.v)?;
    ctx.say(&format!(
        "asked {at} for a token for {name}\n\n    code  {}\n\nopen the Apps page of the hosted UI, check that the request shows this code, and approve it.\nwaiting up to {} minutes",
        key.code(),
        asked.expires_in.div_ceil(60)
    ));

    let claim = Claim {
        v: MARKER.to_owned(),
        id: asked.id,
        collect_secret: asked.collect_secret,
    };
    // A little longer than the request lives, so its lapse is heard from
    // the service and not guessed here.
    let deadline = Instant::now() + Duration::from_secs(asked.expires_in + 180);
    let mut failures = 0;
    let sealed = loop {
        if Instant::now() > deadline {
            bail!("nobody approved the request in time; nothing was written. run it again");
        }
        std::thread::sleep(POLL);
        let answer = http.post(COLLECT, &claim).and_then(|(status, text)| {
            if status != 200 {
                bail!("{at} answered HTTP {status}");
            }
            serde_json::from_str::<Collected>(&text)
                .map_err(|_| anyhow::anyhow!("{at} did not answer as an enrolment address does"))
        });
        let answer = match answer {
            Ok(a) => a,
            Err(e) => {
                failures += 1;
                if failures >= MAX_FAILURES {
                    bail!(
                        "{e}; gave up after {MAX_FAILURES} tries. nothing was written. run it again"
                    );
                }
                continue;
            }
        };
        failures = 0;
        crate::enroll::check_marker(&answer.v)?;
        match answer.outcome {
            Outcome::Waiting => {}
            Outcome::Ready => match answer.sealed {
                Some(s) => break s,
                None => bail!("{at} approved the request and sent nothing; nothing was written"),
            },
            Outcome::Refused => bail!(
                "the request was dismissed on the Apps page; nothing was minted and nothing was written"
            ),
            Outcome::Lapsed => bail!(
                "the request lapsed: nobody approved it in time, or it was approved and not collected in time, in which case its token was revoked. nothing was written. run it again"
            ),
            Outcome::Gone => bail!(
                "the hosted UI no longer knows this request: it restarted, or the request was already collected. nothing was written. run it again"
            ),
        }
    };

    let grant = key
        .open(&sealed)
        .map_err(|e| anyhow::anyhow!("{e}; nothing was written"))?;
    // Checked before it becomes a file a service will trust. The failure is
    // named; what was received is not.
    TokenKeys::parse(&grant.token)
        .map_err(|_| anyhow::anyhow!("what was collected is not a token; nothing was written"))?;
    let server = crate::proto::url::validate_server_url(&grant.server).map_err(|_| {
        anyhow::anyhow!("what was collected names no usable server; nothing was written")
    })?;

    // Through a private temporary file beside it, then renamed over: the
    // existing file is replaced only by a whole new one.
    let file_name = out
        .file_name()
        .with_context(|| format!("{} is not a file path", out.display()))?
        .to_string_lossy()
        .into_owned();
    let tmp = dir.join(format!(".{file_name}.enroll-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let written = fsutil::create_private(&tmp, grant.token.as_bytes(), false).and_then(|()| {
        std::fs::rename(&tmp, out).with_context(|| format!("writing {}", out.display()))
    });
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.context(
            "the token was collected and could not be written; revoke it on the Apps page",
        ));
    }

    // Tell the hosted UI the token is in place: that is what revokes the
    // one it replaced.
    let told = matches!(http.post(DONE, &claim), Ok((200, _)));
    ctx.out_line(&format!(
        "wrote {} (mode 0600)\nserver   {server}\nexpires  {}\nuse it   GV_SERVER={server} GV_TOKEN_FILE={} {} run -- <command>",
        out.display(),
        fmt_time(grant.expires_at),
        out.display(),
        ctx.branding().bin_name,
    ))?;
    if !told {
        ctx.say(
            "the hosted UI could not be told the token is in place: its Apps page lists it as unreported, and a token this one replaced stays valid until it is revoked there",
        );
    }
    Ok(())
}
