//! The HTTP front. It reads requests, within limits, and hands each to the
//! one thread that holds the keys; it holds nothing itself.
//!
//! `gv ui` reads a request's body on the thread that owns the keys, which is
//! fine for one person on loopback. Here a peer that opens a connection and
//! sends nothing must not be able to stall that thread, so the reading
//! happens on this side of a channel: a request reaches the owner only once
//! its headers and its body are complete, inside the size and time limits.

use std::net::SocketAddr;
use std::sync::mpsc::Sender;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::sync::{oneshot, watch};
use zeroize::Zeroizing;

use crate::browser::http::{HEADERS, MAX_BODY, Req, Resp};

/// What the front passes to the owner thread: a complete request, and where
/// to send its answer.
pub struct Job {
    pub req: Req,
    pub reply: oneshot::Sender<Resp>,
    /// Which listener it arrived at.
    pub door: Door,
}

/// The two listeners. They share nothing but the thread that answers: the
/// enrolment door serves no page and reads no identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Door {
    /// Pages, for allow-listed logins.
    Ui,
    /// Enrolment requests, from application hosts.
    Enroll,
}

impl Door {
    /// The largest body read at this door.
    fn max_body(self) -> usize {
        match self {
            Door::Ui => MAX_BODY,
            Door::Enroll => crate::enroll::MAX_BODY,
        }
    }
}

/// How long a client may take.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// To send its request line and headers.
    pub headers: Duration,
    /// To send its body, once the headers are in.
    pub body: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            headers: Duration::from_secs(10),
            body: Duration::from_secs(10),
        }
    }
}

fn respond(r: Resp) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(r.body)));
    *resp.status_mut() =
        hyper::StatusCode::from_u16(r.status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    let headers = resp.headers_mut();
    let mut put = |name: &'static str, value: &str| {
        if let Ok(v) = HeaderValue::from_str(value) {
            headers.append(HeaderName::from_static(name), v);
        }
    };
    put("content-type", r.content_type);
    for (k, v) in HEADERS {
        // `HeaderName::from_static` wants lower case; the names are ours.
        match *k {
            "Content-Security-Policy" => put("content-security-policy", v),
            "Cache-Control" => put("cache-control", v),
            "X-Content-Type-Options" => put("x-content-type-options", v),
            "Referrer-Policy" => put("referrer-policy", v),
            "X-Frame-Options" => put("x-frame-options", v),
            _ => {}
        }
    }
    put("server", "gv-web");
    for (k, v) in &r.extra {
        match *k {
            "Set-Cookie" => put("set-cookie", v),
            "Location" => put("location", v),
            "Content-Disposition" => put("content-disposition", v),
            _ => {}
        }
    }
    resp
}

async fn handle(
    request: Request<Incoming>,
    jobs: Sender<Job>,
    limits: Limits,
    door: Door,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let (parts, body) = request.into_parts();
    let collected =
        tokio::time::timeout(limits.body, Limited::new(body, door.max_body()).collect()).await;
    let body = match collected {
        Ok(Ok(b)) => Zeroizing::new(b.to_bytes().to_vec()),
        // Over the limit, or the client broke off.
        Ok(Err(e)) => {
            let status = if e
                .downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                413
            } else {
                400
            };
            return Ok(respond(Resp::empty(status)));
        }
        Err(_) => return Ok(respond(Resp::empty(408))),
    };
    let url = parts
        .uri
        .path_and_query()
        .map_or_else(|| parts.uri.path().to_owned(), |pq| pq.as_str().to_owned());
    let req = Req::new(
        parts.method.as_str(),
        &url,
        |name| {
            parts
                .headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        },
        body,
    );
    let req = match req {
        Ok(r) => r,
        Err(status) => return Ok(respond(Resp::empty(status))),
    };
    let (reply, answer) = oneshot::channel();
    if jobs.send(Job { req, reply, door }).is_err() {
        return Ok(respond(Resp::empty(503)));
    }
    Ok(respond(answer.await.unwrap_or_else(|_| Resp::empty(503))))
}

/// Accept connections on `listener` until `stop` changes, handing every
/// complete request to `jobs`.
pub async fn serve(
    listener: tokio::net::TcpListener,
    jobs: Sender<Job>,
    limits: Limits,
    mut stop: watch::Receiver<bool>,
    door: Door,
) {
    loop {
        let accepted = tokio::select! {
            a = listener.accept() => a,
            _ = stop.changed() => return,
        };
        let Ok((stream, _peer)): Result<(_, SocketAddr), _> = accepted else {
            // Out of descriptors, most likely: let some connections finish.
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let jobs = jobs.clone();
        let mut stop = stop.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request| handle(request, jobs.clone(), limits, door));
            let mut http = hyper::server::conn::http1::Builder::new();
            http.timer(TokioTimer::new())
                .header_read_timeout(limits.headers)
                .max_buf_size(64 * 1024);
            let conn = http.serve_connection(TokioIo::new(stream), service);
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => {}
                _ = stop.changed() => conn.as_mut().graceful_shutdown(),
            }
        });
    }
}
