//! The local shell's HTTP plumbing: reading a request from `tiny_http`
//! within limits, and writing a response with the security headers. What a
//! request and a response are is shared with the hosted shell
//! (`crate::browser::http`).

use std::io::Read;

use zeroize::Zeroizing;

pub use crate::browser::http::{HEADERS, MAX_BODY, Req, Resp, asset, random_hex, same};

/// Read a request, refusing a body over [`MAX_BODY`] (413) or a URL that is
/// not allowed (400).
pub fn read(raw: &mut tiny_http::Request) -> Result<Req, u16> {
    let url = raw.url().to_owned();
    let method = raw.method().to_string();
    let headers: Vec<(String, String)> = raw
        .headers()
        .iter()
        .map(|h| (h.field.as_str().to_string(), h.value.as_str().to_owned()))
        .collect();
    let mut body = Zeroizing::new(Vec::new());
    raw.as_reader()
        .take(MAX_BODY as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|_| 400u16)?;
    if body.len() > MAX_BODY {
        return Err(413);
    }
    Req::new(
        &method,
        &url,
        |name| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        },
        body,
    )
}

fn header(name: &str, value: &str) -> tiny_http::Header {
    tiny_http::Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("a valid header")
}

pub fn respond(raw: tiny_http::Request, r: Resp) {
    let mut resp = tiny_http::Response::from_data(r.body).with_status_code(r.status);
    resp.add_header(header("Content-Type", r.content_type));
    for (k, v) in HEADERS {
        resp.add_header(header(k, v));
    }
    resp.add_header(header("Server", "gv-ui"));
    for (k, v) in &r.extra {
        resp.add_header(header(k, v));
    }
    let _ = raw.respond(resp);
}

/// A 4-digit code for people to compare, uniformly drawn.
pub fn random_code() -> String {
    loop {
        let mut b = [0u8; 2];
        getrandom::fill(&mut b).expect("the operating system's random source failed");
        let n = u16::from_le_bytes(b);
        if n < 60_000 {
            return format!("{:04}", n % 10_000);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        let c = random_code();
        assert_eq!(c.len(), 4);
        assert!(c.bytes().all(|b| b.is_ascii_digit()));
    }
}
