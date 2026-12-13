//! Minimal blocking HTTP/1.1 client over `std::net`, shared by the webhook
//! alert sink (`incident`), the webhook witness and the S3 replicator
//! (`replication`).
//!
//! `invariant-core` deliberately carries no HTTP or TLS stack (spec §4.2
//! dependency policy), so only `http://` is supported; terminate TLS at a
//! sidecar. Requests use `Connection: close` and the response is read to
//! EOF, capped at [`MAX_RESPONSE_BYTES`].

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Upper bound on a response (status line, headers and body).
pub(crate) const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Why a request could not be made or completed.
#[derive(Debug)]
pub(crate) enum HttpError {
    /// The URL can never work (unsupported scheme, bad port, empty host).
    Unsupported(String),
    /// Resolution, connect, I/O, or response parsing failed.
    Delivery(String),
}

/// A parsed `http://host[:port][/path]` URL.
#[derive(Debug)]
pub(crate) struct HttpUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl HttpUrl {
    /// The `Host` header value: `host`, or `host:port` off port 80.
    pub fn host_header(&self) -> String {
        if self.port == 80 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// A response: status code, headers (names lowercased), raw body.
#[derive(Debug)]
pub(crate) struct HttpResponse {
    pub status: u16,
    pub status_line: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// First header named `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Parse an `http://` URL. `label` prefixes error messages (e.g. `webhook`).
pub(crate) fn parse_http_url(url: &str, label: &str) -> Result<HttpUrl, HttpError> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        if url.starts_with("https://") {
            HttpError::Unsupported(format!(
                "{label}: https:// is not supported (no TLS stack in invariant-core); \
                 terminate TLS at a sidecar — target: {url}"
            ))
        } else {
            HttpError::Unsupported(format!(
                "{label}: only http:// URLs are supported — target: {url}"
            ))
        }
    })?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            let parsed: u16 = p.parse().map_err(|e| {
                HttpError::Unsupported(format!("{label}: invalid port {p:?} in {url}: {e}"))
            })?;
            (h, parsed)
        }
        None => (authority, 80u16),
    };
    if host.is_empty() {
        return Err(HttpError::Unsupported(format!(
            "{label}: empty host in {url}"
        )));
    }
    Ok(HttpUrl {
        host: host.to_string(),
        port,
        path: path.to_string(),
    })
}

/// POST `body` as `application/json` and read the whole response.
pub(crate) fn post_json(
    url: &str,
    body: &str,
    timeout: Duration,
    label: &str,
) -> Result<HttpResponse, HttpError> {
    let parsed = parse_http_url(url, label)?;
    request(
        "POST",
        &parsed,
        &[("Content-Type", "application/json")],
        body.as_bytes(),
        timeout,
        label,
        MAX_RESPONSE_BYTES,
    )
}

/// Send one request to `parsed` and read the whole response. `headers` are
/// sent as given after `Host`; `Content-Length`, `User-Agent` and
/// `Connection: close` are added. The response is capped at `max_response`
/// bytes.
pub(crate) fn request(
    method: &str,
    parsed: &HttpUrl,
    headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
    label: &str,
    max_response: usize,
) -> Result<HttpResponse, HttpError> {
    let url = format!("http://{}{}", parsed.host_header(), parsed.path);
    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\n",
        parsed.path,
        parsed.host_header()
    );
    for (name, value) in headers {
        if name.contains(['\r', '\n', ':']) || value.contains(['\r', '\n']) {
            return Err(HttpError::Unsupported(format!(
                "{label}: header {name:?} contains a line break or colon"
            )));
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nUser-Agent: invariant-{label}/1.0\r\n\
         Connection: close\r\n\r\n",
        body.len()
    ));
    let mut request = head.into_bytes();
    request.extend_from_slice(body);

    let delivery = |what: String| HttpError::Delivery(format!("{label}: {what}"));
    let addr = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|e| {
            delivery(format!(
                "resolve {}:{} failed: {e}",
                parsed.host, parsed.port
            ))
        })?
        .next()
        .ok_or_else(|| {
            delivery(format!(
                "resolve {}:{} returned no addresses",
                parsed.host, parsed.port
            ))
        })?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| delivery(format!("connect {addr} failed: {e}")))?;
    stream
        .set_write_timeout(Some(timeout))
        .and_then(|_| stream.set_read_timeout(Some(timeout)))
        .map_err(|e| delivery(format!("set timeout failed: {e}")))?;
    stream
        .write_all(&request)
        .map_err(|e| delivery(format!("write failed: {e}")))?;

    let mut raw = Vec::new();
    stream
        .take(max_response as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| delivery(format!("read failed: {e}")))?;
    if raw.len() > max_response {
        return Err(delivery(format!(
            "response from {url} exceeds {max_response} bytes"
        )));
    }
    parse_response(&raw).ok_or_else(|| {
        let first = String::from_utf8_lossy(&raw);
        let first = first.lines().next().unwrap_or("");
        delivery(format!(
            "malformed response from {url} (first line: {first:?})"
        ))
    })
}

/// Split a raw HTTP/1.x response into status, headers and body. The body is
/// everything after the blank line (the connection was closed, so no
/// chunked/length framing is needed beyond honoring `Content-Length` when
/// present).
fn parse_response(raw: &[u8]) -> Option<HttpResponse> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let (head, mut body) = match split {
        Some(i) => (&raw[..i], raw[i + 4..].to_vec()),
        None => (raw, Vec::new()),
    };
    let head = std::str::from_utf8(head).ok()?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next()?.to_string();
    if !status_line.starts_with("HTTP/1.") {
        return None;
    }
    let status = status_line.split_whitespace().nth(1)?.parse::<u16>().ok()?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    if let Some(len) = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok())
    {
        body.truncate(len);
    }
    Some(HttpResponse {
        status,
        status_line,
        headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_headers_and_body() {
        let raw = b"HTTP/1.1 201 Created\r\nX-Thing: a b\r\nContent-Length: 2\r\n\r\nokEXTRA";
        let r = parse_response(raw).unwrap();
        assert_eq!(r.status, 201);
        assert_eq!(r.header("x-thing"), Some("a b"));
        assert_eq!(r.header("X-THING"), Some("a b"));
        assert_eq!(r.body, b"ok");
    }

    #[test]
    fn rejects_non_http_status_line() {
        assert!(parse_response(b"garbage\r\n\r\n").is_none());
        assert!(parse_response(b"HTTP/1.1 abc\r\n\r\n").is_none());
    }

    #[test]
    fn url_parsing() {
        let u = parse_http_url("http://h:8080/p/q", "t").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("h", 8080, "/p/q")
        );
        let u = parse_http_url("http://h", "t").unwrap();
        assert_eq!((u.port, u.path.as_str()), (80, "/"));
        assert!(matches!(
            parse_http_url("https://h", "t"),
            Err(HttpError::Unsupported(m)) if m.contains("https:// is not supported")
        ));
        assert!(parse_http_url("http://:80/", "t").is_err());
        assert!(parse_http_url("http://h:notaport/", "t").is_err());
    }
}
