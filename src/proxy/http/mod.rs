//! HTTP proxy upstreams (`http-connect`, `http-relay`) and the response-head
//! helpers they share.

pub mod auth;
pub mod connect;
pub mod relay;

use std::io;

use super::{Conn, Error};

/// Longest response line we accept (`HTTP_HEAD_WM_HIGH`).
pub const HEAD_LIMIT: usize = 4096;
/// Most header bytes we read from one response, after the status line (as
/// in Chromium: http-relay forwards the heads of real sites).
pub const HEADERS_LIMIT: usize = 256 * 1024;

/// Parses a status line the way `sscanf(line, "HTTP/%*u.%*u %u", &code)` does.
pub fn status_code(line: &str) -> Option<u32> {
    fn digits(s: &str) -> Option<(&str, &str)> {
        let s = s.trim_start();
        let end = s.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(s.len());
        (end > 0).then(|| s.split_at(end))
    }
    let rest = line.strip_prefix("HTTP/")?;
    let (_, rest) = digits(rest)?;
    let rest = rest.strip_prefix('.')?;
    let (_, rest) = digits(rest)?;
    let (code, _) = digits(rest)?;
    code.parse().ok()
}

/// Reads the status line of a proxy response.
pub async fn read_status_line(relay: &mut Conn) -> Result<String, Error> {
    read_status_line_sending(relay, &mut Vec::new()).await
}

/// Reads the status line of a proxy response while sending `out` to the
/// proxy (see [`Conn::read_line_sending`]).
pub async fn read_status_line_sending(relay: &mut Conn, out: &mut Vec<u8>) -> Result<String, Error> {
    relay.read_line_sending(HEAD_LIMIT, out).await.map_err(|e| head_error(relay, e))
}

/// Reads header lines up to and including the empty line that ends the head.
/// With `copy`, every line is also appended to it (CRLF-terminated).
pub async fn skip_headers(relay: &mut Conn, mut copy: Option<&mut Vec<u8>>) -> Result<(), Error> {
    let mut budget = HEADERS_LIMIT;
    loop {
        let line = read_header_line(relay, &mut budget).await?;
        if let Some(out) = copy.as_deref_mut() {
            push_line(out, &line);
        }
        if line.is_empty() {
            return Ok(());
        }
    }
}

/// Port of `http_auth_request_header`: scans the headers of a 407 response
/// for `Proxy-Authenticate:` and returns that whole line. It stops at the end
/// of the head or at a line that is not a header. Lines read are copied into
/// `tee` when given, so they can be forwarded to the client.
pub async fn find_challenge(relay: &mut Conn, mut tee: Option<&mut Vec<u8>>) -> Result<Option<String>, Error> {
    let mut budget = HEADERS_LIMIT;
    loop {
        let line = read_header_line(relay, &mut budget).await?;
        if let Some(out) = tee.as_deref_mut() {
            push_line(out, &line);
        }
        if line.is_empty() || !line.contains(':') {
            return Ok(None);
        }
        if starts_with_ignore_case(&line, auth::REQUEST_HEADER) {
            return Ok(Some(line));
        }
    }
}

/// Reads one header line and charges it, with its line end, to `budget`.
async fn read_header_line(relay: &mut Conn, budget: &mut usize) -> Result<String, Error> {
    let line = relay.read_line(HEAD_LIMIT).await.map_err(|e| head_error(relay, e))?;
    *budget = budget
        .checked_sub(line.len() + 2)
        .ok_or_else(|| Error::relay(format!("HTTP Proxy reply headers are longer than {HEADERS_LIMIT} bytes")))?;
    Ok(line)
}

pub fn push_line(out: &mut Vec<u8>, line: &str) {
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(b"\r\n");
}

pub fn starts_with_ignore_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn head_error(relay: &Conn, e: io::Error) -> Error {
    if e.kind() == io::ErrorKind::InvalidData {
        Error::relay(format!("HTTP Proxy reply is too long, {} bytes", relay.buffered().len()))
    } else {
        Error::relay_io(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn status_codes() {
        assert_eq!(status_code("HTTP/1.0 200 Connection established"), Some(200));
        assert_eq!(status_code("HTTP/1.1 407"), Some(407));
        assert_eq!(status_code("HTTP/1.1  502 Bad"), Some(502));
        assert_eq!(status_code("HTTP/1.x 200"), None);
        assert_eq!(status_code("SSH-2.0-OpenSSH"), None);
        assert_eq!(status_code("HTTP/1.1 OK"), None);
    }

    #[tokio::test]
    async fn challenge_lookup() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut a = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (b, _) = l.accept().await.unwrap();
        a.write_all(b"Server: x\r\nproxy-authenticate: Basic realm=\"r\"\r\nRest: 1\r\n\r\n").await.unwrap();
        a.write_all(b"Via: y\r\n\r\n").await.unwrap();
        let mut c = Conn::new(b);
        let mut tee = Vec::new();
        let ch = find_challenge(&mut c, Some(&mut tee)).await.unwrap();
        assert_eq!(ch.as_deref(), Some("proxy-authenticate: Basic realm=\"r\""));
        assert_eq!(tee, b"Server: x\r\nproxy-authenticate: Basic realm=\"r\"\r\n");
        skip_headers(&mut c, None).await.unwrap();
        assert_eq!(find_challenge(&mut c, None).await.unwrap(), None);
    }

    #[tokio::test]
    async fn headers_are_capped() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut a = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (b, _) = l.accept().await.unwrap();
        // Endless headers: neither function may keep reading or copying.
        tokio::spawn(async move { while a.write_all(b"X-Filler: 0123456789\r\n").await.is_ok() {} });
        let mut c = Conn::new(b);
        let mut copy = Vec::new();
        let err = skip_headers(&mut c, Some(&mut copy)).await.unwrap_err();
        assert_eq!(err.msg, "HTTP Proxy reply headers are longer than 262144 bytes");
        assert!(copy.len() <= HEADERS_LIMIT);
        let mut tee = Vec::new();
        assert!(find_challenge(&mut c, Some(&mut tee)).await.is_err());
        assert!(tee.len() <= HEADERS_LIMIT);
    }
}
