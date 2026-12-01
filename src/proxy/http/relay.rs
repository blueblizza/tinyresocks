//! `http-relay` upstream, port of http-relay.c.
//!
//! For plain-HTTP clients that don't know a proxy is in use: reads the
//! request head and rewrites it for a forward proxy. The first line gets an
//! absolute URI built from `Host` (or the original destination), the
//! `(Proxy-)Connection` headers are replaced with `close`, and
//! `Proxy-Authorization` is inserted when the proxy asks for it. The
//! response head goes back to the client unchanged.
//!
//! The client may keep sending a body while we wait for the response, so its
//! input is forwarded during the handshake as well. Up to 1 MiB of the
//! request (`RESEND_LIMIT`) is kept in case a 407 forces a resend. Sending
//! never holds up reading the response: a proxy may answer early (413, say)
//! and stop reading the body.

use std::net::SocketAddrV4;

use tokio::io::AsyncReadExt;

use super::auth::{self, Attempt, Challenge, REQUEST_HEADER};
use super::{find_challenge, push_line, read_status_line_sending, skip_headers, starts_with_ignore_case, status_code};
use crate::proxy::{Conn, Error, Established, PumpMode, Target, Upstream};

pub const CVE_WARNING: &str = "You should avoid `http-relay`, e.g. due to CVE-2009-0801";

/// Longest request line accepted from the client.
const CLIENT_LINE_LIMIT: usize = 64 * 1024;
/// Most request bytes (headers and body) kept for a resend after 407.
const RESEND_LIMIT: usize = 1024 * 1024;
const MAX_ATTEMPTS: usize = 3;
/// Most request bytes read from the client ahead of what the proxy has taken.
const SEND_AHEAD: usize = 64 * 1024;

/// A rewritten request ready to send to the proxy.
#[derive(Debug, Default)]
struct Request {
    /// Absolute-URI request line with CRLF.
    firstline: String,
    /// Remaining headers and the empty line.
    head: Vec<u8>,
    /// Body received so far, kept for a resend.
    body: Vec<u8>,
    /// False once the body has outgrown [`RESEND_LIMIT`].
    resendable: bool,
}

impl Request {
    fn append_body(&mut self, data: &[u8]) {
        if self.resendable && self.body.len() + data.len() <= RESEND_LIMIT {
            self.body.extend_from_slice(data);
        } else {
            self.resendable = false;
            self.body = Vec::new();
        }
    }
}

pub async fn establish(up: &Upstream, mut client: Conn, target: &Target) -> Result<Established, Error> {
    let mut req = read_request(&mut client, target.dest).await?;
    // The part of the body that arrived with the head is small (< one read
    // past CLIENT_LINE_LIMIT), so it always fits in RESEND_LIMIT.
    let early = client.take_buffered();
    req.append_body(&early);
    let mut client_open = true;

    for attempt in 0..MAX_ATTEMPTS {
        if attempt > 0 && !req.resendable {
            return Err(Error::relay("HTTP Proxy auth required, but the request is too large to resend"));
        }
        let mut relay = up.connect().await?;
        let mut out = req.firstline.clone().into_bytes();
        let (header, attempt) = authorization(up, &req.firstline)?;
        if let Some(header) = header {
            push_line(&mut out, &header);
        }
        out.extend_from_slice(&req.head);
        out.extend_from_slice(&req.body);

        // Send the request and wait for the status line, passing on any
        // request body meanwhile.
        let mut chunk = vec![0u8; 16 * 1024];
        let line = loop {
            tokio::select! {
                line = read_status_line_sending(&mut relay, &mut out) => break line?,
                n = client.stream.read(&mut chunk), if client_open && out.len() < SEND_AHEAD => {
                    match n.map_err(Error::client_io)? {
                        0 => client_open = false,
                        n => {
                            req.append_body(&chunk[..n]);
                            out.extend_from_slice(&chunk[..n]);
                        }
                    }
                }
            }
        };

        match status_code(&line) {
            Some(407) => {
                if attempt.refused_on_407() {
                    return Err(Error::relay(format!("HTTP Proxy auth failed: {line}")));
                }
                if up.http_creds().is_none() {
                    return Err(Error::relay(format!(
                        "HTTP Proxy auth required, but no login/password configured: {line}"
                    )));
                }
                let Some(header) = find_challenge(&mut relay, None).await? else {
                    return Err(Error::relay(format!(
                        "HTTP Proxy auth required, but no <{REQUEST_HEADER}> header found: {line}"
                    )));
                };
                up.http_auth().set_challenge(&header);
            }
            Some(100..=999) => {
                let mut to_client = Vec::new();
                push_line(&mut to_client, &line);
                skip_headers(&mut relay, Some(&mut to_client)).await?;
                // What the proxy hasn't taken yet goes first in the pump.
                client.unread(out);
                return Ok(Established { client, relay, to_client, mode: PumpMode::Both });
            }
            Some(_) => return Err(Error::relay(format!("HTTP Proxy error: {line}"))),
            None => return Err(Error::relay(format!("HTTP Proxy bad firstline: {line}"))),
        }
    }
    Err(Error::relay("HTTP Proxy auth failed: too many 407 replies"))
}

/// Reads and rewrites the client's request head (`httpr_client_read_cb`).
async fn read_request(client: &mut Conn, dest: SocketAddrV4) -> Result<Request, Error> {
    let mut firstline: Option<String> = None;
    let mut host: Option<String> = None;
    let mut headers = Vec::new();
    loop {
        let line = client.read_line(CLIENT_LINE_LIMIT).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::InvalidData {
                Error::client(format!("request line is longer than {CLIENT_LINE_LIMIT} bytes"))
            } else {
                Error::client_io(e)
            }
        })?;
        if line.is_empty() {
            break;
        }
        if firstline.is_none() {
            firstline = Some(line);
            continue;
        }
        if starts_with_ignore_case(&line, "Host:") {
            host = Some(line[5..].trim_start().to_string());
        } else if starts_with_ignore_case(&line, "Proxy-Connection") || starts_with_ignore_case(&line, "Connection") {
            continue;
        }
        push_line(&mut headers, &line);
        if headers.len() > RESEND_LIMIT {
            return Err(Error::client("request head is too large"));
        }
    }

    let firstline = firstline.ok_or_else(|| Error::relay("malformed request came"))?;
    let host = host.as_deref().map_or_else(|| fmt_host(dest), str::to_string);
    let firstline = absolute_firstline(&firstline, &host).ok_or_else(|| Error::relay("malformed request came"))?;
    if !headers_have_host(&headers) {
        push_line(&mut headers, &format!("Host: {host}"));
    }
    push_line(&mut headers, "Proxy-Connection: close");
    push_line(&mut headers, "Connection: close");
    push_line(&mut headers, "");
    Ok(Request { firstline, head: headers, body: Vec::new(), resendable: true })
}

fn headers_have_host(headers: &[u8]) -> bool {
    headers.split(|&b| b == b'\n').any(|l| l.len() >= 5 && l[..5].eq_ignore_ascii_case(b"Host:"))
}

/// `METHOD uri VERSION` -> `METHOD http://host uri VERSION\r\n`
/// (`httpr_toss_http_firstline`).
fn absolute_firstline(firstline: &str, host: &str) -> Option<String> {
    let (method, uri) = firstline.split_once(' ')?;
    Some(format!("{method} http://{host}{uri}\r\n"))
}

/// `ip` for port 80, `ip:port` otherwise.
fn fmt_host(addr: SocketAddrV4) -> String {
    if addr.port() == 80 { addr.ip().to_string() } else { addr.to_string() }
}

/// Method and path of the rewritten request line, for the Digest URI.
fn digest_target(firstline: &str) -> Option<(&str, &str)> {
    let (method, _) = firstline.split_once(' ')?;
    let scheme_end = firstline.find("//")?;
    let after_host = &firstline[scheme_end + 2..];
    let path = &after_host[after_host.find('/')?..];
    Some((method, &path[..path.find(' ')?]))
}

/// The `Proxy-Authorization` header for the next request, if any, and what
/// the request is sent with.
fn authorization(up: &Upstream, firstline: &str) -> Result<(Option<String>, Attempt), Error> {
    let attempt = up.http_auth().next_request();
    let (Some(ch), Some((user, pass))) = (&attempt.challenge, up.http_creds()) else {
        return Ok((None, attempt));
    };
    let (method, uri) = match ch {
        Challenge::Basic => ("", ""),
        Challenge::Digest(_) => digest_target(firstline).ok_or_else(|| Error::relay("malformed request came"))?,
    };
    let header = auth::authorization(ch, user, pass, method, uri, attempt.nc);
    Ok((header, attempt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProxyType;
    use crate::proxy::testutil::{config, http_proxy, pair, upstream};
    use tokio::io::AsyncWriteExt;

    #[test]
    fn rewrite_helpers() {
        assert_eq!(absolute_firstline("GET /a?b HTTP/1.1", "h:81").unwrap(), "GET http://h:81/a?b HTTP/1.1\r\n");
        assert_eq!(absolute_firstline("GARBAGE", "h"), None);
        assert_eq!(fmt_host("1.2.3.4:80".parse().unwrap()), "1.2.3.4");
        assert_eq!(fmt_host("1.2.3.4:8080".parse().unwrap()), "1.2.3.4:8080");
        assert_eq!(digest_target("POST http://h:81/x/y?z HTTP/1.1\r\n"), Some(("POST", "/x/y?z")));
        assert_eq!(digest_target("GET http://h HTTP/1.1\r\n"), None);
    }

    #[tokio::test]
    async fn request_rewrite() {
        let (mut peer, mut client) = pair().await;
        peer.write_all(b"GET /index.html HTTP/1.1\r\nhost: example.com\r\nConnection: keep-alive\r\n").await.unwrap();
        peer.write_all(b"Proxy-Connection: keep-alive\r\nAccept: */*\r\n\r\nBODY").await.unwrap();
        let req = read_request(&mut client, "1.2.3.4:80".parse().unwrap()).await.unwrap();
        assert_eq!(req.firstline, "GET http://example.com/index.html HTTP/1.1\r\n");
        assert_eq!(
            String::from_utf8(req.head).unwrap(),
            "host: example.com\r\nAccept: */*\r\nProxy-Connection: close\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(client.buffered(), b"BODY");

        let (mut peer, mut client) = pair().await;
        peer.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        let req = read_request(&mut client, "1.2.3.4:8080".parse().unwrap()).await.unwrap();
        assert_eq!(req.firstline, "GET http://1.2.3.4:8080/ HTTP/1.0\r\n");
        assert!(req.head.starts_with(b"Host: 1.2.3.4:8080\r\n"));
    }

    #[tokio::test]
    async fn early_response_during_upload() {
        use std::time::Duration;
        use tokio::io::AsyncReadExt;

        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = crate::net::v4(l.local_addr().unwrap()).unwrap();
        let reply = b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n";
        let proxy = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(s.read_u8().await.unwrap());
            }
            // Leave the upload unread until the socket buffers are full, then
            // refuse it, and never read again.
            tokio::time::sleep(Duration::from_millis(300)).await;
            s.write_all(reply).await.unwrap();
            std::future::pending::<()>().await;
        });
        let (mut peer, client) = pair().await;
        let uploader = tokio::spawn(async move {
            peer.write_all(b"POST /up HTTP/1.1\r\nHost: site\r\nContent-Length: 1073741824\r\n\r\n").await.unwrap();
            let chunk = vec![0u8; 64 * 1024];
            while peer.write_all(&chunk).await.is_ok() {}
        });

        let up = upstream(config(ProxyType::HttpRelay, addr));
        let target = Target { client_addr: "10.0.0.2:1000".parse().unwrap(), dest: "5.6.7.8:80".parse().unwrap() };
        let est = tokio::time::timeout(Duration::from_secs(5), establish(&up, client, &target))
            .await
            .expect("the early response is not stuck behind the upload")
            .unwrap();
        assert_eq!(est.to_client, reply);
        uploader.abort();
        proxy.abort();
    }

    #[tokio::test]
    async fn digest_retry_and_response_head() {
        let (addr, proxy) = http_proxy(vec![
            b"HTTP/1.1 407 Auth\r\nProxy-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth\"\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        ])
        .await;
        let mut cfg = config(ProxyType::HttpRelay, addr);
        cfg.login = Some("u".into());
        cfg.password = Some("p".into());
        let up = upstream(cfg);
        let (mut peer, client) = pair().await;
        peer.write_all(b"POST /form HTTP/1.1\r\nHost: site\r\n\r\nx=1").await.unwrap();
        let target = Target { client_addr: "10.0.0.2:1000".parse().unwrap(), dest: "5.6.7.8:80".parse().unwrap() };
        let est = establish(&up, client, &target).await.unwrap();
        assert_eq!(est.to_client, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n");
        assert_eq!(est.relay.buffered(), b"ok");
        drop(est);
        let heads = proxy.await.unwrap();
        assert!(heads[0].starts_with("POST http://site/form HTTP/1.1\r\nHost: site\r\n"));
        assert!(heads[1].starts_with("POST http://site/form HTTP/1.1\r\nProxy-Authorization: Digest username=\"u\""));
        assert!(heads[1].contains("uri=\"/form\""));
        assert!(heads[1].contains("qop=auth, nc=00000001"));
    }
}
