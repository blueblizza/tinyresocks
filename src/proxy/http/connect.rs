//! `http-connect` upstream, port of http-connect.c.
//!
//! Sends `CONNECT ip:port HTTP/1.0` and waits for a 2xx. On 407 the
//! challenge is stored and the request is retried on a new connection with
//! credentials. With `on_proxy_fail = forward_http_err`, a refusal is passed
//! on to the client instead of a bare disconnect.

use std::net::{SocketAddr, SocketAddrV4};

use super::auth::{self, Attempt, REQUEST_HEADER};
use super::{find_challenge, push_line, read_status_line, skip_headers, status_code};
use crate::config::{DiscloseSrc, OnProxyFail};
use crate::log::Level;
use crate::proxy::{Conn, Error, Established, PumpMode, Target, Upstream};

/// Retries after 407. [`Attempt::refused_on_407`] normally stops after one;
/// this cap only matters when other connections reset the shared state.
const MAX_ATTEMPTS: usize = 3;

pub async fn establish(up: &Upstream, client: Conn, target: &Target) -> Result<Established, Error> {
    let forward_err = up.cfg.on_proxy_fail == OnProxyFail::ForwardHttpErr;

    for _ in 0..MAX_ATTEMPTS {
        let mut relay = up.connect().await?;
        let (req, attempt) = request(up, target);
        relay.write_all(&req).await.map_err(Error::relay_io)?;

        let line = read_status_line(&mut relay).await?;
        let mut tee = Vec::new();
        let why = match status_code(&line) {
            Some(407) => {
                if attempt.refused_on_407() {
                    format!("HTTP Proxy auth failed: {line}")
                } else if up.http_creds().is_none() {
                    format!("HTTP Proxy auth required, but no login/password configured: {line}")
                } else {
                    match find_challenge(&mut relay, forward_err.then_some(&mut tee)).await? {
                        Some(header) => {
                            up.http_auth().set_challenge(&header);
                            continue; // reconnect and authenticate
                        }
                        None => format!("HTTP Proxy auth required, but no <{REQUEST_HEADER}> header found: {line}"),
                    }
                }
            }
            Some(200..=299) => {
                skip_headers(&mut relay, None).await?;
                return Ok(Established { client, relay, to_client: Vec::new(), mode: PumpMode::Both });
            }
            Some(_) => format!("HTTP Proxy error: {line}"),
            None => format!("HTTP Proxy bad firstline: {line}"),
        };

        if !forward_err {
            return Err(Error::relay(why));
        }
        // Forward the proxy's reply (status line, headers read so far, then
        // whatever the relay sends) and ignore the client.
        clog!(Level::Notice, SocketAddr::V4(target.client_addr), SocketAddr::V4(target.dest), "{why}");
        let mut to_client = Vec::new();
        push_line(&mut to_client, &line);
        to_client.extend_from_slice(&tee);
        return Ok(Established { client, relay, to_client, mode: PumpMode::RelayToClientOnly });
    }
    Err(Error::relay("HTTP Proxy auth failed: too many 407 replies"))
}

/// Builds the CONNECT request (`httpc_mkconnect`).
fn request(up: &Upstream, target: &Target) -> (Vec<u8>, Attempt) {
    let dest = target.dest;
    let mut req = format!("CONNECT {dest} HTTP/1.0\r\n");

    let attempt = up.http_auth().next_request();
    if let (Some(ch), Some((user, pass))) = (&attempt.challenge, up.http_creds())
        && let Some(header) = auth::authorization(ch, user, pass, "CONNECT", &dest.to_string(), attempt.nc)
    {
        req += &header;
        req += "\r\n";
    }

    if let Some(header) = disclose_header(up.cfg.disclose_src, target.client_addr) {
        req += &header;
        req += "\r\n";
    }
    req += "\r\n";
    (req.into_bytes(), attempt)
}

fn disclose_header(mode: DiscloseSrc, client: SocketAddrV4) -> Option<String> {
    let ip = client.ip();
    match mode {
        DiscloseSrc::None => None,
        DiscloseSrc::XForwardedFor => Some(format!("X-Forwarded-For: {ip}")),
        DiscloseSrc::ForwardedIp => Some(format!("Forwarded: for={ip}")),
        DiscloseSrc::ForwardedIpPort => Some(format!("Forwarded: for=\"{client}\"")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProxyType;
    use crate::proxy::testutil::{config, http_proxy, pair, upstream};

    fn target() -> Target {
        Target { client_addr: "10.1.1.1:5555".parse().unwrap(), dest: "1.2.3.4:443".parse().unwrap() }
    }

    #[tokio::test]
    async fn plain_connect_keeps_early_data() {
        let (addr, proxy) = http_proxy(vec![b"HTTP/1.0 200 Connection established\r\nVia: x\r\n\r\nhello"]).await;
        let mut cfg = config(ProxyType::HttpConnect, addr);
        cfg.disclose_src = DiscloseSrc::ForwardedIpPort;
        let up = upstream(cfg);
        let (_peer, client) = pair().await;
        let mut est = establish(&up, client, &target()).await.unwrap();
        assert_eq!(est.mode, PumpMode::Both);
        assert_eq!(est.relay.read_exact(5).await.unwrap(), b"hello");
        drop(est);
        let heads = proxy.await.unwrap();
        assert_eq!(heads, ["CONNECT 1.2.3.4:443 HTTP/1.0\r\nForwarded: for=\"10.1.1.1:5555\"\r\n\r\n"]);
    }

    #[tokio::test]
    async fn basic_auth_retry_then_reuse() {
        let (addr, proxy) = http_proxy(vec![
            b"HTTP/1.1 407 Auth\r\nProxy-Authenticate: Basic realm=\"x\"\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\r\n",
        ])
        .await;
        let mut cfg = config(ProxyType::HttpConnect, addr);
        cfg.login = Some("u".into());
        cfg.password = Some("p".into());
        let up = upstream(cfg);
        for _ in 0..2 {
            let (_peer, client) = pair().await;
            establish(&up, client, &target()).await.unwrap();
        }
        let heads = proxy.await.unwrap();
        assert!(!heads[0].contains("Proxy-Authorization"));
        assert!(heads[1].contains("\r\nProxy-Authorization: Basic dTpw\r\n"));
        assert!(heads[2].contains("\r\nProxy-Authorization: Basic dTpw\r\n"));
    }

    #[tokio::test]
    async fn wrong_password_gives_up() {
        let reply: &[u8] = b"HTTP/1.1 407 Auth\r\nProxy-Authenticate: Digest realm=\"r\", nonce=\"n\"\r\n\r\n";
        let (addr, proxy) = http_proxy(vec![reply, reply]).await;
        let mut cfg = config(ProxyType::HttpConnect, addr);
        cfg.login = Some("u".into());
        cfg.password = Some("bad".into());
        let up = upstream(cfg);
        let (_peer, client) = pair().await;
        let err = establish(&up, client, &target()).await.err().unwrap();
        assert_eq!(err.msg, "HTTP Proxy auth failed: HTTP/1.1 407 Auth");
        let heads = proxy.await.unwrap();
        assert!(
            heads[1]
                .contains("Proxy-Authorization: Digest username=\"u\", realm=\"r\", nonce=\"n\", uri=\"1.2.3.4:443\"")
        );
    }

    #[tokio::test]
    async fn concurrent_challenge_does_not_fail_unauthenticated_request() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = crate::net::v4(l.local_addr().unwrap()).unwrap();
        let mut cfg = config(ProxyType::HttpConnect, addr);
        cfg.login = Some("u".into());
        cfg.password = Some("p".into());
        let up = Arc::new(upstream(cfg));

        let shared = up.clone();
        let proxy = tokio::spawn(async move {
            let mut heads = Vec::new();
            for reply in
                [&b"HTTP/1.1 407 Auth\r\nProxy-Authenticate: Basic realm=\"x\"\r\n\r\n"[..], b"HTTP/1.1 200 OK\r\n\r\n"]
            {
                let (mut s, _) = l.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(s.read_u8().await.unwrap());
                }
                if heads.is_empty() {
                    // Meanwhile another connection got its 407 and sent its
                    // first authenticated attempt.
                    let mut st = shared.http_auth();
                    st.set_challenge("Proxy-Authenticate: Basic realm=\"x\"");
                    st.next_request();
                }
                heads.push(String::from_utf8(head).unwrap());
                s.write_all(reply).await.unwrap();
            }
            heads
        });

        let (_peer, client) = pair().await;
        establish(&up, client, &target()).await.expect("retried with credentials");
        let heads = proxy.await.unwrap();
        assert!(!heads[0].contains("Proxy-Authorization"));
        assert!(heads[1].contains("\r\nProxy-Authorization: Basic dTpw\r\n"));
    }

    #[tokio::test]
    async fn forward_http_err() {
        let (addr, _proxy) = http_proxy(vec![b"HTTP/1.1 502 Bad Gateway\r\nX: 1\r\n\r\nbody"]).await;
        let mut cfg = config(ProxyType::HttpConnect, addr);
        cfg.on_proxy_fail = OnProxyFail::ForwardHttpErr;
        let up = upstream(cfg);
        let (_peer, client) = pair().await;
        let est = establish(&up, client, &target()).await.unwrap();
        assert_eq!(est.mode, PumpMode::RelayToClientOnly);
        assert_eq!(est.to_client, b"HTTP/1.1 502 Bad Gateway\r\n");
        assert_eq!(est.relay.buffered(), b"X: 1\r\n\r\nbody");

        let (addr, _proxy) = http_proxy(vec![b"HTTP/1.1 502 Bad Gateway\r\n\r\n"]).await;
        let up = upstream(config(ProxyType::HttpConnect, addr));
        let (_peer, client) = pair().await;
        let err = establish(&up, client, &target()).await.err().unwrap();
        assert_eq!(err.msg, "HTTP Proxy error: HTTP/1.1 502 Bad Gateway");
    }
}
