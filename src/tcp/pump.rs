//! Bidirectional relay with half-close, the buffer pump of redsocks.c.
//!
//! When one side reaches EOF, the write half of the other side is shut down
//! (`redsocks_shutdown(..., SHUT_WR)`) and the opposite direction keeps
//! running. An I/O error on either side ends both directions.

use std::net::Shutdown;

use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{CLIENT_RD, CLIENT_WR, ConnState, RELAY_RD, RELAY_WR};
use crate::proxy::{Error, Established, PumpMode, Side};

const BUF_SIZE: usize = 8 * 1024;

pub async fn pump(est: Established, st: &ConnState) -> Result<(), Error> {
    let Established { client, relay, mut to_client, mode } = est;
    let (mut cs, client_early) = client.into_parts();
    let (mut rs, relay_early) = relay.into_parts();
    to_client.extend_from_slice(&relay_early);

    match mode {
        PumpMode::Both => {
            let (mut cr, mut cw) = cs.split();
            let (mut rr, mut rw) = rs.split();
            let up = copy(&mut cr, &mut rw, client_early, st, Side::Client, (CLIENT_RD, RELAY_WR));
            let down = copy(&mut rr, &mut cw, to_client, st, Side::Relay, (RELAY_RD, CLIENT_WR));
            tokio::try_join!(up, down)?;
        }
        PumpMode::RelayToClientOnly => {
            // The client's request is dropped and the proxy sees EOF.
            let _ = SockRef::from(&cs).shutdown(Shutdown::Read);
            st.set_shut(CLIENT_RD);
            let _ = rs.shutdown().await;
            st.set_shut(RELAY_WR);
            let (_, mut cw) = cs.split();
            let (mut rr, _) = rs.split();
            copy(&mut rr, &mut cw, to_client, st, Side::Relay, (RELAY_RD, CLIENT_WR)).await?;
        }
    }
    Ok(())
}

fn other(side: Side) -> Side {
    match side {
        Side::Client => Side::Relay,
        Side::Relay => Side::Client,
    }
}

fn io_error(side: Side, op: &str, e: std::io::Error) -> Error {
    let name = match side {
        Side::Client => "client",
        Side::Relay => "relay",
    };
    Error { side, msg: format!("{name} error while {op}: {e}") }
}

/// Copies `r` to `w` until EOF (after writing `prefix` first), then shuts
/// down `w`. `bits` are the (read side, write side) flags to set.
async fn copy<R, W>(
    r: &mut R,
    w: &mut W,
    prefix: Vec<u8>,
    st: &ConnState,
    from: Side,
    bits: (u8, u8),
) -> Result<(), Error>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let to = other(from);
    if !prefix.is_empty() {
        w.write_all(&prefix).await.map_err(|e| io_error(to, "writing", e))?;
    }
    let mut buf = vec![0u8; BUF_SIZE];
    loop {
        let n = r.read(&mut buf).await.map_err(|e| io_error(from, "reading", e))?;
        st.touch();
        if n == 0 {
            break;
        }
        w.write_all(&buf[..n]).await.map_err(|e| io_error(to, "writing", e))?;
    }
    st.set_shut(bits.0);
    // The peer may already be gone (ENOTCONN); that is not worth a drop.
    let _ = w.shutdown().await;
    st.set_shut(bits.1);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::Conn;
    use tokio::net::{TcpListener, TcpStream};

    async fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (b, _) = l.accept().await.unwrap();
        (a, b)
    }

    #[tokio::test]
    async fn half_close_both_ways() {
        let (mut user, client) = pair().await;
        let (relay, mut server) = pair().await;
        let est = Established {
            client: Conn::new(client),
            relay: Conn::new(relay),
            to_client: b"head:".to_vec(),
            mode: PumpMode::Both,
        };
        let st = ConnState::default();
        let pumping = tokio::spawn(async move {
            let r = pump(est, &st).await;
            (r.is_ok(), st.shut_both())
        });

        user.write_all(b"request").await.unwrap();
        user.shutdown().await.unwrap();
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"request");

        // The other direction still works after the client's half-close.
        server.write_all(b"reply").await.unwrap();
        drop(server);
        let mut got = Vec::new();
        user.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"head:reply");
        assert_eq!(pumping.await.unwrap(), (true, true));
    }

    #[tokio::test]
    async fn relay_to_client_only() {
        let (mut user, client) = pair().await;
        let (relay, mut server) = pair().await;
        let est = Established {
            client: Conn::new(client),
            relay: Conn::new(relay),
            to_client: b"HTTP/1.1 502 Bad\r\n".to_vec(),
            mode: PumpMode::RelayToClientOnly,
        };
        let st = ConnState::default();
        let pumping = tokio::spawn(async move { pump(est, &st).await.is_ok() });
        // The proxy sees EOF right away and sends the rest of its reply.
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert!(got.is_empty());
        server.write_all(b"\r\nerror page").await.unwrap();
        drop(server);
        let mut got = Vec::new();
        user.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"HTTP/1.1 502 Bad\r\n\r\nerror page");
        assert!(pumping.await.unwrap());
    }
}
