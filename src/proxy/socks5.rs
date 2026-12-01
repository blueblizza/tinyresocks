//! SOCKS5 client handshake (RFC 1928, RFC 1929 password auth), port of
//! socks5.c. Used by TCP CONNECT and by redudp's UDP ASSOCIATE.

use std::net::{Ipv4Addr, SocketAddrV4};

use super::{Conn, Error};

pub const VER: u8 = 5;
pub const CMD_CONNECT: u8 = 1;
pub const CMD_UDP_ASSOCIATE: u8 = 3;

const AUTH_NONE: u8 = 0;
const AUTH_PASSWORD: u8 = 2;
const AUTH_INVALID: u8 = 0xFF;
const PASSWORD_VER: u8 = 1;

pub const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_IPV6: u8 = 4;

const STATUS: [&str; 9] = [
    "ok",
    "server failure",
    "connection not allowed by ruleset",
    "network unreachable",
    "host unreachable",
    "connection refused",
    "TTL expired",
    "command not supported",
    "address type not supported",
];

pub fn status_str(status: u8) -> &'static str {
    STATUS.get(status as usize).copied().unwrap_or("?")
}

/// Login/password checks from `socks5_instance_init`: both or none, each at
/// most 255 bytes. Invalid credentials are dropped with a warning.
pub fn sanitize_creds(login: Option<String>, password: Option<String>) -> Option<(String, String)> {
    match (login, password) {
        (None, None) => None,
        (Some(l), Some(p)) => {
            if l.len() > 255 {
                log_warn!("Socks5 login can't be more than 255 chars, <{l}> is too long");
                None
            } else if p.len() > 255 {
                log_warn!("Socks5 password can't be more than 255 chars, it is {} bytes long", p.len());
                None
            } else {
                Some((l, p))
            }
        }
        _ => {
            log_warn!("Socks5 needs either both login and password or none of them");
            None
        }
    }
}

/// `[5, n, methods...]`: "no auth", plus "password" when we have credentials.
pub fn methods(do_password: bool) -> Vec<u8> {
    if do_password { vec![VER, 2, AUTH_NONE, AUTH_PASSWORD] } else { vec![VER, 1, AUTH_NONE] }
}

/// Validates the `{ver, method}` reply and returns the chosen method.
pub fn check_method_reply(reply: &[u8], do_password: bool) -> Result<u8, Error> {
    let why = if reply[0] != VER {
        "Socks5 server reported unexpected auth methods reply version..."
    } else if reply[1] == AUTH_INVALID {
        "Socks5 server refused all our auth methods."
    } else if reply[1] != AUTH_NONE && !(reply[1] == AUTH_PASSWORD && do_password) {
        "Socks5 server requested unexpected auth method..."
    } else {
        return Ok(reply[1]);
    };
    Err(Error::relay(format!("socks5_is_known_auth_method: {why}")))
}

/// RFC 1929 `[1, ulen, user, plen, pass]`.
pub fn password_request(login: &str, password: &str) -> Vec<u8> {
    let mut req = vec![PASSWORD_VER, login.len() as u8];
    req.extend_from_slice(login.as_bytes());
    req.push(password.len() as u8);
    req.extend_from_slice(password.as_bytes());
    req
}

/// `[5, cmd, 0, ATYP_IPV4, ip, port]`
pub fn command(cmd: u8, addr: SocketAddrV4) -> Vec<u8> {
    let mut req = vec![VER, cmd, 0, ATYP_IPV4];
    req.extend_from_slice(&addr.ip().octets());
    req.extend_from_slice(&addr.port().to_be_bytes());
    req
}

/// Method negotiation plus optional password authentication.
pub async fn negotiate(relay: &mut Conn, creds: Option<(&str, &str)>) -> Result<(), Error> {
    relay.write_all(&methods(creds.is_some())).await.map_err(Error::relay_io)?;
    let reply = relay.read_exact(2).await.map_err(Error::relay_io)?;
    if check_method_reply(&reply, creds.is_some())? == AUTH_PASSWORD {
        let (login, password) = creds.expect("checked by check_method_reply");
        relay.write_all(&password_request(login, password)).await.map_err(Error::relay_io)?;
        let reply = relay.read_exact(2).await.map_err(Error::relay_io)?;
        if reply[0] != PASSWORD_VER {
            return Err(Error::relay(format!("Socks5 server reported unexpected auth reply version {}", reply[0])));
        }
        if reply[1] != 0 {
            return Err(Error::relay(format!("Socks5 auth failure, status {}", reply[1])));
        }
    }
    Ok(())
}

/// Sends a command and reads the reply, including the bound address. An IPv4
/// bound address is returned; IPv6 and domain addresses are skipped.
pub async fn request(relay: &mut Conn, cmd: u8, addr: SocketAddrV4) -> Result<Option<SocketAddrV4>, Error> {
    relay.write_all(&command(cmd, addr)).await.map_err(Error::relay_io)?;
    let head = relay.read_exact(4).await.map_err(Error::relay_io)?;
    if head[0] != VER {
        return Err(Error::relay("Socks5 server reported unexpected reply version..."));
    }
    if head[1] != 0 {
        return Err(Error::relay(format!("Socks5 server status: {} ({})", status_str(head[1]), head[1])));
    }
    let io = Error::relay_io;
    match head[3] {
        ATYP_IPV4 => {
            let a = relay.read_exact(6).await.map_err(io)?;
            let ip = Ipv4Addr::new(a[0], a[1], a[2], a[3]);
            Ok(Some(SocketAddrV4::new(ip, u16::from_be_bytes([a[4], a[5]]))))
        }
        ATYP_IPV6 => {
            relay.read_exact(16 + 2).await.map_err(io)?;
            Ok(None)
        }
        ATYP_DOMAIN => {
            let len = relay.read_exact(1).await.map_err(io)?[0] as usize;
            relay.read_exact(len + 2).await.map_err(io)?;
            Ok(None)
        }
        _ => Err(Error::relay("Socks5 server reported unexpected address type...")),
    }
}

/// Full CONNECT handshake for the TCP relay.
pub async fn connect(relay: &mut Conn, dest: SocketAddrV4, creds: Option<(&str, &str)>) -> Result<(), Error> {
    negotiate(relay, creds).await?;
    request(relay, CMD_CONNECT, dest).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn encodings() {
        assert_eq!(methods(false), [5, 1, 0]);
        assert_eq!(methods(true), [5, 2, 0, 2]);
        assert_eq!(password_request("ab", "xyz"), [1, 2, b'a', b'b', 3, b'x', b'y', b'z']);
        assert_eq!(command(CMD_CONNECT, "1.2.3.4:443".parse().unwrap()), [5, 1, 0, 1, 1, 2, 3, 4, 1, 187]);
        assert_eq!(command(CMD_UDP_ASSOCIATE, "0.0.0.0:0".parse().unwrap()), [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn method_replies() {
        assert_eq!(check_method_reply(&[5, 0], false).unwrap(), 0);
        assert_eq!(check_method_reply(&[5, 2], true).unwrap(), 2);
        assert!(check_method_reply(&[5, 2], false).is_err());
        assert!(check_method_reply(&[5, 0xFF], true).unwrap_err().msg.contains("refused all"));
        assert!(check_method_reply(&[4, 0], true).is_err());
    }

    #[test]
    fn creds() {
        assert_eq!(sanitize_creds(Some("a".into()), Some("b".into())), Some(("a".into(), "b".into())));
        assert_eq!(sanitize_creds(Some("a".into()), None), None);
        assert_eq!(sanitize_creds(Some("x".repeat(256)), Some("b".into())), None);
        assert_eq!(status_str(5), "connection refused");
        assert_eq!(status_str(42), "?");
    }

    /// Runs `connect` against a scripted server that answers with `reply`
    /// and then sends `extra` bytes.
    async fn scripted(reply: Vec<u8>, creds: Option<(&str, &str)>) -> (Result<(), Error>, Vec<u8>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut got = vec![0u8; 256];
            let mut seen = Vec::new();
            s.write_all(&reply).await.unwrap();
            // Collect whatever the client sends until it closes.
            loop {
                match s.read(&mut got).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => seen.extend_from_slice(&got[..n]),
                }
            }
            seen
        });
        let mut c = Conn::new(TcpStream::connect(addr).await.unwrap());
        let r = connect(&mut c, "10.0.0.1:80".parse().unwrap(), creds).await;
        let leftover = c.buffered().to_vec();
        drop(c);
        let _ = server.await;
        (r, leftover)
    }

    #[tokio::test]
    async fn connect_no_auth_with_domain_reply_and_early_data() {
        let mut reply = vec![5, 0, 5, 0, 0, 3, 3, b'a', b'b', b'c', 0, 80];
        reply.extend_from_slice(b"early");
        let (r, leftover) = scripted(reply, None).await;
        r.unwrap();
        assert_eq!(leftover, b"early");
    }

    #[tokio::test]
    async fn connect_password_ipv6_reply() {
        let mut reply = vec![5, 2, 1, 0, 5, 0, 0, 4];
        reply.extend_from_slice(&[0; 18]);
        let (r, _) = scripted(reply, Some(("u", "p"))).await;
        r.unwrap();
    }

    #[tokio::test]
    async fn connect_failures() {
        let (r, _) = scripted(vec![5, 2, 1, 1], Some(("u", "p"))).await;
        assert_eq!(r.unwrap_err().msg, "Socks5 auth failure, status 1");
        let (r, _) = scripted(vec![5, 0, 5, 5, 0, 1], None).await;
        assert_eq!(r.unwrap_err().msg, "Socks5 server status: connection refused (5)");
    }
}
