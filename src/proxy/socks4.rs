//! SOCKS4 CONNECT (port of socks4.c).

use std::net::SocketAddrV4;

use super::{Conn, Error};

const VER: u8 = 4;
const CMD_CONNECT: u8 = 1;
const STATUS_OK: u8 = 90;

/// `[4, 1, port, ipv4, userid, 0]`
pub fn request(dest: SocketAddrV4, login: Option<&str>) -> Vec<u8> {
    let mut req = vec![VER, CMD_CONNECT];
    req.extend_from_slice(&dest.port().to_be_bytes());
    req.extend_from_slice(&dest.ip().octets());
    req.extend_from_slice(login.unwrap_or("").as_bytes());
    req.push(0);
    req
}

/// Checks the 8-byte reply `{ver=0, status, port, addr}`.
pub fn check_reply(reply: &[u8]) -> Result<(), Error> {
    if reply[0] != 0 {
        return Err(Error::relay("Socks4 server reported unexpected reply version..."));
    }
    match reply[1] {
        STATUS_OK => Ok(()),
        status => {
            let name = match status {
                91 => "fail",
                92 => "no ident",
                93 => "fake ident",
                _ => "?",
            };
            Err(Error::relay(format!("Socks4 server status: {name} ({status})")))
        }
    }
}

pub async fn handshake(relay: &mut Conn, dest: SocketAddrV4, login: Option<&str>) -> Result<(), Error> {
    relay.write_all(&request(dest, login)).await.map_err(Error::relay_io)?;
    let reply = relay.read_exact(8).await.map_err(Error::relay_io)?;
    check_reply(&reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode() {
        let dest = "1.2.3.4:80".parse().unwrap();
        assert_eq!(request(dest, None), [4, 1, 0, 80, 1, 2, 3, 4, 0]);
        assert_eq!(request(dest, Some("bob")), [4, 1, 0, 80, 1, 2, 3, 4, b'b', b'o', b'b', 0]);
    }

    #[test]
    fn replies() {
        assert!(check_reply(&[0, 90, 0, 0, 0, 0, 0, 0]).is_ok());
        assert_eq!(check_reply(&[0, 91, 0, 0, 0, 0, 0, 0]).unwrap_err().msg, "Socks4 server status: fail (91)");
        assert_eq!(check_reply(&[0, 99, 0, 0, 0, 0, 0, 0]).unwrap_err().msg, "Socks4 server status: ? (99)");
        assert!(check_reply(&[4, 90, 0, 0, 0, 0, 0, 0]).is_err());
    }
}
