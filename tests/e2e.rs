//! End-to-end TCP tests: a client connects to a tinyresocks listener with
//! `redirector = generic`, so the "original destination" is the listener
//! itself. Each mock proxy checks the handshake, then echoes data back as the
//! destination would.

use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use tinyresocks::config::Config;
use tinyresocks::net::{tcp_listener, v4};
use tinyresocks::tcp::{self, Instance, Tracker};

const TIMEOUT: Duration = Duration::from_secs(5);

/// Starts one redsocks instance for `proxy` with extra config lines; returns
/// the address clients connect to.
async fn redsocks(proxy: SocketAddrV4, extra: &str) -> SocketAddrV4 {
    serve(&config(proxy, extra), 0, Tracker::new(100, 0, 100))
}

fn config(proxy: SocketAddrV4, extra: &str) -> Config {
    let text = format!(
        "base {{ redirector = generic; log_info = off; }}\n\
         redsocks {{ local_ip = 127.0.0.1; local_port = 1; ip = 127.0.0.1; port = {}; {extra} }}",
        proxy.port()
    );
    let cfg = Config::parse(&text).unwrap();
    // Parsing doesn't touch the logger; the binary applies these in base::prepare.
    tinyresocks::log::preopen("stderr", cfg.base.log_debug, cfg.base.log_info).unwrap();
    cfg
}

/// Serves the config's first `redsocks` section on a new listener as
/// instance `index`; returns the listener's address.
fn serve(cfg: &Config, index: usize, tracker: Arc<Tracker>) -> SocketAddrV4 {
    let std_listener = tcp_listener("127.0.0.1:0".parse().unwrap(), 128).unwrap();
    let addr = v4(std_listener.local_addr().unwrap()).unwrap();
    let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
    let inst = Arc::new(Instance::new(index, cfg.redsocks[0].clone(), &cfg.base));
    tokio::spawn(tcp::serve(listener, inst, tracker));
    addr
}

async fn proxy_listener() -> (TcpListener, SocketAddrV4) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = v4(l.local_addr().unwrap()).unwrap();
    (l, a)
}

/// Echo until EOF, then close: the half-close test of the pump.
async fn echo<S: AsyncRead + tokio::io::AsyncWrite + Unpin>(mut s: S) {
    let mut data = Vec::new();
    s.read_to_end(&mut data).await.unwrap();
    s.write_all(&data).await.unwrap();
    s.shutdown().await.unwrap();
}

/// Sends `msg`, half-closes and returns everything the other side sent.
async fn round_trip(addr: SocketAddrV4, msg: &[u8]) -> Vec<u8> {
    tokio::time::timeout(TIMEOUT, async {
        let mut c = TcpStream::connect(SocketAddr::V4(addr)).await.unwrap();
        c.write_all(msg).await.unwrap();
        c.shutdown().await.unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        got
    })
    .await
    .expect("round trip timed out")
}

/// Asserts the client is disconnected without receiving anything. Unread
/// data makes the kernel reset the connection, so a reset counts as closed.
async fn expect_dropped(addr: SocketAddrV4) {
    tokio::time::timeout(TIMEOUT, async {
        let mut c = TcpStream::connect(SocketAddr::V4(addr)).await.unwrap();
        c.write_all(b"data").await.unwrap();
        let mut got = Vec::new();
        match c.read_to_end(&mut got).await {
            Ok(_) => assert!(got.is_empty()),
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset),
        }
    })
    .await
    .expect("client was not dropped")
}

/// Reads an HTTP head (through the empty line).
async fn read_head<R: AsyncBufReadExt + Unpin>(r: &mut R) -> String {
    let mut head = String::new();
    loop {
        let n = r.read_line(&mut head).await.unwrap();
        if n == 0 || head.ends_with("\r\n\r\n") {
            return head;
        }
    }
}

/// Runs the client side, then waits for the mock proxy before returning what
/// the client got. A failed assertion in the mock usually makes tinyresocks
/// drop the client, so the mock's panic is reported first: it names the cause,
/// while the client's empty read or reset only shows a symptom.
async fn with_mock<T: Send + 'static>(mock: JoinHandle<()>, client: impl Future<Output = T> + Send + 'static) -> T {
    let client = tokio::spawn(client).await;
    match tokio::time::timeout(TIMEOUT, mock).await {
        Ok(Err(e)) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Ok(r) => r.unwrap(),
        Err(_) if client.is_ok() => panic!("mock proxy did not finish"),
        Err(_) => {}
    }
    client.unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
}

#[tokio::test]
async fn socks4() {
    let (l, proxy) = proxy_listener().await;
    let addr_slot = Arc::new(std::sync::OnceLock::<SocketAddrV4>::new());
    let slot = addr_slot.clone();
    let mock = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut req = [0u8; 8];
        s.read_exact(&mut req).await.unwrap();
        let mut user = Vec::new();
        loop {
            let b = s.read_u8().await.unwrap();
            if b == 0 {
                break;
            }
            user.push(b);
        }
        let dest = slot.get().unwrap();
        assert_eq!(req[..2], [4, 1]);
        assert_eq!(u16::from_be_bytes([req[2], req[3]]), dest.port());
        assert_eq!(req[4..8], dest.ip().octets());
        assert_eq!(user, b"alice");
        s.write_all(&[0, 0x5a, 0, 0, 0, 0, 0, 0]).await.unwrap();
        echo(s).await;
    });
    let addr = redsocks(proxy, "type = socks4; login = alice;").await;
    addr_slot.set(addr).unwrap();
    assert_eq!(with_mock(mock, round_trip(addr, b"hello socks4")).await, b"hello socks4");
}

#[tokio::test]
async fn socks5_with_password() {
    let (l, proxy) = proxy_listener().await;
    let mock = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut m = [0u8; 4];
        s.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [5, 2, 0, 2], "offers none and password");
        s.write_all(&[5, 2]).await.unwrap();
        let mut auth = [0u8; 1 + 1 + 3 + 1 + 6];
        s.read_exact(&mut auth).await.unwrap();
        assert_eq!(&auth, b"\x01\x03bob\x06secret");
        s.write_all(&[1, 0]).await.unwrap();
        let mut req = [0u8; 10];
        s.read_exact(&mut req).await.unwrap();
        assert_eq!(req[..4], [5, 1, 0, 1]);
        // Reply with a domain bound address, which must be skipped.
        s.write_all(&[5, 0, 0, 3, 3, b'a', b'b', b'c', 0, 80]).await.unwrap();
        echo(s).await;
    });
    let addr = redsocks(proxy, "type = socks5; login = bob; password = secret;").await;
    assert_eq!(with_mock(mock, round_trip(addr, b"hello socks5")).await, b"hello socks5");
}

#[tokio::test]
async fn socks5_failure_closes_client() {
    let (l, proxy) = proxy_listener().await;
    let mock = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut m = [0u8; 3];
        s.read_exact(&mut m).await.unwrap();
        s.write_all(&[5, 0]).await.unwrap();
        let mut req = [0u8; 10];
        s.read_exact(&mut req).await.unwrap();
        s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap(); // connection refused
    });
    let addr = redsocks(proxy, "type = socks5;").await;
    with_mock(mock, expect_dropped(addr)).await;
}

#[tokio::test]
async fn http_connect_basic_auth_retry() {
    let (l, proxy) = proxy_listener().await;
    let mock = tokio::spawn(async move {
        // First attempt: no credentials, ask for Basic auth.
        let (s, _) = l.accept().await.unwrap();
        let mut r = BufReader::new(s);
        let head = read_head(&mut r).await;
        assert!(head.starts_with("CONNECT 127.0.0.1:"), "{head}");
        assert!(!head.contains("Proxy-Authorization"));
        r.get_mut()
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"t\"\r\n\r\n")
            .await
            .unwrap();
        drop(r);

        // Second attempt carries the credentials.
        let (s, _) = l.accept().await.unwrap();
        let mut r = BufReader::new(s);
        let head = read_head(&mut r).await;
        let creds = base64::engine::general_purpose::STANDARD.encode("carol:pw");
        assert!(head.contains(&format!("Proxy-Authorization: Basic {creds}\r\n")), "{head}");
        assert!(head.contains("X-Forwarded-For: 127.0.0.1\r\n"), "{head}");
        r.get_mut().write_all(b"HTTP/1.0 200 Connection established\r\nVia: mock\r\n\r\n").await.unwrap();
        echo(r).await;
    });
    let addr =
        redsocks(proxy, "type = http-connect; login = carol; password = pw; disclose_src = X-Forwarded-For;").await;
    assert_eq!(with_mock(mock, round_trip(addr, b"tunnelled")).await, b"tunnelled");
}

#[tokio::test]
async fn http_connect_forwards_error_page() {
    let (l, proxy) = proxy_listener().await;
    let page = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 4\r\n\r\nnope";
    let mock = tokio::spawn(async move {
        let (s, _) = l.accept().await.unwrap();
        let mut r = BufReader::new(s);
        read_head(&mut r).await;
        r.get_mut().write_all(page).await.unwrap();
        // The relay's write side is shut down: the proxy sees EOF.
        let mut rest = Vec::new();
        r.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    });
    let addr = redsocks(proxy, "type = http-connect; on_proxy_fail = forward_http_err;").await;
    assert_eq!(with_mock(mock, round_trip(addr, b"ignored")).await, page);
}

#[tokio::test]
async fn http_relay_rewrites_request() {
    let (l, proxy) = proxy_listener().await;
    let mock = tokio::spawn(async move {
        let (s, _) = l.accept().await.unwrap();
        let mut r = BufReader::new(s);
        let head = read_head(&mut r).await;
        let mut lines = head.split("\r\n");
        assert_eq!(lines.next(), Some("GET http://example.com/path HTTP/1.1"));
        let rest: Vec<&str> = lines.collect();
        assert!(rest.contains(&"Host: example.com"), "{head}");
        assert!(rest.contains(&"Proxy-Connection: close"), "{head}");
        assert!(rest.contains(&"Connection: close"), "{head}");
        assert!(!rest.contains(&"Connection: keep-alive"), "{head}");
        r.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi").await.unwrap();
        r.get_mut().shutdown().await.unwrap();
    });
    let addr = redsocks(proxy, "type = http-relay;").await;
    let req = b"GET /path HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n";
    let got = with_mock(mock, round_trip(addr, req)).await;
    assert_eq!(got, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
}

#[tokio::test]
async fn proxy_down_closes_client() {
    // Nothing listens on the proxy port. The socket stays bound without
    // listen(), so connects are refused and no parallel test can take the port.
    let held = tokio::net::TcpSocket::new_v4().unwrap();
    held.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let proxy = v4(held.local_addr().unwrap()).unwrap();
    let addr = redsocks(proxy, "type = socks5;").await;
    expect_dropped(addr).await;
    drop(held);
}

#[tokio::test]
async fn conn_max_holds_across_listeners() {
    // The proxy never answers, which keeps clients registered. It drops the
    // first client's connection on request, then reports the next one.
    let (l, proxy) = proxy_listener().await;
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let (next_tx, next_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let (first, _) = l.accept().await.unwrap();
        let _ = release_rx.await;
        drop(first);
        let (_second, _) = l.accept().await.unwrap();
        let _ = next_tx.send(());
        std::future::pending::<()>().await;
    });
    let cfg = config(proxy, "type = socks5;");
    let tracker = Tracker::new(1, 0, 10);
    let first = serve(&cfg, 0, tracker.clone());
    let second = serve(&cfg, 1, tracker.clone());

    let _a = TcpStream::connect(SocketAddr::V4(first)).await.unwrap();
    tokio::time::timeout(TIMEOUT, async {
        while tracker.is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("first client registered");
    // The second listener was already waiting in accept() when the first
    // one filled the last slot.
    let _b = TcpStream::connect(SocketAddr::V4(second)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(tracker.len(), 1, "redsocks_conn_max = 1 is shared by both listeners");

    // Once the first client is gone, the waiting one is admitted.
    release_tx.send(()).unwrap();
    tokio::time::timeout(TIMEOUT, next_rx).await.expect("second client admitted").unwrap();
    assert_eq!(tracker.len(), 1);
}
