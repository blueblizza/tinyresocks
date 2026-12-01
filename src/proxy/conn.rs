//! A TCP stream with a read buffer, for line- and size-oriented handshakes.
//!
//! Bytes read past the end of a handshake stay in the buffer. They are
//! handed to the pump with [`Conn::into_parts`], so nothing the peer sent
//! early is lost (redsocks keeps them in the bufferevent input for the same
//! reason).

use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub struct Conn {
    pub stream: TcpStream,
    buf: Vec<u8>,
    pos: usize,
}

impl Conn {
    pub fn new(stream: TcpStream) -> Self {
        Conn { stream, buf: Vec::new(), pos: 0 }
    }

    /// Bytes received but not consumed yet.
    pub fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    /// Removes and returns the bytes received but not consumed yet.
    pub fn take_buffered(&mut self) -> Vec<u8> {
        let rest = self.buf.split_off(self.pos);
        self.buf.clear();
        self.pos = 0;
        rest
    }

    /// Reads more data into the buffer. EOF is reported as `UnexpectedEof`.
    async fn fill(&mut self) -> io::Result<()> {
        // Drop consumed bytes first, so a long run of lines that never ends
        // exactly at the end of a read can't grow the buffer.
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let mut chunk = [0u8; 4096];
        let n = self.stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"));
        }
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(())
    }

    /// Reads exactly `n` bytes.
    pub async fn read_exact(&mut self, n: usize) -> io::Result<Vec<u8>> {
        while self.buffered().len() < n {
            self.fill().await?;
        }
        let out = self.buf[self.pos..self.pos + n].to_vec();
        self.pos += n;
        Ok(out)
    }

    /// Reads one line ending in `\n` and returns it without `\r\n` / `\n`
    /// (libevent's `EVBUFFER_EOL_CRLF`). Fails if no line end is found within
    /// `limit` bytes.
    pub async fn read_line(&mut self, limit: usize) -> io::Result<String> {
        loop {
            if let Some(i) = self.buffered().iter().position(|&b| b == b'\n') {
                let mut line = &self.buf[self.pos..self.pos + i];
                if line.last() == Some(&b'\r') {
                    line = &line[..line.len() - 1];
                }
                let line = String::from_utf8_lossy(line).into_owned();
                self.pos += i + 1;
                return Ok(line);
            }
            if self.buffered().len() >= limit {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("line is longer than {limit} bytes")));
            }
            self.fill().await?;
        }
    }

    pub async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.stream.write_all(data).await
    }

    /// Splits into the stream and the unread buffered bytes.
    pub fn into_parts(mut self) -> (TcpStream, Vec<u8>) {
        let rest = self.buf.split_off(self.pos);
        (self.stream, rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (b, _) = l.accept().await.unwrap();
        (a, b)
    }

    #[tokio::test]
    async fn lines_exact_and_leftover() {
        let (mut a, b) = pair().await;
        a.write_all(b"HTTP/1.0 200 OK\r\nX: y\n\r\nAB").await.unwrap();
        a.write_all(b"CDEF").await.unwrap();
        let mut c = Conn::new(b);
        assert_eq!(c.read_line(100).await.unwrap(), "HTTP/1.0 200 OK");
        assert_eq!(c.read_line(100).await.unwrap(), "X: y");
        assert_eq!(c.read_line(100).await.unwrap(), "");
        assert_eq!(c.read_exact(3).await.unwrap(), b"ABC");
        drop(a);
        let mut rest = c.buffered().to_vec();
        let (mut s, _) = c.into_parts();
        s.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"DEF");
    }

    #[tokio::test]
    async fn consumed_bytes_are_reclaimed() {
        let (mut a, b) = pair().await;
        let mut c = Conn::new(b);
        // Lines that never end exactly at the end of a read.
        let line = [b'x'; 97];
        let writer = tokio::spawn(async move {
            for _ in 0..2000 {
                a.write_all(&line).await.unwrap();
                a.write_all(b"\r\n").await.unwrap();
            }
        });
        for _ in 0..2000 {
            assert_eq!(c.read_line(1000).await.unwrap().len(), 97);
            assert!(c.buf.len() <= 4096 + 1000, "buffer grew to {} bytes", c.buf.len());
        }
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn line_limit_and_eof() {
        let (mut a, b) = pair().await;
        a.write_all(&[b'x'; 20]).await.unwrap();
        let mut c = Conn::new(b);
        assert_eq!(c.read_line(10).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
        drop(a);
        let (a2, b2) = pair().await;
        drop(a2);
        let mut c2 = Conn::new(b2);
        assert_eq!(c2.read_exact(1).await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }
}
