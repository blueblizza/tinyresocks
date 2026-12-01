//! HTTP proxy authentication: Basic and Digest (RFC 2617), port of
//! http-auth.c.
//!
//! The last `Proxy-Authenticate` challenge is kept per instance, so later
//! connections authenticate up front. `count` is the number of requests sent
//! since the challenge was stored. A 407 to the first request that answered
//! a newly stored challenge (`count == 1`) means the credentials are wrong.
//!
//! redsocks reads `count` when the 407 arrives, so another connection that
//! stored a challenge in the meantime can make a request that sent no
//! credentials fail. Here each request keeps its own [`Attempt`].

use base64::Engine;
use md5::{Digest as _, Md5};

use super::starts_with_ignore_case;

pub const REQUEST_HEADER: &str = "Proxy-Authenticate:";
pub const RESPONSE_HEADER: &str = "Proxy-Authorization:";

/// The scheme of the stored challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Challenge {
    Basic,
    /// Digest, with the parameter list that follows the scheme name.
    Digest(String),
}

#[derive(Debug, Default)]
pub struct AuthState {
    challenge: Option<String>,
    count: u32,
}

/// What one request was sent with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    /// The scheme to answer with, if a known challenge is stored.
    pub challenge: Option<Challenge>,
    /// Requests sent since the challenge was stored, this one included (the
    /// Digest nonce count).
    pub nc: u32,
    /// Whether any challenge was stored.
    stored: bool,
}

impl Attempt {
    /// A 407 to this request means the credentials were refused: it was the
    /// first to answer a newly stored challenge.
    pub fn refused_on_407(&self) -> bool {
        self.stored && self.nc == 1
    }
}

impl AuthState {
    /// Stores the challenge from a `Proxy-Authenticate:` header line and
    /// resets the request counter.
    pub fn set_challenge(&mut self, header_line: &str) {
        let value = header_line.get(REQUEST_HEADER.len()..).unwrap_or("").trim_start();
        self.challenge = Some(value.to_string());
        self.count = 0;
    }

    /// Counts one more request and returns what it is sent with.
    pub fn next_request(&mut self) -> Attempt {
        self.count += 1;
        let challenge = self.challenge.as_deref().and_then(|c| {
            if starts_with_ignore_case(c, "Basic") {
                Some(Challenge::Basic)
            } else if starts_with_ignore_case(c, "Digest") {
                Some(Challenge::Digest(c.get(7..).unwrap_or("").to_string()))
            } else {
                None
            }
        });
        Attempt { challenge, nc: self.count, stored: self.challenge.is_some() }
    }
}

/// Builds the `Proxy-Authorization: <scheme> <credentials>` header line
/// (without CRLF), or `None` if the challenge can't be answered.
pub fn authorization(ch: &Challenge, user: &str, password: &str, method: &str, uri: &str, nc: u32) -> Option<String> {
    let (scheme, creds) = match ch {
        Challenge::Basic => ("Basic", basic(user, password)),
        Challenge::Digest(params) => ("Digest", digest(params, user, password, method, uri, nc, &cnonce())?),
    };
    Some(format!("{RESPONSE_HEADER} {scheme} {creds}"))
}

fn cnonce() -> String {
    format!("{:08x}{:08x}", crate::util::rand_u32(), crate::util::rand_u32())
}

pub fn basic(user: &str, password: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
}

fn md5_hex(parts: &[&str]) -> String {
    let mut h = Md5::new();
    for p in parts {
        h.update(p.as_bytes());
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Computes the Digest credentials for the challenge parameters `params`.
/// Only `qop=auth` (or no qop) is supported; `auth-int` alone is refused.
pub fn digest(
    params: &str,
    user: &str,
    password: &str,
    method: &str,
    uri: &str,
    nc: u32,
    cnonce: &str,
) -> Option<String> {
    let (mut realm, mut opaque, mut nonce, mut qop) = (None, None, None, None);
    let mut src = params;
    while let Some((name, value)) = extract_param(&mut src, b',') {
        let slot = match name.to_ascii_lowercase().as_str() {
            "realm" => &mut realm,
            "opaque" => &mut opaque,
            "nonce" => &mut nonce,
            "qop" => &mut qop,
            _ => continue,
        };
        *slot = Some(value);
    }
    let (realm, nonce) = (realm?, nonce?);
    let qop = match qop {
        None => None,
        Some(q) if q.split(',').any(|t| t.trim().eq_ignore_ascii_case("auth")) => Some("auth"),
        Some(_) => return None,
    };

    let ha1 = md5_hex(&[user, ":", realm, ":", password]);
    let ha2 = md5_hex(&[method, ":", uri]);
    let nc = format!("{nc:08x}");
    let response = match qop {
        Some(q) => md5_hex(&[&ha1, ":", nonce, ":", &nc, ":", cnonce, ":", q, ":", &ha2]),
        None => md5_hex(&[&ha1, ":", nonce, ":", &ha2]),
    };

    let mut out = format!(r#"username="{user}", realm="{realm}", nonce="{nonce}", uri="{uri}", response="{response}""#);
    if let Some(q) = qop {
        out += &format!(r#", qop={q}, nc={nc}, cnonce="{cnonce}""#);
    }
    if let Some(o) = opaque {
        out += &format!(r#", opaque="{o}""#);
    }
    Some(out)
}

/// Port of wget's `extract_param`: takes the next `name[=value]` pair off
/// `src`. Values may be quoted. Returns `None` at the end or on a syntax
/// error.
fn extract_param<'a>(src: &mut &'a str, sep: u8) -> Option<(&'a str, &'a str)> {
    let s = src.as_bytes();
    let len = s.len();
    let skip_ws = |mut p: usize| {
        while p < len && s[p].is_ascii_whitespace() {
            p += 1;
        }
        p
    };

    let mut p = skip_ws(0);
    if p == len {
        *src = "";
        return None;
    }
    let nb = p;
    while p < len && !s[p].is_ascii_whitespace() && s[p] != b'=' && s[p] != sep {
        p += 1;
    }
    if p == nb {
        return None;
    }
    let name = &src[nb..p];

    p = skip_ws(p);
    if p == len || s[p] == sep {
        if p < len {
            p += 1;
        }
        *src = &src[p..];
        return Some((name, ""));
    }
    if s[p] != b'=' {
        return None;
    }
    p = skip_ws(p + 1);

    let value;
    if p < len && s[p] == b'"' {
        p += 1;
        let vb = p;
        while p < len && s[p] != b'"' {
            p += 1;
        }
        if p == len {
            return None;
        }
        value = &src[vb..p];
        p += 1;
        while p < len && s[p] != sep {
            p += 1;
        }
        if p < len {
            p += 1;
        }
    } else {
        let vb = p;
        while p < len && s[p] != sep {
            p += 1;
        }
        value = src[vb..p].trim_end();
        if p < len {
            p += 1;
        }
    }
    *src = &src[p..];
    Some((name, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_rfc2617() {
        assert_eq!(basic("Aladdin", "open sesame"), "QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
    }

    #[test]
    fn digest_rfc2617_example() {
        let params = r#"realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41""#;
        let d = digest(params, "Mufasa", "Circle Of Life", "GET", "/dir/index.html", 1, "0a4f113b").unwrap();
        assert_eq!(
            d,
            r#"username="Mufasa", realm="testrealm@host.com", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", uri="/dir/index.html", response="6629fae49393a05397450978507c4ef1", qop=auth, nc=00000001, cnonce="0a4f113b", opaque="5ccc069c403ebaf9f0171e9517f40e41""#
        );
    }

    #[test]
    fn digest_without_qop_and_rejections() {
        let d = digest(r#"realm="r", nonce="n""#, "u", "p", "CONNECT", "1.2.3.4:443", 1, "c").unwrap();
        let ha1 = md5_hex(&["u:r:p"]);
        let ha2 = md5_hex(&["CONNECT:1.2.3.4:443"]);
        let resp = md5_hex(&[&ha1, ":n:", &ha2]);
        assert_eq!(d, format!(r#"username="u", realm="r", nonce="n", uri="1.2.3.4:443", response="{resp}""#));
        assert!(digest(r#"nonce="n""#, "u", "p", "GET", "/", 1, "c").is_none());
        assert!(digest(r#"realm="r", nonce="n", qop="auth-int""#, "u", "p", "GET", "/", 1, "c").is_none());
    }

    #[test]
    fn params() {
        let mut s = r#" a=1 , b = "x, y" ,c, d=  tail  "#;
        assert_eq!(extract_param(&mut s, b','), Some(("a", "1")));
        assert_eq!(extract_param(&mut s, b','), Some(("b", "x, y")));
        assert_eq!(extract_param(&mut s, b','), Some(("c", "")));
        assert_eq!(extract_param(&mut s, b','), Some(("d", "tail")));
        assert_eq!(extract_param(&mut s, b','), None);
        let mut bad = r#"a="open"#;
        assert_eq!(extract_param(&mut bad, b','), None);
    }

    #[test]
    fn state_machine() {
        let mut st = AuthState::default();
        let unauthenticated = st.next_request();
        assert_eq!((&unauthenticated.challenge, unauthenticated.nc), (&None, 1));
        assert!(!unauthenticated.refused_on_407());
        st.set_challenge("Proxy-Authenticate:   Digest realm=\"r\", nonce=\"n\"");
        let first = st.next_request();
        assert_eq!(first.challenge, Some(Challenge::Digest("realm=\"r\", nonce=\"n\"".into())));
        assert_eq!(first.nc, 1);
        assert!(first.refused_on_407());
        // The verdict is fixed when the request is built: the request sent
        // without credentials still gets its retry.
        assert!(!unauthenticated.refused_on_407());
        let second = st.next_request();
        assert_eq!(second.nc, 2);
        assert!(!second.refused_on_407(), "a 407 after earlier successes refreshes the challenge");
        st.set_challenge("Proxy-Authenticate: Unknown x");
        assert!(st.next_request().refused_on_407(), "an unusable challenge also counts");
        st.set_challenge("proxy-authenticate: basic realm=x");
        assert_eq!(st.next_request().challenge, Some(Challenge::Basic));
        let h = authorization(&Challenge::Basic, "a", "b", "CONNECT", "x", 1).unwrap();
        assert_eq!(h, "Proxy-Authorization: Basic YTpi");
    }
}
