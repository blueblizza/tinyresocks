//! Typed configuration built from a redsocks.conf-style file.
//!
//! Defaults and validation rules come from the `*_onenter` / `*_onexit` hooks
//! in base.c, redsocks.c and redudp.c.

mod ast;
mod lexer;

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4, ToSocketAddrs};

pub use ast::{Entry, Section};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub line: u32,
    pub msg: String,
}

impl ConfigError {
    pub fn new(line: u32, msg: impl Into<String>) -> Self {
        ConfigError { line, msg: msg.into() }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "file parsing error at line {}: {}", self.line, self.msg)
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Redirector {
    /// Linux netfilter `REDIRECT`/`DNAT`: `getsockopt(SO_ORIGINAL_DST)`.
    Iptables,
    /// The local address of the accepted socket (TPROXY or plain listening).
    Generic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyType {
    Socks4,
    Socks5,
    HttpConnect,
    HttpRelay,
}

impl ProxyType {
    pub fn name(self) -> &'static str {
        match self {
            ProxyType::Socks4 => "socks4",
            ProxyType::Socks5 => "socks5",
            ProxyType::HttpConnect => "http-connect",
            ProxyType::HttpRelay => "http-relay",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscloseSrc {
    None,
    XForwardedFor,
    ForwardedIp,
    ForwardedIpPort,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnProxyFail {
    Close,
    ForwardHttpErr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseConfig {
    pub log_debug: bool,
    pub log_info: bool,
    pub log: Option<String>,
    pub daemon: bool,
    pub user: Option<String>,
    pub group: Option<String>,
    pub chroot: Option<String>,
    pub redirector: Redirector,
    pub tcp_keepalive_time: u16,
    pub tcp_keepalive_probes: u16,
    pub tcp_keepalive_intvl: u16,
    pub rlimit_nofile: u32,
    pub redsocks_conn_max: u32,
    pub connpres_idle_timeout: u32,
    pub max_accept_backoff_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedsocksConfig {
    pub bindaddr: SocketAddrV4,
    pub relayaddr: SocketAddrV4,
    pub proxy: ProxyType,
    pub login: Option<String>,
    pub password: Option<String>,
    pub listenq: u16,
    pub disclose_src: DiscloseSrc,
    pub on_proxy_fail: OnProxyFail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedudpConfig {
    pub bindaddr: SocketAddrV4,
    pub relayaddr: SocketAddrV4,
    pub login: Option<String>,
    pub password: Option<String>,
    /// Fixed destination. `0.0.0.0` means TPROXY mode, where each packet
    /// carries its own original destination.
    pub destaddr: SocketAddrV4,
    pub udp_timeout: u16,
    pub udp_timeout_stream: u16,
    pub max_pktqueue: usize,
}

impl RedudpConfig {
    pub fn is_tproxy(&self) -> bool {
        self.destaddr.ip().is_unspecified()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub base: BaseConfig,
    pub redsocks: Vec<RedsocksConfig>,
    pub redudp: Vec<RedudpConfig>,
}

/// `SOMAXCONN` on Linux.
const SOMAXCONN: u16 = 4096;

impl Config {
    pub fn load(path: &str) -> Result<Config, ConfigError> {
        let text = std::fs::read(path).map_err(|e| ConfigError::new(0, format!("unable to read {path}: {e}")))?;
        Self::parse(&String::from_utf8_lossy(&text))
    }

    pub fn parse(src: &str) -> Result<Config, ConfigError> {
        let sections = ast::parse(&lexer::tokenize(src)?)?;
        let mut base = None;
        let mut redsocks = Vec::new();
        let mut redudp = Vec::new();
        let mut last_line = 0;
        for sec in &sections {
            last_line = sec.end_line;
            match sec.name.as_str() {
                "base" => {
                    if base.is_some() {
                        return Err(ConfigError::new(sec.line, "only one instance of base is valid"));
                    }
                    base = Some(parse_base(sec)?);
                }
                "redsocks" => redsocks.push(parse_redsocks(sec)?),
                "redudp" => redudp.push(parse_redudp(sec)?),
                "dnstc" | "dnsu2t" | "debug" => {
                    log_warn!(
                        "section <{}> at line {} is not supported by tinyresocks, ignoring it",
                        sec.name,
                        sec.line
                    );
                }
                other => return Err(ConfigError::new(sec.line, format!("unknown section <{other}>"))),
            }
        }
        let base = base.ok_or_else(|| {
            ConfigError::new(last_line, "there is no configured instance of `base`, check config file")
        })?;
        Ok(Config { base, redsocks, redudp })
    }
}

/// Feeds each `key = value` to `f`, which returns Ok(false) for an unknown key.
/// A repeated key overrides the earlier value, as in C.
fn for_each_entry(sec: &Section, mut f: impl FnMut(&str, &str) -> Result<bool, String>) -> Result<(), ConfigError> {
    for e in &sec.entries {
        match f(&e.key, &e.value) {
            Ok(true) => {}
            Ok(false) => return Err(ConfigError::new(e.line, format!("assignment with unknown key <{}>", e.key))),
            Err(msg) => {
                log_err!("file parsing error at line {}: {}", e.line, msg);
                return Err(ConfigError::new(
                    e.line,
                    format!("value <{}> can't be parsed for key <{}>", e.value, e.key),
                ));
            }
        }
    }
    Ok(())
}

fn parse_base(sec: &Section) -> Result<BaseConfig, ConfigError> {
    let mut b = BaseConfig {
        log_debug: false,
        log_info: false,
        log: None,
        daemon: false,
        user: None,
        group: None,
        chroot: None,
        redirector: Redirector::Generic,
        tcp_keepalive_time: 0,
        tcp_keepalive_probes: 0,
        tcp_keepalive_intvl: 0,
        rlimit_nofile: 0,
        redsocks_conn_max: 0,
        connpres_idle_timeout: 7440,
        max_accept_backoff_ms: 60000,
    };
    let mut redirector: Option<String> = None;
    for_each_entry(sec, |k, v| {
        match k {
            "chroot" => b.chroot = Some(v.into()),
            "user" => b.user = Some(v.into()),
            "group" => b.group = Some(v.into()),
            "redirector" => redirector = Some(v.into()),
            "log" => b.log = Some(v.into()),
            "log_debug" => b.log_debug = parse_bool(v)?,
            "log_info" => b.log_info = parse_bool(v)?,
            "daemon" => b.daemon = parse_bool(v)?,
            "tcp_keepalive_time" => b.tcp_keepalive_time = parse_u16(v)?,
            "tcp_keepalive_probes" => b.tcp_keepalive_probes = parse_u16(v)?,
            "tcp_keepalive_intvl" => b.tcp_keepalive_intvl = parse_u16(v)?,
            "rlimit_nofile" => b.rlimit_nofile = parse_u32(v)?,
            "redsocks_conn_max" => b.redsocks_conn_max = parse_u32(v)?,
            "connpres_idle_timeout" => b.connpres_idle_timeout = parse_u32(v)?,
            "max_accept_backoff" => b.max_accept_backoff_ms = parse_u32(v)?,
            _ => return Ok(false),
        }
        Ok(true)
    })?;

    let err = |msg: String| Err(ConfigError::new(sec.end_line, msg));
    if b.max_accept_backoff_ms == 0 {
        return err("`max_accept_backoff` must be positive, 0 ms is too low".into());
    }
    b.redirector = match redirector.as_deref() {
        Some("iptables") => Redirector::Iptables,
        Some("generic") => Redirector::Generic,
        Some(name @ ("pf" | "ipf")) => {
            return err(format!("`redirector` <{name}> is not supported, tinyresocks is Linux-only"));
        }
        Some(name) => return err(format!("invalid `redirector` set <{name}>")),
        None => return err("no `redirector` set".into()),
    };
    Ok(b)
}

fn parse_redsocks(sec: &Section) -> Result<RedsocksConfig, ConfigError> {
    let mut local_ip = Ipv4Addr::LOCALHOST;
    let mut local_port = 0;
    let mut ip = Ipv4Addr::LOCALHOST;
    let mut port = 0;
    let mut proxy_type: Option<String> = None;
    let mut c = RedsocksConfig {
        bindaddr: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        relayaddr: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        proxy: ProxyType::Socks5,
        login: None,
        password: None,
        listenq: SOMAXCONN,
        disclose_src: DiscloseSrc::None,
        on_proxy_fail: OnProxyFail::Close,
    };
    for_each_entry(sec, |k, v| {
        match k {
            "local_ip" => local_ip = parse_in_addr(v)?,
            "local_port" => local_port = parse_u16(v)?,
            "ip" => ip = parse_in_addr(v)?,
            "port" => port = parse_u16(v)?,
            "type" => proxy_type = Some(v.into()),
            "login" => c.login = Some(v.into()),
            "password" => c.password = Some(v.into()),
            "listenq" => c.listenq = parse_u16(v)?,
            "splice" => {
                parse_bool(v)?;
                log_warn!("`splice` is not supported by tinyresocks, ignoring it");
            }
            "disclose_src" => c.disclose_src = parse_disclose_src(v)?,
            "on_proxy_fail" => c.on_proxy_fail = parse_on_proxy_fail(v)?,
            "max_accept_backoff" => {
                return Err(
                    "max_accept_backoff is not per-port setting anymore, move it from `redsocks` to `base`".into()
                );
            }
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    c.bindaddr = SocketAddrV4::new(local_ip, local_port);
    c.relayaddr = SocketAddrV4::new(ip, port);

    let err = |msg: &str| Err(ConfigError::new(sec.end_line, msg));
    c.proxy = match proxy_type.as_deref() {
        Some("socks4") => ProxyType::Socks4,
        Some("socks5") => ProxyType::Socks5,
        Some("http-connect") => ProxyType::HttpConnect,
        Some("http-relay") => ProxyType::HttpRelay,
        Some(other) => return err(&format!("invalid `type` <{other}> for redsocks")),
        None => return err("no `type` for redsocks"),
    };
    if c.disclose_src != DiscloseSrc::None && c.proxy != ProxyType::HttpConnect {
        return err("only `http-connect` supports `disclose_src` at the moment");
    }
    if c.on_proxy_fail != OnProxyFail::Close && c.proxy != ProxyType::HttpConnect {
        return err("only `http-connect` supports `on_proxy_fail` at the moment");
    }
    Ok(c)
}

fn parse_redudp(sec: &Section) -> Result<RedudpConfig, ConfigError> {
    let mut local_ip = Ipv4Addr::LOCALHOST;
    let mut local_port = 0;
    let mut ip = Ipv4Addr::LOCALHOST;
    let mut port = 0;
    let mut dest_ip = Ipv4Addr::UNSPECIFIED;
    let mut dest_port = 0;
    let mut c = RedudpConfig {
        bindaddr: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        relayaddr: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        login: None,
        password: None,
        destaddr: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
        udp_timeout: 30,
        udp_timeout_stream: 180,
        max_pktqueue: 5,
    };
    for_each_entry(sec, |k, v| {
        match k {
            "local_ip" => local_ip = parse_in_addr(v)?,
            "local_port" => local_port = parse_u16(v)?,
            "ip" => ip = parse_in_addr(v)?,
            "port" => port = parse_u16(v)?,
            "login" => c.login = Some(v.into()),
            "password" => c.password = Some(v.into()),
            "dest_ip" => dest_ip = parse_in_addr(v)?,
            "dest_port" => dest_port = parse_u16(v)?,
            "udp_timeout" => c.udp_timeout = parse_u16(v)?,
            "udp_timeout_stream" => c.udp_timeout_stream = parse_u16(v)?,
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    c.bindaddr = SocketAddrV4::new(local_ip, local_port);
    c.relayaddr = SocketAddrV4::new(ip, port);
    c.destaddr = SocketAddrV4::new(dest_ip, dest_port);
    if c.udp_timeout_stream < c.udp_timeout {
        return Err(ConfigError::new(sec.end_line, "udp_timeout_stream should be not less then udp_timeout"));
    }
    Ok(c)
}

// ---- value parsers ---------------------------------------------------------

fn parse_bool(v: &str) -> Result<bool, String> {
    match v {
        "ok" | "on" | "yes" | "true" => Ok(true),
        "off" | "no" | "false" => Ok(false),
        _ => Err("boolean is not parsed".into()),
    }
}

/// `strtoul(token, &end, 0)` that requires the whole token to be consumed.
fn parse_ulong(v: &str) -> Result<u64, String> {
    let (digits, radix) = if let Some(hex) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        (hex, 16)
    } else if v.len() > 1 && v.starts_with('0') {
        (&v[1..], 8)
    } else {
        (v, 10)
    };
    if digits.is_empty() && radix != 16 {
        return Ok(0);
    }
    u64::from_str_radix(digits, radix).map_err(|_| "integer is not parsed".to_string())
}

fn parse_u16(v: &str) -> Result<u16, String> {
    let n = parse_ulong(v)?;
    u16::try_from(n).map_err(|_| "integer out of 16bit range".into())
}

fn parse_u32(v: &str) -> Result<u32, String> {
    let n = parse_ulong(v)?;
    u32::try_from(n).map_err(|_| "integer out of 32bit range".into())
}

/// `inet_aton`, falling back to an IPv4 name lookup. When a name resolves to
/// several addresses one is picked at random, with a warning, as in C.
fn parse_in_addr(v: &str) -> Result<Ipv4Addr, String> {
    if let Some(ip) = inet_aton(v) {
        return Ok(ip);
    }
    let addrs: Vec<Ipv4Addr> = (v, 0)
        .to_socket_addrs()
        .map_err(|e| format!("unable to resolve {v}, {e}"))?
        .filter_map(|a| match a {
            std::net::SocketAddr::V4(a) => Some(*a.ip()),
            _ => None,
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    match addrs.len() {
        0 => Err(format!("unable to resolve {v}, no IPv4 address")),
        1 => Ok(addrs[0]),
        n => {
            let ip = addrs[crate::util::rand_u32() as usize % n];
            log_warn!("{v} resolves to {n} addresses, using {ip}");
            Ok(ip)
        }
    }
}

unsafe extern "C" {
    #[link_name = "inet_aton"]
    fn c_inet_aton(cp: *const libc::c_char, inp: *mut libc::in_addr) -> libc::c_int;
}

/// libc `inet_aton`, which also accepts forms like `127.1` and `0x7f.0.0.1`.
pub fn inet_aton(v: &str) -> Option<Ipv4Addr> {
    let c = std::ffi::CString::new(v).ok()?;
    let mut addr = libc::in_addr { s_addr: 0 };
    // SAFETY: valid C string and a valid out-pointer.
    let ok = unsafe { c_inet_aton(c.as_ptr(), &mut addr) };
    (ok != 0).then(|| Ipv4Addr::from(u32::from_be(addr.s_addr)))
}

fn parse_disclose_src(v: &str) -> Result<DiscloseSrc, String> {
    match v {
        "off" | "no" | "false" => Ok(DiscloseSrc::None),
        "X-Forwarded-For" => Ok(DiscloseSrc::XForwardedFor),
        "Forwarded_ip" => Ok(DiscloseSrc::ForwardedIp),
        "Forwarded_ipport" => Ok(DiscloseSrc::ForwardedIpPort),
        _ => Err(format!("disclose_src <{v}> is not parsed")),
    }
}

fn parse_on_proxy_fail(v: &str) -> Result<OnProxyFail, String> {
    match v {
        "close" => Ok(OnProxyFail::Close),
        "forward_http_err" => Ok(OnProxyFail::ForwardHttpErr),
        _ => Err(format!("on_proxy_fail <{v}> is not parsed")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = r#"
base {
	// debug: connection progress & client list on SIGUSR1
	log_debug = off;
	log_info = on;
	log = "stderr";
	daemon = off;
	redirector = iptables;
	tcp_keepalive_time = "0x10"; // hex must be quoted, as in redsocks
	max_accept_backoff = 010;
}

redsocks {
	local_ip = 127.0.0.1;
	local_port = 12345;
	ip = 10.1.2.3;
	port = 1080;
	type = socks5;
	splice = false;
	/* login = "foobar";
	   password = "baz"; */
}

redsocks {
	local_port = 12346;
	port = 3128;
	type = http-connect;
	login = "user";
	password = "p\"w";
	disclose_src = Forwarded_ipport;
	on_proxy_fail = forward_http_err;
}

redudp {
	local_port = 10053;
	port = 1080;
	dest_ip = 8.8.8.8;
	dest_port = 53;
	udp_timeout = 30;
	udp_timeout_stream = 180;
}

dnstc { local_ip = 127.0.0.1; local_port = 5300; }
"#;

    #[test]
    fn example() {
        let c = Config::parse(EXAMPLE).unwrap();
        assert!(c.base.log_info);
        assert!(!c.base.log_debug);
        assert_eq!(c.base.log.as_deref(), Some("stderr"));
        assert_eq!(c.base.redirector, Redirector::Iptables);
        assert_eq!(c.base.tcp_keepalive_time, 16);
        assert_eq!(c.base.max_accept_backoff_ms, 8);
        assert_eq!(c.base.connpres_idle_timeout, 7440);

        assert_eq!(c.redsocks.len(), 2);
        let r = &c.redsocks[0];
        assert_eq!(r.bindaddr, "127.0.0.1:12345".parse().unwrap());
        assert_eq!(r.relayaddr, "10.1.2.3:1080".parse().unwrap());
        assert_eq!(r.proxy, ProxyType::Socks5);
        assert_eq!(r.login, None);
        assert_eq!(r.listenq, SOMAXCONN);
        let h = &c.redsocks[1];
        assert_eq!(h.relayaddr, "127.0.0.1:3128".parse().unwrap());
        assert_eq!(h.password.as_deref(), Some("p\"w"));
        assert_eq!(h.disclose_src, DiscloseSrc::ForwardedIpPort);
        assert_eq!(h.on_proxy_fail, OnProxyFail::ForwardHttpErr);

        assert_eq!(c.redudp.len(), 1);
        assert_eq!(c.redudp[0].destaddr, "8.8.8.8:53".parse().unwrap());
        assert!(!c.redudp[0].is_tproxy());
        assert_eq!(c.redudp[0].max_pktqueue, 5);
    }

    fn err(src: &str) -> String {
        Config::parse(src).unwrap_err().to_string()
    }

    #[test]
    fn validation_errors() {
        assert_eq!(err("base { }"), "file parsing error at line 1: no `redirector` set");
        assert_eq!(err("base { redirector = foo; }"), "file parsing error at line 1: invalid `redirector` set <foo>");
        assert_eq!(
            err("base { redirector = generic; max_accept_backoff = 0; }"),
            "file parsing error at line 1: `max_accept_backoff` must be positive, 0 ms is too low"
        );
        assert_eq!(
            err("base { redirector = generic; }\nbase { redirector = generic; }"),
            "file parsing error at line 2: only one instance of base is valid"
        );
        assert_eq!(
            err("redsocks { type = socks5; }"),
            "file parsing error at line 1: there is no configured instance of `base`, check config file"
        );
        assert_eq!(err("redsocks {\n}"), "file parsing error at line 2: no `type` for redsocks");
        assert_eq!(
            err("redsocks { type = socks6; }"),
            "file parsing error at line 1: invalid `type` <socks6> for redsocks"
        );
        assert_eq!(
            err("redsocks { type = socks5; disclose_src = X-Forwarded-For; }"),
            "file parsing error at line 1: only `http-connect` supports `disclose_src` at the moment"
        );
        assert_eq!(
            err("redsocks {\n port = 70000;\n}"),
            "file parsing error at line 2: value <70000> can't be parsed for key <port>"
        );
        assert_eq!(err("redsocks { bogus = 1; }"), "file parsing error at line 1: assignment with unknown key <bogus>");
        assert_eq!(
            err("redudp { udp_timeout = 100; udp_timeout_stream = 99; }"),
            "file parsing error at line 1: udp_timeout_stream should be not less then udp_timeout"
        );
        assert_eq!(err("foo { }"), "file parsing error at line 1: unknown section <foo>");
    }

    #[test]
    fn values() {
        assert_eq!(parse_u16("0x10"), Ok(16));
        assert_eq!(parse_u16("010"), Ok(8));
        assert_eq!(parse_u16("0"), Ok(0));
        assert!(parse_u16("65536").is_err());
        assert!(parse_u16("12a").is_err());
        assert_eq!(parse_u32("4294967295"), Ok(u32::MAX));
        assert_eq!(parse_bool("yes"), Ok(true));
        assert!(parse_bool("maybe").is_err());
        assert_eq!(parse_in_addr("127.1"), Ok(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(parse_in_addr("localhost"), Ok(Ipv4Addr::LOCALHOST));
        let tproxy = Config::parse("base { redirector = generic; } redudp { }").unwrap();
        assert!(tproxy.redudp[0].is_tproxy());
    }
}
