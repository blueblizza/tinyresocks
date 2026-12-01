//! tinyresocks: transparent TCP/UDP-to-proxy redirector.
//!
//! Start-up order (root-only work happens before privileges are dropped,
//! and the fork happens before any runtime threads exist):
//! parse config → `-t` exits → log preopen, rlimit → bind every listener →
//! chroot, setgid/setuid → daemon fork → log open → pidfile → runtime.

use std::net::SocketAddrV4;
use std::process::ExitCode;
use std::sync::Arc;

use tokio::signal::unix::{SignalKind, signal};

use tinyresocks::config::Config;
use tinyresocks::net::{Keepalive, tcp_listener, udp_socket};
use tinyresocks::proxy::Upstream;
use tinyresocks::tcp::{self, Instance, Tracker};
use tinyresocks::udp::UdpInstance;
use tinyresocks::{VERSION, base, log_err, log_notice};

struct Options {
    config: String,
    pidfile: Option<String>,
    test_only: bool,
}

fn usage(argv0: &str) {
    println!(
        "Usage: {argv0} [-?hvt] [-c config] [-p pidfile]\n  \
         -h, -?       this message\n  \
         -v           print version\n  \
         -t           test config syntax\n  \
         -p           write pid to pidfile"
    );
}

/// getopt("h?vtc:p:")-style parsing. `Err` carries the exit code.
fn parse_args(args: &[String]) -> Result<Options, ExitCode> {
    let argv0 = args.first().map_or("tinyresocks", String::as_str);
    let mut opts = Options { config: "redsocks.conf".into(), pidfile: None, test_only: false };
    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        let Some(flags) = arg.strip_prefix('-').filter(|f| !f.is_empty()) else {
            break; // first operand ends the options
        };
        for (pos, c) in flags.char_indices() {
            match c {
                't' => opts.test_only = true,
                'v' => {
                    println!("{VERSION}");
                    return Err(ExitCode::SUCCESS);
                }
                'c' | 'p' => {
                    let rest = &flags[pos + 1..];
                    let value = if !rest.is_empty() {
                        rest.to_string()
                    } else if let Some(next) = args.get(i + 1) {
                        i += 1;
                        next.clone()
                    } else {
                        eprintln!("{argv0}: option requires an argument -- '{c}'");
                        usage(argv0);
                        return Err(ExitCode::FAILURE);
                    };
                    if c == 'c' {
                        opts.config = value;
                    } else {
                        opts.pidfile = Some(value);
                    }
                    break;
                }
                'h' | '?' => {
                    usage(argv0);
                    return Err(ExitCode::SUCCESS);
                }
                _ => {
                    eprintln!("{argv0}: invalid option -- '{c}'");
                    usage(argv0);
                    return Err(ExitCode::FAILURE);
                }
            }
        }
        i += 1;
    }
    Ok(opts)
}

/// Sockets bound while still privileged.
struct Listeners {
    tcp: Vec<std::net::TcpListener>,
    udp: Vec<std::net::UdpSocket>,
}

fn bind_all(cfg: &Config) -> Result<Listeners, String> {
    let tcp = cfg
        .redsocks
        .iter()
        .map(|r| tcp_listener(r.bindaddr, r.listenq).map_err(|e| format!("bind({}): {e}", r.bindaddr)))
        .collect::<Result<_, _>>()?;
    let udp = cfg
        .redudp
        .iter()
        .map(|r| {
            // The iptables TPROXY target only delivers to transparent sockets.
            let tproxy = r.is_tproxy();
            udp_socket(r.bindaddr, tproxy, tproxy).map_err(|e| format!("bind({}): {e}", r.bindaddr))
        })
        .collect::<Result<_, _>>()?;
    Ok(Listeners { tcp, udp })
}

fn write_pidfile(path: &str) -> std::io::Result<()> {
    std::fs::write(path, format!("{}\n", std::process::id()))
}

async fn run(cfg: Config, listeners: Listeners, conn_max: u32) -> Result<(), String> {
    let b = &cfg.base;
    let keepalive = Keepalive::from_base(b);
    let tracker = Tracker::new(conn_max, b.connpres_idle_timeout, b.max_accept_backoff_ms);

    let described: Vec<(&str, SocketAddrV4)> = cfg.redsocks.iter().map(|r| (r.proxy.name(), r.bindaddr)).collect();
    for (index, (rcfg, listener)) in cfg.redsocks.iter().zip(listeners.tcp).enumerate() {
        let listener = tokio::net::TcpListener::from_std(listener).map_err(|e| format!("listener: {e}"))?;
        let inst = Arc::new(Instance {
            index,
            upstream: Upstream::new(rcfg.clone(), keepalive),
            redirector: b.redirector,
            keepalive,
        });
        tokio::spawn(tcp::serve(listener, inst, tracker.clone()));
    }
    let mut udp = Vec::new();
    for (ucfg, sock) in cfg.redudp.iter().zip(listeners.udp) {
        let inst = UdpInstance::new(ucfg.clone(), keepalive, sock).map_err(|e| format!("listener: {e}"))?;
        tokio::spawn(inst.clone().serve());
        udp.push(inst);
    }

    let sig = |kind| signal(kind).map_err(|e| format!("signal: {e}"));
    let mut term = sig(SignalKind::terminate())?;
    let mut int = sig(SignalKind::interrupt())?;
    let mut usr1 = sig(SignalKind::user_defined1())?;

    log_notice!("tinyresocks started, conn_max={conn_max}");
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = int.recv() => break,
            _ = usr1.recv() => tracker.dump(&described),
        }
    }
    log_notice!("tinyresocks goes down");

    for inst in &udp {
        inst.drop_all();
    }
    tracker.drop_all();
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let opts = match parse_args(&args) {
        Ok(o) => o,
        Err(code) => return code,
    };

    let text = match std::fs::read(&opts.config) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("Unable to open config file: {e}");
            return ExitCode::FAILURE;
        }
    };
    let cfg = match Config::parse(&String::from_utf8_lossy(&text)) {
        Ok(c) => c,
        Err(e) => {
            log_err!("{e}");
            return ExitCode::FAILURE;
        }
    };
    if opts.test_only {
        return ExitCode::SUCCESS;
    }

    let fail = |msg: String| {
        log_err!("{msg}");
        ExitCode::FAILURE
    };
    let prepared = match base::prepare(&cfg.base) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    let listeners = match bind_all(&cfg) {
        Ok(l) => l,
        Err(e) => return fail(e),
    };
    if let Err(e) = base::enter(&cfg.base, &prepared) {
        return fail(e);
    }
    if let Some(path) = &opts.pidfile
        && let Err(e) = write_pidfile(path)
    {
        return fail(format!("Unable to open pidfile for write: {e}"));
    }

    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => return fail(format!("runtime: {e}")),
    };
    match rt.block_on(run(cfg, listeners, prepared.conn_max)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        std::iter::once("tinyresocks").chain(a.iter().copied()).map(String::from).collect()
    }

    #[test]
    fn options() {
        let o = parse_args(&args(&["-t", "-c", "x.conf", "-p/run/p.pid"])).ok().unwrap();
        assert!(o.test_only);
        assert_eq!(o.config, "x.conf");
        assert_eq!(o.pidfile.as_deref(), Some("/run/p.pid"));

        let o = parse_args(&args(&["-tcfoo.conf"])).ok().unwrap();
        assert!(o.test_only);
        assert_eq!(o.config, "foo.conf");

        assert_eq!(parse_args(&args(&[])).ok().unwrap().config, "redsocks.conf");
        assert_eq!(parse_args(&args(&["-x"])).err(), Some(ExitCode::FAILURE));
        assert_eq!(parse_args(&args(&["-c"])).err(), Some(ExitCode::FAILURE));
    }
}
