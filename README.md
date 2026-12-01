# tinyresocks

A Rust rewrite of [redsocks](https://github.com/darkk/redsocks), a transparent
TCP-to-proxy redirector. It accepts connections redirected by iptables and
relays them through a SOCKS4, SOCKS5 or HTTP proxy. It also relays UDP
through SOCKS5 UDP ASSOCIATE (`redudp`).

It reads the same `redsocks.conf` format. See
[`redsocks.conf.example`](redsocks.conf.example).

## Usage

```
tinyresocks [-?hvt] [-c config] [-p pidfile]
  -h, -?       this message
  -v           print version
  -t           test config syntax
  -p           write pid to pidfile
```

The config file defaults to `redsocks.conf`. SIGTERM and SIGINT shut the
server down. SIGUSR1 logs the list of connected clients.

```sh
cargo build --release
./target/release/tinyresocks -c redsocks.conf

# typical Linux setup: redirect outgoing TCP to local_port 12345
iptables -t nat -A OUTPUT -p tcp -d 10.0.0.0/8 -j REDIRECT --to-ports 12345
```

## Supported

| section    | status |
|------------|--------|
| `base`     | log (`stderr`, `file:`, `syslog:`), daemon, user/group/chroot, `iptables` and `generic` redirectors, TCP keepalive, rlimit_nofile, redsocks_conn_max, connpres_idle_timeout, max_accept_backoff |
| `redsocks` | `socks4`, `socks5` (none / username+password), `http-connect` (Basic/Digest auth, `disclose_src`, `on_proxy_fail`), `http-relay` |
| `redudp`   | SOCKS5 UDP ASSOCIATE, with a fixed `dest_ip`/`dest_port` (REDIRECT) or TPROXY |

Differences from redsocks:

- Linux only. The `pf` and `ipf` redirectors are rejected.
- The `splice` option is accepted and ignored. The `dnstc`, `dnsu2t` and
  `debug` sections are skipped with a warning, so stock configs still load.
- Listening sockets are bound before chroot and setuid. This lets an
  unprivileged daemon listen on privileged ports.
- With a TPROXY `redudp` section, start-up fails if `user`/`group` drop
  the capability to create the transparent sockets that replies are sent
  from. redsocks starts, then drops every reply.
- Warnings about an ignored or too long password don't log the password.
- Digest auth also accepts a `qop` list that contains `auth`.
- redudp keeps one session per client address and destination, not per
  client address. In TPROXY mode a client that sends to several
  destinations from one socket no longer has them all sent to the first.
- `udp_timeout_stream` is validated but, as in redsocks, not used yet.

## Design

Every client connection is a single async task on a current-thread tokio
runtime. Plain async functions do the work that redsocks spreads across
libevent callback state machines.

```
src/
  config/     lexer.rs (port of parser.c), ast.rs, typed Config + validation
  log.rs      leveled logger, "[client->dest]: " per-connection prefix
  net/        socket builders, SO_ORIGINAL_DST, IP_RECVORIGDSTADDR recvmsg
  proxy/      Upstream::establish: socks4, socks5, http/{auth,connect,relay}
  tcp/        accept loop, half-closing pump, connection pressure tracker
  udp/        redudp sessions, SOCKS5 UDP encapsulation, TPROXY sender pool
  base.rs     rlimit, privileges, chroot, daemonize
  main.rs     CLI and start-up sequence
```

Start-up order: parse config → (`-t` exits) → log preopen, rlimit → bind
listeners → chroot, setgid/setuid → fork → log open → pidfile → runtime.

## Testing

```sh
cargo test
```

Unit tests cover the config parser, the protocol codecs (including the RFC
2617 digest vector), the pump and connection pressure. `tests/e2e.rs` runs
each proxy type end to end against mock proxies on localhost, using
`redirector = generic`. `tests/cli.rs` checks the binary's options.
