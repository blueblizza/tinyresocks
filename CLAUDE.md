# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A Rust (edition 2024, Linux-only) rewrite of redsocks: a transparent TCP-to-proxy redirector (SOCKS4/SOCKS5/HTTP CONNECT/HTTP relay) plus `redudp` (UDP through SOCKS5 UDP ASSOCIATE). It must keep accepting stock `redsocks.conf` files. See `redsocks.conf.example`. The original C source is in the sibling directory `../redsocks/`. Doc comments often name the C function or file a piece of code ports (`redsocks_drop_client`, `*_onenter`, `parser.c`, …). Check the C code when behaviour, defaults or log messages must match. The README's "Differences from redsocks" lists the places where behaviour deliberately differs.

## Commands

```sh
cargo build                      # release build: cargo build --release (LTO, 1 codegen unit)
cargo test                       # unit tests + tests/cli.rs + tests/e2e.rs
cargo test <name_substring>      # single test, e.g. cargo test digest
cargo test --test e2e            # only the end-to-end suite
cargo clippy --all-targets       # currently warning-free
cargo fmt                        # rustfmt.toml: max_width = 120, use_small_heuristics = "Max"
./target/debug/tinyresocks -t -c redsocks.conf.example   # config syntax check only
```

Tests need no root and no iptables. The e2e tests use `redirector = generic`, so the "original destination" is the listener itself, and mock proxies on 127.0.0.1 check the handshake and then echo.

## Architecture

**Start-up sequence (`src/main.rs`)** is ordered on purpose. Keep the order when changing start-up: parse config → `-t` exits → `base::prepare` (log preopen, rlimit) → bind every listener → `base::enter` (chroot, setgid/setuid, daemon fork) → log open → pidfile → build a **current-thread** tokio runtime. Listeners are bound while still privileged. The fork happens before any runtime threads exist.

**Logging (`src/log.rs`)** has two steps. `preopen` picks the sink (`stderr`, `file:`, `syslog:`) but output stays on stderr until `open()`, so a log file can be opened before chroot and start-up errors still reach the terminal. Use the macros `log_err!`/`log_warn!`/`log_notice!`/`log_info!`/`log_debug!`, and `clog!(level, client, dest, ...)` for per-connection messages with the `[client->dest]: ` prefix. Parsing the config does not configure the logger. Tests that want the config's log settings must call `log::preopen` themselves.

**TCP path:** `tcp::serve` (accept loop, per `redsocks { }` section) → `identify` (original destination via `net::original_dst`, using `SO_ORIGINAL_DST` for `iptables` or the local address for `generic`) → one spawned task per client: `proxy::Upstream::establish` → `tcp::pump`.
- `proxy::Conn` is a buffered TCP stream for the handshakes. Bytes read past the end of a handshake stay buffered and are handed to the pump through `Established`/`into_parts`, so early data is never lost. Keep this property when adding or changing a protocol.
- `Upstream::establish` dispatches on `ProxyType`. HTTP CONNECT/relay own the whole connect step because they reconnect and retry after a 407. HTTP relay keeps up to `RESEND_LIMIT` request bytes so it can resend them. They can also return `PumpMode::RelayToClientOnly` with `to_client` bytes (`on_proxy_fail = forward_http_err`). HTTP auth state (the last challenge) is shared across all connections of one instance (`Mutex<AuthState>`).
- `proxy::Error` carries a `Side`. Client-side failures log at INFO and relay-side failures at NOTICE, matching redsocks.
- `tcp::Tracker` (`pressure.rs`) is one global registry shared by all instances. It counts connections against `redsocks_conn_max`, drops idle clients under pressure (through the stored `AbortHandle`), throttles accept with randomized exponential backoff, and does the SIGUSR1 dump. `Registration` is an RAII guard: dropping it unregisters the client, including when the task is aborted. `ConnState` records last activity and per-direction half-close bits (`CLIENT_RD`, …) for these decisions and for the final log line.
- Code uses `tokio::time::Instant` (not std) so the tests can pause the clock.

**UDP path (`src/udp/`):** one session per client address, each with its own SOCKS5 TCP control connection for UDP ASSOCIATE. Datagrams are queued (`max_pktqueue`) until the association is ready. Replies go back through a transparent "sender" socket pool in TPROXY mode. The SOCKS5 handshake codec in `proxy/socks5.rs` is shared by TCP and UDP.

**Config (`src/config/`):** `lexer.rs` ports `parser.c` → `ast.rs` (sections and entries) → `mod.rs` builds the typed `Config` (`BaseConfig`, `RedsocksConfig`, `RedudpConfig`), with defaults and validation taken from the C `*_onenter`/`*_onexit` hooks. Errors are `ConfigError { line, msg }`. Unsupported sections (`dnstc`, `dnsu2t`, `debug`) are skipped with a warning, and `splice` is accepted and ignored. Keep stock configs loading.

**Test helpers:** `src/proxy/testutil.rs` (cfg(test)) has scripted mock proxies and config builders for handshake unit tests. `tests/e2e.rs` starts a real `tcp::serve` from a parsed config string.

## Conventions

- Commit subjects use the `area: summary` form (`tcp: ...`, `proxy/http: ...`, `tests: ...`, `style: ...`).
