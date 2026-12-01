//! Leveled logger with stderr, `file:` and `syslog:` sinks.
//!
//! Port of redsocks `log.c`. Logging goes to stderr until [`open`] switches to
//! the sink chosen by [`preopen`]. This two-step setup lets the config name a
//! file that must be opened before chroot, while start-up errors still reach
//! stderr.

use std::ffi::CString;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Syslog priorities, most severe first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Emerg,
    Alert,
    Crit,
    Err,
    Warning,
    Notice,
    Info,
    Debug,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::Emerg => "emerg",
            Level::Alert => "alert",
            Level::Crit => "crit",
            Level::Err => "err",
            Level::Warning => "warning",
            Level::Notice => "notice",
            Level::Info => "info",
            Level::Debug => "debug",
        }
    }

    fn syslog_priority(self) -> libc::c_int {
        match self {
            Level::Emerg => libc::LOG_EMERG,
            Level::Alert => libc::LOG_ALERT,
            Level::Crit => libc::LOG_CRIT,
            Level::Err => libc::LOG_ERR,
            Level::Warning => libc::LOG_WARNING,
            Level::Notice => libc::LOG_NOTICE,
            Level::Info => libc::LOG_INFO,
            Level::Debug => libc::LOG_DEBUG,
        }
    }
}

enum Sink {
    Stderr,
    File(File),
    Syslog,
}

struct Sinks {
    active: Sink,
    pending: Option<Sink>,
}

static SINKS: Mutex<Sinks> = Mutex::new(Sinks { active: Sink::Stderr, pending: None });
static LOG_INFO: AtomicBool = AtomicBool::new(true);
static LOG_DEBUG: AtomicBool = AtomicBool::new(false);

/// Returns true if messages at `level` pass the `log_info` / `log_debug` filters.
pub fn enabled(level: Level) -> bool {
    match level {
        Level::Info => LOG_INFO.load(Ordering::Relaxed),
        Level::Debug => LOG_DEBUG.load(Ordering::Relaxed),
        _ => true,
    }
}

/// Prepares the destination `dst` ("stderr", "file:/path" or "syslog:FACILITY")
/// and sets the info/debug filters. The sink becomes active on [`open`].
pub fn preopen(dst: &str, log_debug: bool, log_info: bool) -> Result<(), String> {
    LOG_DEBUG.store(log_debug, Ordering::Relaxed);
    LOG_INFO.store(log_info, Ordering::Relaxed);

    let sink = if dst == "stderr" {
        Sink::Stderr
    } else if let Some(facility) = dst.strip_prefix("syslog:") {
        let facility = match facility {
            "daemon" => libc::LOG_DAEMON,
            "local0" => libc::LOG_LOCAL0,
            "local1" => libc::LOG_LOCAL1,
            "local2" => libc::LOG_LOCAL2,
            "local3" => libc::LOG_LOCAL3,
            "local4" => libc::LOG_LOCAL4,
            "local5" => libc::LOG_LOCAL5,
            "local6" => libc::LOG_LOCAL6,
            "local7" => libc::LOG_LOCAL7,
            _ => return Err(format!("log_preopen({dst}, ...): unknown syslog facility")),
        };
        // SAFETY: the ident is a 'static C string, as openlog(3) requires.
        unsafe { libc::openlog(c"tinyresocks".as_ptr(), libc::LOG_NDELAY | libc::LOG_PID, facility) };
        Sink::Syslog
    } else if let Some(path) = dst.strip_prefix("file:") {
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .map_err(|e| format!("log_preopen({dst}, ...): {e}"))?;
        Sink::File(file)
    } else {
        return Err(format!("log_preopen({dst}, ...): unknown destination"));
    };

    lock().pending = Some(sink);
    Ok(())
}

/// Switches to the sink prepared by [`preopen`].
pub fn open() {
    let mut sinks = lock();
    if let Some(next) = sinks.pending.take() {
        sinks.active = next;
    }
}

fn lock() -> std::sync::MutexGuard<'static, Sinks> {
    SINKS.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Writes one message. Call it through the `log_*!` macros, not directly.
pub fn write(file: &str, line: u32, module: &str, level: Level, args: fmt::Arguments<'_>) {
    if !enabled(level) {
        return;
    }
    let mut sinks = lock();
    match &mut sinks.active {
        Sink::Stderr => {
            let _ = std::io::stderr().lock().write_all(format_line(file, line, module, level, args).as_bytes());
        }
        Sink::File(f) => {
            let _ = f.write_all(format_line(file, line, module, level, args).as_bytes());
            let _ = f.flush();
        }
        Sink::Syslog => {
            let msg = CString::new(args.to_string().replace('\0', "\\0")).unwrap_or_default();
            // SAFETY: "%s" with one valid NUL-terminated string argument.
            unsafe { libc::syslog(level.syslog_priority(), c"%s".as_ptr(), msg.as_ptr()) };
        }
    }
}

fn format_line(file: &str, line: u32, module: &str, level: Level, args: fmt::Arguments<'_>) -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    format!(
        "{}.{:06} {} {}:{} {}(...) {}\n",
        now.as_secs(),
        now.subsec_micros(),
        level.name(),
        file,
        line,
        module,
        args
    )
}

/// Formats the `[client->dest]: ` prefix used for per-connection messages.
pub struct ClientTag<'a>(pub &'a SocketAddr, pub &'a SocketAddr);

impl fmt::Display for ClientTag<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}->{}]: ", self.0, self.1)
    }
}

/// `log_at!(Level::X, "fmt", args...)`
#[macro_export]
macro_rules! log_at {
    ($lvl:expr, $($arg:tt)+) => {{
        let lvl = $lvl;
        if $crate::log::enabled(lvl) {
            $crate::log::write(file!(), line!(), module_path!(), lvl, format_args!($($arg)+));
        }
    }};
}

#[macro_export]
macro_rules! log_err { ($($arg:tt)+) => { $crate::log_at!($crate::log::Level::Err, $($arg)+) }; }
#[macro_export]
macro_rules! log_warn { ($($arg:tt)+) => { $crate::log_at!($crate::log::Level::Warning, $($arg)+) }; }
#[macro_export]
macro_rules! log_notice { ($($arg:tt)+) => { $crate::log_at!($crate::log::Level::Notice, $($arg)+) }; }
#[macro_export]
macro_rules! log_info { ($($arg:tt)+) => { $crate::log_at!($crate::log::Level::Info, $($arg)+) }; }
#[macro_export]
macro_rules! log_debug { ($($arg:tt)+) => { $crate::log_at!($crate::log::Level::Debug, $($arg)+) }; }

/// Per-connection message: `clog!(Level::X, client_addr, dest_addr, "fmt", args...)`.
/// It is printed as `[client->dest]: message`, like `redsocks_log_error`.
#[macro_export]
macro_rules! clog {
    ($lvl:expr, $client:expr, $dest:expr, $fmt:literal $($arg:tt)*) => {
        $crate::log_at!($lvl, "{}{}", $crate::log::ClientTag(&$client, &$dest), format_args!($fmt $($arg)*))
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_format() {
        let line = format_line("src/x.rs", 7, "tinyresocks::x", Level::Notice, format_args!("hello {}", 1));
        let (ts, rest) = line.split_once(' ').unwrap();
        let (secs, usecs) = ts.split_once('.').unwrap();
        assert!(secs.parse::<u64>().is_ok());
        assert_eq!(usecs.len(), 6);
        assert_eq!(rest, "notice src/x.rs:7 tinyresocks::x(...) hello 1\n");
    }

    #[test]
    fn client_tag() {
        let c: SocketAddr = "10.0.0.1:1234".parse().unwrap();
        let d: SocketAddr = "1.2.3.4:80".parse().unwrap();
        assert_eq!(ClientTag(&c, &d).to_string(), "[10.0.0.1:1234->1.2.3.4:80]: ");
    }

    #[test]
    fn bad_destinations() {
        assert!(preopen("syslog:bogus", false, true).is_err());
        assert!(preopen("nowhere", false, true).is_err());
    }
}
