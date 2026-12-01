//! Process setup from the `base` section (port of `base_init` in base.c):
//! log destination, RLIMIT_NOFILE, connection limit, chroot, dropping
//! privileges and daemonizing.
//!
//! The work is split in two so the caller can bind listening sockets in
//! between, while still privileged: [`prepare`] runs before binding and
//! [`enter`] after it.

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;

use crate::config::BaseConfig;

/// The result of [`prepare`].
#[derive(Debug)]
pub struct Prepared {
    uid: Option<libc::uid_t>,
    gid: Option<libc::gid_t>,
    /// The effective `redsocks_conn_max`.
    pub conn_max: u32,
}

/// The `log` setting, defaulting to syslog for daemons.
pub fn log_destination(b: &BaseConfig) -> &str {
    match &b.log {
        Some(l) => l,
        None if b.daemon => "syslog:daemon",
        None => "stderr",
    }
}

/// Default `redsocks_conn_max`: leave a quarter of the descriptors spare and
/// account two per client (client and relay sockets).
pub fn default_conn_max(nofile: u64) -> u32 {
    ((nofile - nofile / 4) / 2).min(u64::from(u32::MAX)) as u32
}

fn errno_msg(what: String) -> String {
    format!("{what}: {}", io::Error::last_os_error())
}

fn cstring(s: &str) -> Result<CString, String> {
    CString::new(s).map_err(|_| format!("{s:?} contains a NUL byte"))
}

fn lookup_user(name: &str) -> Result<libc::uid_t, String> {
    let c = cstring(name)?;
    // SAFETY: getpwnam with a valid C string; the result is read at once,
    // before any other passwd call.
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    if pw.is_null() {
        return Err(format!("getpwnam({name}): no such user"));
    }
    // SAFETY: non-null result of getpwnam.
    Ok(unsafe { (*pw).pw_uid })
}

fn lookup_group(name: &str) -> Result<libc::gid_t, String> {
    let c = cstring(name)?;
    // SAFETY: as in lookup_user.
    let gr = unsafe { libc::getgrnam(c.as_ptr()) };
    if gr.is_null() {
        return Err(format!("getgrnam({name}): no such group"));
    }
    // SAFETY: non-null result of getgrnam.
    Ok(unsafe { (*gr).gr_gid })
}

/// Looks up user and group, prepares the log and sets RLIMIT_NOFILE.
pub fn prepare(b: &BaseConfig) -> Result<Prepared, String> {
    let uid = b.user.as_deref().map(lookup_user).transpose()?;
    let gid = b.group.as_deref().map(lookup_group).transpose()?;

    crate::log::preopen(log_destination(b), b.log_debug, b.log_info)?;

    let nofile = if b.rlimit_nofile != 0 {
        let lim = libc::rlimit { rlim_cur: b.rlimit_nofile.into(), rlim_max: b.rlimit_nofile.into() };
        // SAFETY: setrlimit with a valid rlimit struct.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) } != 0 {
            return Err(errno_msg(format!("setrlimit(RLIMIT_NOFILE, {})", b.rlimit_nofile)));
        }
        u64::from(b.rlimit_nofile)
    } else {
        let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: getrlimit writes into a valid rlimit struct.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
            return Err(errno_msg("getrlimit(RLIMIT_NOFILE)".into()));
        }
        lim.rlim_cur
    };
    let conn_max = if b.redsocks_conn_max != 0 { b.redsocks_conn_max } else { default_conn_max(nofile) };
    Ok(Prepared { uid, gid, conn_max })
}

/// chroot, setgid/setuid, then fork into the background if `daemon` is on.
/// The parent exits here. The log switches to its configured sink.
///
/// `tproxy_udp` says a TPROXY redudp instance is configured. Its replies are
/// sent from transparent sockets created at run time, so after dropping
/// privileges this checks they can still be created, and fails while the
/// error still reaches the terminal. redsocks drops every reply instead.
pub fn enter(b: &BaseConfig, p: &Prepared, tproxy_udp: bool) -> Result<(), String> {
    let devnull: Option<File> = if b.daemon {
        Some(
            OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/null")
                .map_err(|e| format!("open(\"/dev/null\", O_RDWR): {e}"))?,
        )
    } else {
        None
    };

    if let Some(dir) = &b.chroot {
        let c = cstring(dir)?;
        // SAFETY: chroot with a valid C string.
        if unsafe { libc::chroot(c.as_ptr()) } < 0 {
            return Err(errno_msg(format!("chroot({dir})")));
        }
    }
    if (b.daemon || b.chroot.is_some())
        && let Err(e) = std::env::set_current_dir("/")
    {
        return Err(format!("chdir(\"/\"): {e}"));
    }
    // Drop root's supplementary groups too, or they survive setgid/setuid.
    // Only root may call setgroups, so skip it otherwise.
    // SAFETY: plain geteuid.
    if (p.uid.is_some() || p.gid.is_some()) && unsafe { libc::geteuid() } == 0 {
        let groups: Vec<libc::gid_t> = p.gid.into_iter().collect();
        // SAFETY: the pointer and length describe `groups`.
        if unsafe { libc::setgroups(groups.len(), groups.as_ptr()) } < 0 {
            return Err(errno_msg(format!("setgroups({groups:?})")));
        }
    }
    if let Some(gid) = p.gid {
        // SAFETY: plain setgid.
        if unsafe { libc::setgid(gid) } < 0 {
            return Err(errno_msg(format!("setgid({gid})")));
        }
    }
    if let Some(uid) = p.uid {
        // SAFETY: plain setuid.
        if unsafe { libc::setuid(uid) } < 0 {
            return Err(errno_msg(format!("setuid({uid})")));
        }
    }
    if tproxy_udp
        && (p.uid.is_some() || p.gid.is_some())
        && let Err(e) = crate::net::check_ip_transparent()
    {
        return Err(format!(
            "redudp in TPROXY mode can't send replies after dropping privileges: \
             setsockopt(IP_TRANSPARENT): {e}. Remove `user`/`group` or keep CAP_NET_ADMIN"
        ));
    }

    if b.daemon {
        // SAFETY: called before any threads (the runtime) are started.
        match unsafe { libc::fork() } {
            -1 => return Err(errno_msg("fork()".into())),
            0 => {}
            _ => std::process::exit(0),
        }
    }

    crate::log::open(); // the child has nothing to do with the TTY

    if let Some(devnull) = devnull {
        // SAFETY: plain setsid.
        if unsafe { libc::setsid() } < 0 {
            return Err(errno_msg("setsid()".into()));
        }
        for fd in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
            // SAFETY: both descriptors are valid.
            if unsafe { libc::dup2(devnull.as_raw_fd(), fd) } < 0 {
                return Err(errno_msg(format!("dup2(devnull, {fd})")));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conn_max_default() {
        assert_eq!(default_conn_max(1024), 384);
        assert_eq!(default_conn_max(4), 1);
    }

    #[test]
    fn lookups() {
        assert_eq!(lookup_user("root"), Ok(0));
        assert!(lookup_user("no-such-user-tinyresocks").is_err());
        assert!(lookup_group("no-such-group-tinyresocks").is_err());
    }
}
