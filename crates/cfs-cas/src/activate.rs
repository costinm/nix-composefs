//! Socket activation (`LISTEN_FD` / `LISTEN_FDS`) listener descriptor helpers.

use std::io::{self, Read, Write};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

use anyhow::{ensure, Context, Result};
use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
use rustix::io::{fcntl_getfd, fcntl_setfd, read, write, Errno, FdFlags};
use rustix::net::{getsockname, sockopt, AddressFamily, SocketType};

/// Blocking `Read` + `Write` wrapper around an `OwnedFd` socket/stream descriptor.
pub struct FdStream(pub OwnedFd);

impl FdStream {
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self(self.0.try_clone()?))
    }
}

impl Read for FdStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match read(&self.0, &mut *buf) {
                Ok(n) => return Ok(n),
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
}

impl Write for FdStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            match write(&self.0, buf) {
                Ok(n) => return Ok(n),
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Claim socket-activation listener descriptors from `LISTEN_FD` or
/// `LISTEN_PID`/`LISTEN_FDS` (matching `mesh-init` and `systemd` conventions).
pub fn take_activated_listeners() -> Result<Vec<OwnedFd>> {
    let listen_fd = std::env::var("LISTEN_FD").ok();
    let listen_fds = std::env::var("LISTEN_FDS").ok();
    let listen_pid = std::env::var("LISTEN_PID").ok();

    std::env::remove_var("LISTEN_FD");
    std::env::remove_var("LISTEN_FDS");
    std::env::remove_var("LISTEN_PID");
    std::env::remove_var("LISTEN_FDNAMES");

    if let Some(fd_str) = listen_fd {
        let raw: RawFd = fd_str
            .parse()
            .with_context(|| format!("invalid LISTEN_FD {fd_str:?}"))?;
        ensure!(raw >= 3, "invalid LISTEN_FD {raw}: expected >= 3");
        return Ok(vec![adopt_listener_fd(raw)?]);
    }

    let Some(fds_str) = listen_fds else {
        return Ok(Vec::new());
    };
    if let Some(pid_str) = listen_pid {
        let pid: u32 = pid_str
            .parse()
            .with_context(|| format!("invalid LISTEN_PID {pid_str:?}"))?;
        if pid != std::process::id() {
            return Ok(Vec::new());
        }
    }

    let count: usize = fds_str
        .parse()
        .with_context(|| format!("invalid LISTEN_FDS {fds_str:?}"))?;
    ensure!(count <= 1024, "LISTEN_FDS {count} exceeds limit 1024");
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        out.push(adopt_listener_fd(3 + idx as RawFd)?);
    }
    Ok(out)
}

fn adopt_listener_fd(raw: RawFd) -> Result<OwnedFd> {
    // SAFETY: `raw` is claimed once from socket-activation environment variables
    // after removing them so no duplicate ownership can occur.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    prepare_listener_fd(owned)
}

/// Validate a stream socket descriptor, set `FD_CLOEXEC`, and ensure `O_NONBLOCK`.
pub fn prepare_listener_fd(fd: OwnedFd) -> Result<OwnedFd> {
    let _ = fcntl_getfd(&fd).context("invalid listener descriptor")?;
    fcntl_setfd(&fd, FdFlags::CLOEXEC).context("setting FD_CLOEXEC on listener")?;
    let kind = sockopt::socket_type(&fd).context("checking listener socket type")?;
    ensure!(
        kind == SocketType::STREAM,
        "activated listener is not a stream socket ({kind:?})"
    );
    let flags = fcntl_getfl(&fd).context("reading listener file status flags")?;
    if !flags.contains(OFlags::NONBLOCK) {
        fcntl_setfl(&fd, flags | OFlags::NONBLOCK)
            .context("setting O_NONBLOCK on listener")?;
    }
    Ok(fd)
}

/// Return true if `fd` is an AF_UNIX socket descriptor.
pub fn listener_is_unix(fd: &OwnedFd) -> Result<bool> {
    let addr = getsockname(fd).context("inspecting activated listener address family")?;
    Ok(addr.address_family() == AddressFamily::UNIX)
}
